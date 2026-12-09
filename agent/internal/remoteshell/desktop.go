// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remoteshell

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/VuteTech/Bor/agent/internal/logind"
	"github.com/VuteTech/Bor/agent/internal/notify"
	"github.com/VuteTech/Bor/agent/internal/systemd"
)

const (
	notificationsDest  = "org.freedesktop.Notifications"
	notificationsPath  = "/org/freedesktop/Notifications"
	notificationsIface = "org.freedesktop.Notifications"

	polkitDest  = "org.freedesktop.PolicyKit1"
	polkitPath  = "/org/freedesktop/PolicyKit1/Authority"
	polkitIface = "org.freedesktop.PolicyKit1.Authority"
	// PolkitAction is the action a user authenticates for in the
	// approval_password mode. Its definition ships with the agent package.
	PolkitAction = "dev.getbor.agent.remote-shell.approve"

	desktopAppName = "Bor Remote Access"
	desktopIcon    = "preferences-desktop-remote-desktop"
	busCallTimeout = 5 * time.Second
)

// SystemDesktop is the Desktop of a real node: logind for the sessions,
// the freedesktop notification service of each user for the notices and
// polkit for the authentication dialog.
type SystemDesktop struct {
	Logind logind.Manager
}

// Sessions lists the graphical user sessions known to logind.
func (d *SystemDesktop) Sessions() []DesktopSession {
	if d.Logind == nil {
		return nil
	}
	list, err := d.Logind.ListSessions()
	if err != nil {
		return nil
	}
	var out []DesktopSession
	for i := range list {
		s := &list[i]
		if !s.IsGraphicalUser() {
			continue
		}
		ds := DesktopSession{
			ID: s.ID, UID: s.UID, GID: s.UID, User: s.Name, Leader: s.Leader,
			Active: s.Active, Locked: s.LockedHint, Wayland: s.Type == "wayland",
		}
		if u, lerr := user.LookupId(strconv.FormatUint(uint64(s.UID), 10)); lerr == nil {
			if g, gerr := strconv.ParseUint(u.Gid, 10, 32); gerr == nil {
				ds.GID = uint32(g)
			}
		}
		out = append(out, ds)
	}
	return out
}

// Open connects to the notification service of the session's user.
func (d *SystemDesktop) Open(s *DesktopSession) (Prompter, error) {
	conn, err := systemd.DialUserBus(systemd.UserSession{UID: s.UID, GID: s.GID, User: s.User}, "")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCannotAsk, err) //nolint:errorlint // the cause is for the log only
	}
	p := &busPrompter{conn: conn, obj: conn.Object(notificationsDest, notificationsPath), actions: make(chan string, 8)}
	fail := func(what string, cause error) (Prompter, error) {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %s: %v", ErrCannotAsk, what, cause) //nolint:errorlint // the cause is for the log only
	}
	ctx, cancel := context.WithTimeout(context.Background(), busCallTimeout)
	defer cancel()
	var capabilities []string
	if err = p.obj.CallWithContext(ctx, notificationsIface+".GetCapabilities", 0).Store(&capabilities); err != nil {
		return fail("notification service", err)
	}
	hasActions := false
	for _, c := range capabilities {
		hasActions = hasActions || c == "actions"
	}
	if !hasActions {
		return fail("notification service", fmt.Errorf("no support for buttons"))
	}
	// Signals count only when they come from the notification service
	// itself; GNOME Shell also emits them from another connection.
	if err = conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, notificationsDest).Store(&p.owner); err != nil {
		return fail("notification service owner", err)
	}
	if err = conn.AddMatchSignalContext(ctx, dbus.WithMatchInterface(notificationsIface), dbus.WithMatchObjectPath(notificationsPath)); err != nil {
		return fail("subscribe", err)
	}
	signals := make(chan *dbus.Signal, 32)
	conn.Signal(signals)
	go p.listen(signals)
	return p, nil
}

// busPrompter is a Prompter on a user's session bus.
type busPrompter struct {
	conn    *dbus.Conn
	obj     dbus.BusObject
	owner   string
	actions chan string

	mu     sync.Mutex
	id     uint32
	closed bool
}

func (p *busPrompter) Actions() <-chan string { return p.actions }

func (p *busPrompter) Show(n *Notice) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return fmt.Errorf("the connection to the desktop is closed")
	}
	urgency := byte(1)
	if n.Critical {
		urgency = 2
	}
	hints := map[string]dbus.Variant{"urgency": dbus.MakeVariant(urgency)}
	if len(n.Actions) > 0 {
		// Keep the notice after a button was pressed; it is replaced
		// with what follows.
		hints["resident"] = dbus.MakeVariant(true)
	}
	actions := n.Actions
	if actions == nil {
		actions = []string{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), busCallTimeout)
	defer cancel()
	var id uint32
	if err := p.obj.CallWithContext(ctx, notificationsIface+".Notify", 0,
		desktopAppName, p.id, desktopIcon, n.Summary, n.Body, actions, hints, n.TimeoutMS).Store(&id); err != nil {
		return fmt.Errorf("notify: %w", err)
	}
	p.id = id
	return nil
}

func (p *busPrompter) listen(signals chan *dbus.Signal) {
	defer close(p.actions)
	for sig := range signals {
		if sig.Sender != p.owner || len(sig.Body) < 2 {
			continue
		}
		id, ok := sig.Body[0].(uint32)
		p.mu.Lock()
		current := ok && id != 0 && id == p.id && !p.closed
		p.mu.Unlock()
		if !current {
			continue
		}
		key := ""
		switch sig.Name {
		case notificationsIface + ".ActionInvoked":
			key, _ = sig.Body[1].(string)
		case notificationsIface + ".NotificationClosed":
			key = ActionClosed
		}
		if key == "" {
			continue
		}
		select {
		case p.actions <- key:
		default:
		}
	}
}

// Hide closes the notice and forgets its id, so the signal about the
// closing is not taken for a dismissal by the user.
func (p *busPrompter) Hide() {
	p.mu.Lock()
	id := p.id
	p.id = 0
	closed := p.closed
	p.mu.Unlock()
	if closed || id == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), busCallTimeout)
	defer cancel()
	_ = p.obj.CallWithContext(ctx, notificationsIface+".CloseNotification", 0, id).Err
}

func (p *busPrompter) Close() { p.release(true) }

func (p *busPrompter) Release() { p.release(false) }

func (p *busPrompter) release(remove bool) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	id := p.id
	p.mu.Unlock()
	if remove && id != 0 {
		ctx, cancel := context.WithTimeout(context.Background(), busCallTimeout)
		_ = p.obj.CallWithContext(ctx, notificationsIface+".CloseNotification", 0, id).Err
		cancel()
	}
	// Closing the connection ends the signal channel and with it listen.
	_ = p.conn.Close()
}

// Alert shows a plain notice without buttons.
func (d *SystemDesktop) Alert(s *DesktopSession, n *Notice, replaceID uint32) (uint32, error) {
	return notify.SendAlert(&notify.AlertTarget{
		UID: s.UID, GID: s.GID, User: s.User, AppName: desktopAppName,
		Summary: n.Summary, Body: n.Body, Critical: n.Critical,
		ReplaceID: replaceID, TimeoutMS: int(n.TimeoutMS),
	})
}

// polkitSubject is the (sa{sv}) subject of a polkit authorization check.
type polkitSubject struct {
	Kind    string
	Details map[string]dbus.Variant
}

// Authenticate asks polkit to authorize the approval action for the
// leader process of the session, which makes the desktop's own agent
// show its authentication dialog to that session's user. The subject is
// a process on purpose: polkit 127 aborts on a session subject.
func (d *SystemDesktop) Authenticate(ctx context.Context, s *DesktopSession, message string) (bool, error) {
	if s.Leader == 0 {
		return false, fmt.Errorf("%w: the session has no leader process", ErrCannotAsk)
	}
	started, err := processStartTime(s.Leader)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrCannotAsk, err) //nolint:errorlint // the cause is for the log only
	}
	// polkit types the uid of a process subject as a signed 32-bit
	// integer; a uid beyond that cannot be named to it.
	if s.UID > math.MaxInt32 {
		return false, fmt.Errorf("%w: uid %d is out of range for polkit", ErrCannotAsk, s.UID)
	}
	uid := int32(s.UID)
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return false, fmt.Errorf("%w: system bus: %v", ErrCannotAsk, err) //nolint:errorlint // the cause is for the log only
	}
	defer func() { _ = conn.Close() }()
	obj := conn.Object(polkitDest, polkitPath)
	subject := polkitSubject{Kind: "unix-process", Details: map[string]dbus.Variant{
		"pid":        dbus.MakeVariant(s.Leader),
		"start-time": dbus.MakeVariant(started),
		"uid":        dbus.MakeVariant(uid),
	}}
	cancelID := fmt.Sprintf("bor-remote-shell-%s-%d", s.ID, time.Now().UnixNano())
	const allowInteraction = uint32(1)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			// ctx is done here, so the cancellation needs a context of
			// its own.
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), busCallTimeout)
			_ = obj.CallWithContext(cctx, polkitIface+".CancelCheckAuthorization", 0, cancelID).Err
			cancel()
		case <-finished:
		}
	}()
	var result struct {
		Authorized bool
		Challenge  bool
		Details    map[string]string
	}
	// No deadline on the call itself: it returns when the user is done,
	// or when the cancellation above reaches polkit.
	call := obj.Call(polkitIface+".CheckAuthorization", 0, subject, PolkitAction,
		map[string]string{"polkit.message": message}, allowInteraction, cancelID)
	if call.Err != nil {
		if ctx.Err() != nil {
			return false, nil
		}
		return false, fmt.Errorf("%w: polkit: %v", ErrCannotAsk, call.Err) //nolint:errorlint // the cause is for the log only
	}
	if err := call.Store(&result); err != nil {
		return false, fmt.Errorf("%w: polkit: %v", ErrCannotAsk, err) //nolint:errorlint // the cause is for the log only
	}
	if !result.Authorized && result.Challenge {
		// Authentication would be needed but nothing asked for it: the
		// session has no polkit authentication agent.
		return false, fmt.Errorf("%w: the session has no authentication dialog", ErrCannotAsk)
	}
	return result.Authorized, nil
}

// processStartTime reads the start time of a process in clock ticks
// since boot, which polkit uses to tell a process from a later one with
// the same id.
func processStartTime(pid uint32) (uint64, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	return parseStartTime(string(raw))
}

// parseStartTime extracts field 22 of /proc/<pid>/stat. The command
// name, field 2, may contain spaces and brackets, so counting starts
// after its closing bracket.
func parseStartTime(stat string) (uint64, error) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, fmt.Errorf("malformed stat line")
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 20 {
		return 0, fmt.Errorf("malformed stat line")
	}
	return strconv.ParseUint(fields[19], 10, 64)
}
