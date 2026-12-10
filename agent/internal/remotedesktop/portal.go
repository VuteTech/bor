// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remotedesktop

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	portalDest       = "org.freedesktop.portal.Desktop"
	portalPath       = "/org/freedesktop/portal/desktop"
	portalScreenCast = "org.freedesktop.portal.ScreenCast"
	portalRemote     = "org.freedesktop.portal.RemoteDesktop"
	portalRequest    = "org.freedesktop.portal.Request"
	portalSession    = "org.freedesktop.portal.Session"
	portalRegistry   = "org.freedesktop.host.portal.Registry"

	// AppID is the name the helper registers with the portal; the desktop
	// entry of that name gives the desktop's dialog something to show.
	AppID = "dev.getbor.agent"

	sourceMonitor  = uint32(1)
	cursorEmbedded = uint32(2)
	// deviceKeyboard and devicePointer are the device types of the
	// remote desktop portal.
	deviceKeyboard = uint32(1)
	devicePointer  = uint32(2)
)

// ErrDeclined is returned when the user closed the desktop's dialog
// without sharing the screen.
var ErrDeclined = errors.New("the user did not share the screen")

// Cast is a screen cast the desktop granted.
type Cast struct {
	// Node is the PipeWire node of the screen.
	Node uint32
	// Width and Height are the size the desktop announced; the frames
	// carry the real one.
	Width, Height int
	// Remote is the PipeWire connection the node is reachable on.
	Remote *os.File
	// Closed is closed when the desktop ends the cast, for example when
	// the user stops it from the panel.
	Closed <-chan struct{}
	// Desktop names the desktop, for display: "GNOME", "KDE" or "".
	Desktop string
	// Control tells whether the user let the pointer and the keyboard be
	// driven. It is false when only the screen was asked for.
	Control bool

	conn    *dbus.Conn
	session dbus.ObjectPath
	input   inputState
}

// Close ends the cast.
func (c *Cast) Close() {
	if c.conn == nil {
		return
	}
	c.ReleaseAll()
	_ = c.conn.Object(portalDest, c.session).Call(portalSession+".Close", 0).Err
	_ = c.conn.Close()
	if c.Remote != nil {
		_ = c.Remote.Close()
	}
}

type portalCall struct {
	conn    *dbus.Conn
	signals chan *dbus.Signal
	n       int
}

// request calls a portal method that answers through a Request object
// and waits for that answer.
func (p *portalCall) request(ctx context.Context, iface, method string, args func(token string) []any) (map[string]dbus.Variant, error) {
	p.n++
	token := fmt.Sprintf("bor%d_%d", os.Getpid(), p.n)
	var handle dbus.ObjectPath
	call := p.conn.Object(portalDest, portalPath).CallWithContext(ctx, iface+"."+method, 0, args(token)...)
	if err := call.Store(&handle); err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	for {
		select {
		case sig, ok := <-p.signals:
			if !ok {
				return nil, fmt.Errorf("%s: the session bus went away", method)
			}
			if sig.Path != handle || sig.Name != portalRequest+".Response" || len(sig.Body) < 2 {
				continue
			}
			code, _ := sig.Body[0].(uint32)
			results, _ := sig.Body[1].(map[string]dbus.Variant)
			switch code {
			case 0:
				return results, nil
			case 1:
				return nil, ErrDeclined
			default:
				return nil, fmt.Errorf("%s: the desktop refused (response %d)", method, code)
			}
		case <-ctx.Done():
			return nil, fmt.Errorf("%s: %w", method, ctx.Err())
		}
	}
}

// OpenCast asks the desktop of the calling user for a cast of one
// monitor and, with control, for its pointer and keyboard. The desktop
// shows its own dialog; the call returns when the user answered it or
// ctx ended. No permission is remembered: the dialog is shown for every
// cast. Without control the remote desktop portal is not touched, so
// the process holds nothing it could send input with.
func OpenCast(ctx context.Context, control bool) (*Cast, error) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, fmt.Errorf("session bus: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	p := &portalCall{conn: conn, signals: make(chan *dbus.Signal, 16)}
	conn.Signal(p.signals)
	if err = conn.AddMatchSignal(dbus.WithMatchInterface(portalRequest), dbus.WithMatchMember("Response")); err != nil {
		return nil, fmt.Errorf("session bus: %w", err)
	}
	obj := conn.Object(portalDest, portalPath)
	if _, perr := obj.GetProperty(portalScreenCast + ".version"); perr != nil {
		return nil, fmt.Errorf("this desktop has no screen cast portal: %w", perr)
	}
	// Without a registered name the dialog speaks of an unknown
	// application. Desktops without the registry still work.
	_ = obj.CallWithContext(ctx, portalRegistry+".Register", 0, AppID, map[string]dbus.Variant{}).Err

	// A session that may send input is one of the remote desktop portal,
	// with the screen cast attached to it.
	owner := portalScreenCast
	if control {
		owner = portalRemote
		if _, perr := obj.GetProperty(portalRemote + ".version"); perr != nil {
			owner, control = portalScreenCast, false
		}
	}
	res, err := p.request(ctx, owner, "CreateSession", func(t string) []any {
		return []any{map[string]dbus.Variant{
			"handle_token":         dbus.MakeVariant(t),
			"session_handle_token": dbus.MakeVariant("s" + t),
		}}
	})
	if err != nil {
		return nil, err
	}
	handle, _ := res["session_handle"].Value().(string)
	if handle == "" {
		return nil, errors.New("CreateSession: no session handle in the answer")
	}
	session := dbus.ObjectPath(handle)
	closeSession := func() { _ = conn.Object(portalDest, session).Call(portalSession+".Close", 0).Err }

	if control {
		if _, err = p.request(ctx, portalRemote, "SelectDevices", func(t string) []any {
			return []any{session, map[string]dbus.Variant{
				"handle_token": dbus.MakeVariant(t),
				"types":        dbus.MakeVariant(deviceKeyboard | devicePointer),
			}}
		}); err != nil {
			closeSession()
			return nil, err
		}
	}
	if _, err = p.request(ctx, portalScreenCast, "SelectSources", func(t string) []any {
		return []any{session, map[string]dbus.Variant{
			"handle_token": dbus.MakeVariant(t),
			"types":        dbus.MakeVariant(sourceMonitor),
			"multiple":     dbus.MakeVariant(false),
			"cursor_mode":  dbus.MakeVariant(cursorEmbedded),
		}}
	}); err != nil {
		closeSession()
		return nil, err
	}
	res, err = p.request(ctx, owner, "Start", func(t string) []any {
		return []any{session, "", map[string]dbus.Variant{"handle_token": dbus.MakeVariant(t)}}
	})
	if err != nil {
		closeSession()
		return nil, err
	}
	cast := &Cast{conn: conn, session: session, Desktop: desktopName(ctx, conn)}
	if control {
		// The user may have allowed the screen without the devices.
		devices, _ := res["devices"].Value().(uint32)
		cast.Control = devices&deviceKeyboard != 0 && devices&devicePointer != 0
	}
	streams, _ := res["streams"].Value().([][]any)
	if len(streams) == 0 || len(streams[0]) < 2 {
		closeSession()
		return nil, errors.New("the desktop granted no screen")
	}
	cast.Node, _ = streams[0][0].(uint32)
	if props, isMap := streams[0][1].(map[string]dbus.Variant); isMap {
		if size, has := props["size"]; has {
			if v, isPair := size.Value().([]any); isPair && len(v) == 2 {
				w, _ := v[0].(int32)
				h, _ := v[1].(int32)
				cast.Width, cast.Height = int(w), int(h)
			}
		}
	}
	var fd dbus.UnixFD
	if err = obj.CallWithContext(ctx, portalScreenCast+".OpenPipeWireRemote", 0, session, map[string]dbus.Variant{}).Store(&fd); err != nil {
		closeSession()
		return nil, fmt.Errorf("OpenPipeWireRemote: %w", err)
	}
	cast.Remote = os.NewFile(uintptr(fd), "pipewire-remote") //nolint:gosec // a file descriptor

	closed := make(chan struct{})
	cast.Closed = closed
	if err = conn.AddMatchSignal(dbus.WithMatchInterface(portalSession), dbus.WithMatchMember("Closed")); err != nil {
		cast.Close()
		return nil, fmt.Errorf("session bus: %w", err)
	}
	go func() {
		defer close(closed)
		for sig := range p.signals {
			if sig.Name == portalSession+".Closed" && sig.Path == session {
				return
			}
		}
	}()
	ok = true
	return cast, nil
}

// portalTimeout bounds how long the helper waits for the user to answer
// the desktop's dialog.
const portalTimeout = 2 * time.Minute

// desktopName is the desktop of the session, for display: the one whose
// shell owns a name on the session bus.
func desktopName(ctx context.Context, conn *dbus.Conn) string {
	for _, known := range [][2]string{{"org.gnome.Shell", "GNOME"}, {"org.kde.KWin", "KDE"}} {
		var has bool
		if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, known[0]).Store(&has); err == nil && has {
			return known[1]
		}
	}
	return ""
}
