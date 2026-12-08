// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package notify provides desktop notification and KDE application
// reconfigure support via D-Bus. It is used by the agent to inform
// logged-in users when policies have been updated.
//
// The agent runs as root and a user's session bus accepts its owner only
// (dbus-broker checks SO_PEERCRED), so the agent reaches the bus through
// systemd-stdio-bridge running under the target user's UID/GID. The
// notification and reconfigure calls are typed D-Bus calls over that
// connection; no notification command is needed on the node. The
// commands that are real tools rather than D-Bus calls (wallpaper,
// application cache) run as the user via SysProcAttr.Credential.
package notify

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
)

// Config holds server-provided notification settings.
type Config struct {
	Enabled  bool
	Cooldown time.Duration
	Message  string
}

// NotifyDebounce is the delay before sending a notification after the
// last change. Rapid successive changes reset the timer so that a
// single notification covers an entire batch of admin edits.
const NotifyDebounce = 10 * time.Second

// Notifier sends desktop notifications and KDE reconfigure signals
// to active user sessions via D-Bus.
type Notifier struct {
	mu           sync.Mutex
	lastSent     map[uint32]time.Time // UID -> last notification time
	lastNotifyID map[uint32]uint32    // UID -> id of the last notification shown

	debounceMu    sync.Mutex
	debounceTimer *time.Timer
	pendingFiles  map[string]bool
	pendingConfig Config
}

// New creates a Notifier.
func New() *Notifier {
	return &Notifier{
		lastSent:     make(map[uint32]time.Time),
		lastNotifyID: make(map[uint32]uint32),
	}
}

// ScheduleNotification accumulates changed files and resets the
// debounce timer. When the timer fires (after NotifyDebounce of
// inactivity), a single NotifyAndReconfigure call is made covering
// all accumulated files.
func (n *Notifier) ScheduleNotification(cfg Config, changedFiles map[string]bool) {
	n.debounceMu.Lock()
	defer n.debounceMu.Unlock()

	if n.pendingFiles == nil {
		n.pendingFiles = make(map[string]bool)
	}
	for k, v := range changedFiles {
		n.pendingFiles[k] = v
	}
	n.pendingConfig = cfg

	if n.debounceTimer != nil {
		n.debounceTimer.Stop()
	}
	n.debounceTimer = time.AfterFunc(NotifyDebounce, n.flush)
}

// flush sends the accumulated notification and clears the pending state.
func (n *Notifier) flush() {
	n.debounceMu.Lock()
	files := n.pendingFiles
	cfg := n.pendingConfig
	n.pendingFiles = nil
	n.debounceTimer = nil
	n.debounceMu.Unlock()

	if len(files) > 0 {
		n.NotifyAndReconfigure(cfg, files)
	}
}

// session holds information about an active graphical login session.
type session struct {
	UID  uint32
	GID  uint32
	User string
}

// NotifyAndReconfigure sends desktop notifications to all active
// graphical sessions and triggers reconfigure signals for KDE apps
// whose config files have changed.
//
// changedFiles is the set of KConfig file basenames that were written
// (e.g. "kwinrc", "kdeglobals"). cfg controls whether notifications
// are sent, the cooldown, and the message text.
//
// All errors are logged but never returned - notification is
// best-effort and must not block policy enforcement.
func (n *Notifier) NotifyAndReconfigure(cfg Config, changedFiles map[string]bool) {
	if !cfg.Enabled && len(changedFiles) == 0 {
		return
	}

	sessions, err := activeGraphicalSessions()
	if err != nil {
		log.Printf("notify: failed to enumerate sessions: %v", err)
		return
	}

	if len(sessions) == 0 {
		log.Println("notify: no active graphical sessions found")
		return
	}

	// Deduplicate sessions by UID (a user may have multiple sessions).
	seen := make(map[uint32]bool)
	var unique []session
	for _, s := range sessions {
		if !seen[s.UID] {
			seen[s.UID] = true
			unique = append(unique, s)
		}
	}

	now := time.Now()

	for _, s := range unique {
		// One connection per user serves the notification and the
		// reconfigure calls.
		bus, err := connect(s)
		if err != nil {
			log.Printf("notify: session bus of UID %d: %v", s.UID, err)
			continue
		}

		// Send desktop notification (with cooldown).
		if cfg.Enabled {
			if n.shouldNotify(s.UID, now, cfg.Cooldown) {
				if err := n.sendNotification(bus, s, cfg.Message); err != nil {
					log.Printf("notify: failed to send notification to UID %d: %v", s.UID, err)
				} else {
					log.Printf("notify: sent desktop notification to user %s (UID %d)", s.User, s.UID)
					n.recordNotification(s.UID, now)
				}
			} else {
				log.Printf("notify: skipping notification for UID %d (cooldown)", s.UID)
			}
		}

		// Trigger app-specific reconfigure signals.
		reconfigureApps(bus, s, changedFiles)
		if bus != nil {
			_ = bus.Close()
		}
	}
}

// shouldNotify checks whether enough time has elapsed since the last
// notification to this UID.
func (n *Notifier) shouldNotify(uid uint32, now time.Time, cooldown time.Duration) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	last, ok := n.lastSent[uid]
	return !ok || now.Sub(last) >= cooldown
}

// recordNotification records the timestamp of the last notification.
func (n *Notifier) recordNotification(uid uint32, t time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lastSent[uid] = t
}

// sendNotification shows the policy update notification to the user of
// s. The id of the notification is kept per user and passed on the next
// call, so that repeated notifications replace the previous one rather
// than stacking up (which desktops answer with
// ExcessNotificationGeneration).
func (n *Notifier) sendNotification(bus sessionBus, s session, message string) error {
	n.mu.Lock()
	replaceID := n.lastNotifyID[s.UID]
	n.mu.Unlock()

	id, err := deliver(bus, s, &notification{
		AppName:    "Bor Policy Agent",
		Icon:       "dialog-information",
		Summary:    "Desktop Policies Updated",
		Body:       message,
		ReplacesID: replaceID,
		Urgency:    urgencyNormal,
		TimeoutMS:  0, // never auto-dismiss; stays until the user clears it
	})
	if err != nil {
		return err
	}

	// Store the returned ID for replacement on the next notification.
	if id > 0 {
		n.mu.Lock()
		n.lastNotifyID[s.UID] = id
		n.mu.Unlock()
	}
	return nil
}

// reconfigureApps sends D-Bus reconfigure calls to KDE applications
// based on which config files changed.
func reconfigureApps(bus sessionBus, s session, changedFiles map[string]bool) {
	targets := []struct {
		name               string
		dest, path, method string
		changed            bool
	}{
		{"KWin", "org.kde.KWin", "/KWin", "org.kde.KWin.reconfigure", changedFiles["kwinrc"]},
		{"Plasma shell", "org.kde.plasmashell", "/PlasmaShell", "org.kde.PlasmaShell.refreshCurrentDesktop",
			changedFiles["plasma-org.kde.plasma.desktop-appletsrc"] || changedFiles["plasmarc"] || changedFiles["kdeglobals"]},
		{"screen locker", "org.kde.screensaver", "/ScreenSaver", "org.kde.screensaver.configure", changedFiles["kscreenlockerrc"]},
	}
	for _, t := range targets {
		if !t.changed {
			continue
		}
		err := call(bus, s, t.dest, t.path, t.method)
		switch {
		case isUnknownMethod(err):
			// Not every Plasma version offers every call (Plasma 6 has no
			// refreshCurrentDesktop); the setting then applies at the next
			// login, as the notification tells the user.
			unsupportedOnce.Do(t.method, func() {
				log.Printf("notify: this desktop has no %s; %s picks up the change at the next login", t.method, t.name)
			})
		case err != nil:
			log.Printf("notify: %s reconfigure failed for UID %d: %v", t.name, s.UID, err)
		default:
			log.Printf("notify: %s reconfigure sent to UID %d", t.name, s.UID)
		}
	}
}

// isUnknownMethod reports whether a bus call failed because the service
// does not offer the method.
func isUnknownMethod(err error) bool {
	var dbusErr dbus.Error
	return errors.As(err, &dbusErr) && dbusErr.Name == "org.freedesktop.DBus.Error.UnknownMethod"
}

// onceByKey runs a function once per key.
type onceByKey struct {
	mu   sync.Mutex
	done map[string]bool
}

func (o *onceByKey) Do(key string, f func()) {
	o.mu.Lock()
	first := !o.done[key]
	if first {
		if o.done == nil {
			o.done = map[string]bool{}
		}
		o.done[key] = true
	}
	o.mu.Unlock()
	if first {
		f()
	}
}

var unsupportedOnce onceByKey

// runAsUser executes a command as the target user with their session bus
// environment. The subprocess inherits the target UID/GID so that
// SO_PEERCRED matches the bus owner and dbus-broker accepts the connection.
func runAsUser(s session, name string, args ...string) error {
	cmd := exec.Command(name, args...) //nolint:gosec // G204: all call sites pass hardcoded binary names ("dbus-send", etc.)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid: s.UID,
			Gid: s.GID,
		},
	}
	cmd.Env = []string{
		fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", s.UID),
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", s.UID),
		"HOME=/home/" + s.User,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ApplyWallpaperToSessions sets the wallpaper of every active graphical
// session right away with plasma-apply-wallpaperimage. fillMode is the
// tool's fill-mode name or "" for its default. Best-effort: failures are
// logged, never returned.
func ApplyWallpaperToSessions(imagePath, fillMode string) {
	ApplyWallpaperToSessionsIf(imagePath, fillMode, nil)
}

// ApplyWallpaperToSessionsIf is ApplyWallpaperToSessions limited to the
// sessions whose user passes allow (UID and user name); nil allows all.
// Group-scoped layouts use it so that only members get their wallpaper.
func ApplyWallpaperToSessionsIf(imagePath, fillMode string, allow func(uid uint32, user string) bool) {
	sessions, err := activeGraphicalSessions()
	if err != nil {
		log.Printf("notify: failed to enumerate sessions for wallpaper: %v", err)
		return
	}
	seen := make(map[uint32]bool)
	for _, s := range sessions {
		if seen[s.UID] {
			continue
		}
		seen[s.UID] = true
		if allow != nil && !allow(s.UID, s.User) {
			continue
		}
		args := []string{}
		if fillMode != "" {
			args = append(args, "--fill-mode", fillMode)
		}
		args = append(args, imagePath)
		if err := runAsUser(s, "plasma-apply-wallpaperimage", args...); err != nil {
			log.Printf("notify: wallpaper apply failed for UID %d: %v", s.UID, err)
		} else {
			log.Printf("notify: wallpaper applied for user %s (UID %d)", s.User, s.UID)
		}
	}
}

// RebuildSycocaInSessions refreshes the application cache of every active
// graphical session (kbuildsycoca6, or kbuildsycoca5 on Plasma 5) so that
// hidden or restored desktop entries show up without a new login.
// Best-effort: failures are logged, never returned.
func RebuildSycocaInSessions() {
	sessions, err := activeGraphicalSessions()
	if err != nil {
		log.Printf("notify: failed to enumerate sessions for the application cache: %v", err)
		return
	}
	tool := ""
	for _, candidate := range []string{"kbuildsycoca6", "kbuildsycoca5"} {
		if _, err := exec.LookPath(candidate); err == nil {
			tool = candidate
			break
		}
	}
	if tool == "" {
		return
	}
	seen := make(map[uint32]bool)
	for _, s := range sessions {
		if seen[s.UID] {
			continue
		}
		seen[s.UID] = true
		if err := runAsUser(s, tool); err != nil {
			log.Printf("notify: application cache rebuild failed for UID %d: %v", s.UID, err)
		}
	}
}

// FirstGraphicalSessionUID returns the UID of the first active graphical
// login session, if there is one.
func FirstGraphicalSessionUID() (uint32, bool) {
	sessions, err := activeGraphicalSessions()
	if err != nil || len(sessions) == 0 {
		return 0, false
	}
	return sessions[0].UID, true
}

// RunAsSessionUser runs name with args as the user who owns the active
// graphical session with the given UID, with extraEnv added to the minimal
// session environment, and returns the command's standard output.
func RunAsSessionUser(uid uint32, extraEnv []string, name string, args ...string) (string, error) {
	sessions, err := activeGraphicalSessions()
	if err != nil {
		return "", err
	}
	for _, s := range sessions {
		if s.UID == uid {
			return runAsUserOutputEnv(s, extraEnv, name, args...)
		}
	}
	return "", fmt.Errorf("no active graphical session for UID %d", uid)
}

// runAsUserOutput is like runAsUser but returns the command's stdout.
func runAsUserOutput(s session, name string, args ...string) (string, error) {
	return runAsUserOutputEnv(s, nil, name, args...)
}

// runAsUserOutputEnv is runAsUserOutput with additional environment variables.
func runAsUserOutputEnv(s session, extraEnv []string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...) //nolint:gosec // G204: all call sites pass hardcoded binary names ("gdbus", "kreadconfig6", etc.)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid: s.UID,
			Gid: s.GID,
		},
	}
	cmd.Env = append([]string{
		fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", s.UID),
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", s.UID),
		"HOME=/home/" + s.User,
	}, extraEnv...)
	out, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return "", fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// Where logind keeps its session files and where the runtime directories
// of users live.
const (
	logindSessionDir = "/run/systemd/sessions"
	userRuntimeDir   = "/run/user"
)

// activeGraphicalSessions enumerates active X11/Wayland login sessions
// by reading systemd session files from /run/systemd/sessions/.
func activeGraphicalSessions() ([]session, error) {
	return graphicalSessionsIn(logindSessionDir, userRuntimeDir)
}

// graphicalSessionsIn is activeGraphicalSessions for the given logind
// session directory and user runtime directory.
func graphicalSessionsIn(sessDir, runDir string) ([]session, error) {
	entries, err := os.ReadDir(sessDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", sessDir, err)
	}

	var sessions []session
	for _, entry := range entries {
		// logind keeps a named pipe per session next to the session file
		// ("<id>.ref"); opening one blocks, so only regular files are read.
		if !entry.Type().IsRegular() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}

		data, err := os.ReadFile(filepath.Join(sessDir, entry.Name())) //nolint:gosec // G304: a file of logind's own session directory
		if err != nil {
			continue
		}

		props := parseSessionFile(string(data))

		// Only include active graphical sessions.
		sessionType := props["TYPE"]
		active := props["ACTIVE"]
		if (sessionType != "x11" && sessionType != "wayland") || active != "1" {
			continue
		}

		uidStr := props["UID"]
		uid, err := strconv.ParseUint(uidStr, 10, 32)
		if err != nil {
			continue
		}

		// Verify the user's session bus socket exists.
		busPath := filepath.Join(runDir, uidStr, "bus")
		if _, err := os.Stat(busPath); err != nil {
			continue
		}

		// Look up primary GID for the user.
		gid := uint32(uid) // fallback: assume GID == UID
		if u, err := user.LookupId(uidStr); err == nil {
			if g, err := strconv.ParseUint(u.Gid, 10, 32); err == nil {
				gid = uint32(g)
			}
		}

		sessions = append(sessions, session{
			UID:  uint32(uid),
			GID:  gid,
			User: props["USER"],
		})
	}

	return sessions, nil
}

// parseSessionFile parses a systemd session file (KEY=VALUE per line).
func parseSessionFile(content string) map[string]string {
	props := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '='); idx > 0 {
			props[line[:idx]] = line[idx+1:]
		}
	}
	return props
}
