// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package notify

import (
	"os"
	"strconv"
	"testing"
)

// TestLiveAlert shows a real notification on the session bus of the user
// running the test, through systemd-stdio-bridge, and replaces it once.
// Skipped unless BOR_NOTIFY_LIVE=1, because it needs a graphical session
// with a notification service. Run as root it notifies the user of the
// first active graphical session, the way the agent does.
func TestLiveAlert(t *testing.T) {
	if os.Getenv("BOR_NOTIFY_LIVE") != "1" {
		t.Skip("set BOR_NOTIFY_LIVE=1 to show a notification in the local session")
	}
	target := AlertTarget{
		UID:       uint32(os.Getuid()), //nolint:gosec // G115: a uid fits
		GID:       uint32(os.Getgid()), //nolint:gosec // G115: a gid fits
		Summary:   "Bor test notification",
		Body:      "Sent over the session bus without notify-send.",
		AppName:   "Bor Policy Agent",
		TimeoutMS: 4000,
	}
	if os.Geteuid() == 0 {
		sessions, err := activeGraphicalSessions()
		if err != nil || len(sessions) == 0 {
			t.Skipf("no active graphical session: %v", err)
		}
		target.UID, target.GID, target.User = sessions[0].UID, sessions[0].GID, sessions[0].User
	}
	// BOR_NOTIFY_LIVE_TIMEOUT_MS overrides the expiry; 0 keeps the popup
	// until it is dismissed.
	if v := os.Getenv("BOR_NOTIFY_LIVE_TIMEOUT_MS"); v != "" {
		ms, perr := strconv.Atoi(v)
		if perr != nil {
			t.Fatalf("BOR_NOTIFY_LIVE_TIMEOUT_MS: %v", perr)
		}
		target.TimeoutMS = ms
	}
	id, err := SendAlert(&target)
	if err != nil {
		t.Fatalf("SendAlert: %v", err)
	}
	if id == 0 {
		t.Fatal("the notification service returned no id")
	}
	target.ReplaceID = id
	target.Body = "Replaced in place."
	second, err := SendAlert(&target)
	if err != nil {
		t.Fatalf("SendAlert (replace): %v", err)
	}
	if second != id {
		t.Errorf("replacing notification %d gave id %d", id, second)
	}
	t.Logf("notification %d shown and replaced", id)
}

// TestLiveKDEReconfigure sends the reconfigure calls to the Plasma session
// of the first active graphical user. Skipped unless BOR_NOTIFY_LIVE_KDE=1
// and the test runs as root on a node with a KDE Plasma session.
func TestLiveKDEReconfigure(t *testing.T) {
	if os.Getenv("BOR_NOTIFY_LIVE_KDE") != "1" {
		t.Skip("set BOR_NOTIFY_LIVE_KDE=1 to send reconfigure calls to the local Plasma session")
	}
	sessions, err := activeGraphicalSessions()
	if err != nil || len(sessions) == 0 {
		t.Skipf("no active graphical session: %v", err)
	}
	s := sessions[0]
	bus, err := connect(s)
	if err != nil {
		t.Fatalf("session bus of %s: %v", s.User, err)
	}
	if bus == nil {
		t.Skip("systemd-stdio-bridge is not installed")
	}
	defer func() { _ = bus.Close() }()
	for _, target := range [][3]string{
		{"org.kde.KWin", "/KWin", "org.kde.KWin.reconfigure"},
		{"org.kde.plasmashell", "/PlasmaShell", "org.kde.PlasmaShell.refreshCurrentDesktop"},
		{"org.kde.screensaver", "/ScreenSaver", "org.kde.screensaver.configure"},
	} {
		switch err := call(bus, s, target[0], target[1], target[2]); {
		case isUnknownMethod(err):
			t.Logf("%s: not offered by this desktop", target[2])
		case err != nil:
			t.Errorf("%s: %v", target[2], err)
		default:
			t.Logf("%s: ok", target[2])
		}
	}
}
