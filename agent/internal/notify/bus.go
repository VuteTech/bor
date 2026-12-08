// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package notify

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/VuteTech/Bor/agent/internal/systemd"
)

const (
	notificationsDest  = "org.freedesktop.Notifications"
	notificationsPath  = "/org/freedesktop/Notifications"
	notificationsIface = "org.freedesktop.Notifications"
)

// callTimeout bounds one call on a user's session bus, so that a
// notification service that does not answer cannot hold up enforcement.
const callTimeout = 5 * time.Second

// Urgency levels of the desktop notification specification.
const (
	urgencyNormal   byte = 1
	urgencyCritical byte = 2
)

// notification is one call of org.freedesktop.Notifications.Notify.
type notification struct {
	AppName string
	Icon    string
	Summary string
	Body    string
	// ReplacesID is the notification to update in place; 0 shows a new one.
	ReplacesID uint32
	Urgency    byte
	// TimeoutMS is the expiry in milliseconds: 0 never expires, -1 leaves
	// it to the notification service.
	TimeoutMS int32
}

// sessionBus is a connection to a user's session bus.
type sessionBus interface {
	Object(dest string, path dbus.ObjectPath) dbus.BusObject
	Close() error
}

// openSessionBus connects to the session bus of a user. The bus accepts
// its owner only, so the connection runs through systemd-stdio-bridge
// started as that user; closing the connection ends the bridge. Tests
// replace it.
var openSessionBus = func(s session) (sessionBus, error) {
	return systemd.DialUserBus(systemd.UserSession{UID: s.UID, GID: s.GID, User: s.User}, "")
}

var bridgeMissingOnce sync.Once

// connect opens the session bus of s. On a node without
// systemd-stdio-bridge it returns nil and no error, and the callers fall
// back to the gdbus and dbus-send commands.
func connect(s session) (sessionBus, error) {
	bus, err := openSessionBus(s)
	if err == nil {
		return bus, nil
	}
	if errors.Is(err, exec.ErrNotFound) {
		bridgeMissingOnce.Do(func() {
			log.Printf("notify: %s is not installed; using the gdbus and dbus-send commands instead", systemd.DefaultStdioBridge)
		})
		return nil, nil
	}
	return nil, err
}

// send shows n through the notification service behind obj and returns
// the id of the notification, which a later call passes as ReplacesID.
func send(ctx context.Context, obj dbus.BusObject, n *notification) (uint32, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	hints := map[string]dbus.Variant{"urgency": dbus.MakeVariant(n.Urgency)}
	var id uint32
	err := obj.CallWithContext(ctx, notificationsIface+".Notify", 0,
		n.AppName, n.ReplacesID, n.Icon, n.Summary, n.Body, []string{}, hints, n.TimeoutMS).Store(&id)
	if err != nil {
		return 0, fmt.Errorf("notify %s: %w", notificationsDest, err)
	}
	return id, nil
}

// deliver shows n to the user of s over bus, or with gdbus when there is
// no bus connection.
func deliver(bus sessionBus, s session, n *notification) (uint32, error) {
	if bus == nil {
		return sendViaGdbus(s, n)
	}
	return send(context.Background(), bus.Object(notificationsDest, notificationsPath), n)
}

// call invokes a method without arguments on the session bus of s, or
// with dbus-send when there is no bus connection.
func call(bus sessionBus, s session, dest, objectPath, method string) error {
	if bus == nil {
		return dbusCall(s, dest, objectPath, method)
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	return bus.Object(dest, dbus.ObjectPath(objectPath)).CallWithContext(ctx, method, 0).Err
}

// gdbusIDRE extracts the notification id from gdbus output "(uint32 7,)".
var gdbusIDRE = regexp.MustCompile(`uint32 (\d+)`)

// sendViaGdbus shows n with the gdbus command run as the user. It serves
// nodes without systemd-stdio-bridge only.
func sendViaGdbus(s session, n *notification) (uint32, error) {
	timeout := n.TimeoutMS
	if timeout < 0 {
		timeout = 0 // gdbus takes a leading "-" for an option
	}
	out, err := runAsUserOutput(s, "gdbus", "call", "--session",
		"--dest", notificationsDest,
		"--object-path", notificationsPath,
		"--method", notificationsIface+".Notify",
		n.AppName,
		strconv.FormatUint(uint64(n.ReplacesID), 10),
		n.Icon,
		n.Summary,
		n.Body,
		"[]",
		fmt.Sprintf("{'urgency': <byte %d>}", n.Urgency),
		strconv.FormatInt(int64(timeout), 10),
	)
	if err != nil {
		return 0, err
	}
	if m := gdbusIDRE.FindStringSubmatch(strings.TrimSpace(out)); m != nil {
		if id, perr := strconv.ParseUint(m[1], 10, 32); perr == nil {
			return uint32(id), nil
		}
	}
	return 0, nil
}

// dbusCall sends a D-Bus method call via dbus-send running as the target
// user. It serves nodes without systemd-stdio-bridge only.
func dbusCall(s session, dest, objectPath, method string) error {
	return runAsUser(s, "dbus-send",
		"--session",
		"--type=method_call",
		"--dest="+dest,
		objectPath,
		method,
	)
}
