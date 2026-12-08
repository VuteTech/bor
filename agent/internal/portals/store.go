// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package portals

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"

	"github.com/VuteTech/Bor/agent/internal/systemd"
)

// Names of the permission store on a user's session bus.
const (
	storeBusName = "org.freedesktop.impl.portal.PermissionStore"
	storePath    = "/org/freedesktop/impl/portal/PermissionStore"
	storeIface   = "org.freedesktop.impl.portal.PermissionStore"

	systemdBusName = "org.freedesktop.systemd1"
	systemdPath    = "/org/freedesktop/systemd1"
	systemdManager = "org.freedesktop.systemd1.Manager"

	portalBusName     = "org.freedesktop.portal.Desktop"
	portalRequestPath = "/org/freedesktop/portal/desktop/request"
	systemdUnit       = "org.freedesktop.systemd1.Unit"

	// PortalUnit is the user unit of the portal service.
	PortalUnit = "xdg-desktop-portal.service"

	callTimeout = 10 * time.Second
)

// Session is one user's session: the permission store and the user's
// service manager, both on that user's bus.
type Session interface {
	// Lookup returns the permissions of every application for one
	// resource. A table or resource that does not exist yet is empty.
	Lookup(ctx context.Context, table, id string) (map[string][]string, error)
	// SetPermission stores the permissions of one application.
	SetPermission(ctx context.Context, table, id, app string, perms []string) error
	// DeletePermission removes the entry of one application.
	DeletePermission(ctx context.Context, table, id, app string) error
	// PortalPending reports whether an application waits for an answer
	// from the portal, which is the case while a consent dialog is open.
	PortalPending(ctx context.Context) (bool, error)
	// PortalStatus reports the state of the user's portal service.
	PortalStatus(ctx context.Context) (PortalStatus, error)
	// RestartPortal reloads the user's service manager and restarts the
	// portal service if it runs, so it reads its configuration again.
	RestartPortal(ctx context.Context) error
}

// PortalStatus is the state of the portal service in one user session.
type PortalStatus struct {
	// Active is true while the service runs.
	Active bool
	// Since is when the service last became active.
	Since time.Time
	// NeedReload is true when the unit or its drop-ins changed on disk
	// after the user's service manager loaded them.
	NeedReload bool
}

// Sessions provides the sessions of the users logged in on the node.
type Sessions interface {
	// List returns the users with a running session bus.
	List(ctx context.Context) []systemd.UserSession
	// Open returns the session of one of them. The provider owns the
	// connection.
	Open(ctx context.Context, user systemd.UserSession) (Session, error)
}

// ChangeFunc is called when a permission store entry changes in a user's
// session, whoever changed it.
type ChangeFunc func(uid uint32, table, id string)

type busSession struct {
	conn *dbus.Conn
}

func (s *busSession) store() dbus.BusObject {
	return s.conn.Object(storeBusName, dbus.ObjectPath(storePath))
}

// noEntry reports whether err is the store's answer for a table or a
// resource that does not exist yet.
func noEntry(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "No entry for") || strings.Contains(msg, "NotFound")
}

func (s *busSession) Lookup(ctx context.Context, table, id string) (map[string][]string, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var perms map[string][]string
	var data dbus.Variant
	err := s.store().CallWithContext(ctx, storeIface+".Lookup", 0, table, id).Store(&perms, &data)
	if noEntry(err) {
		return map[string][]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("permission store lookup %s/%s: %w", table, id, err)
	}
	if perms == nil {
		perms = map[string][]string{}
	}
	return perms, nil
}

func (s *busSession) SetPermission(ctx context.Context, table, id, app string, perms []string) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	if perms == nil {
		perms = []string{}
	}
	if err := s.store().CallWithContext(ctx, storeIface+".SetPermission", 0, table, true, id, app, perms).Err; err != nil {
		return fmt.Errorf("permission store set %s/%s for %q: %w", table, id, app, err)
	}
	return nil
}

func (s *busSession) DeletePermission(ctx context.Context, table, id, app string) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	err := s.store().CallWithContext(ctx, storeIface+".DeletePermission", 0, table, id, app).Err
	if err != nil && !noEntry(err) {
		return fmt.Errorf("permission store delete %s/%s for %q: %w", table, id, app, err)
	}
	return nil
}

// PortalPending looks for request objects of the portal. The service is
// only asked when it runs, so the question does not start it.
func (s *busSession) PortalPending(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var owned bool
	if err := s.conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, portalBusName).Store(&owned); err != nil {
		return false, fmt.Errorf("look for the portal: %w", err)
	}
	if !owned {
		return false, nil
	}
	var doc string
	obj := s.conn.Object(portalBusName, dbus.ObjectPath(portalRequestPath))
	if err := obj.CallWithContext(ctx, "org.freedesktop.DBus.Introspectable.Introspect", 0).Store(&doc); err != nil {
		// No object at the path: no request is open.
		return false, nil //nolint:nilerr // an unknown object is the answer "none"
	}
	var node introspect.Node
	if err := xml.Unmarshal([]byte(doc), &node); err != nil {
		return false, fmt.Errorf("read the portal's requests: %w", err)
	}
	return len(node.Children) > 0, nil
}

func (s *busSession) PortalStatus(ctx context.Context) (PortalStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var st PortalStatus
	mgr := s.conn.Object(systemdBusName, dbus.ObjectPath(systemdPath))
	var unitPath dbus.ObjectPath
	if err := mgr.CallWithContext(ctx, systemdManager+".LoadUnit", 0, PortalUnit).Store(&unitPath); err != nil {
		return st, fmt.Errorf("load %s: %w", PortalUnit, err)
	}
	var props map[string]dbus.Variant
	unit := s.conn.Object(systemdBusName, unitPath)
	if err := unit.CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", 0, systemdUnit).Store(&props); err != nil {
		return st, fmt.Errorf("read %s: %w", PortalUnit, err)
	}
	if v, ok := props["ActiveState"].Value().(string); ok {
		st.Active = v == "active" || v == "reloading" || v == "activating"
	}
	if v, ok := props["ActiveEnterTimestamp"].Value().(uint64); ok && v > 0 {
		st.Since = time.UnixMicro(int64(v)) //nolint:gosec // G115: a timestamp in microseconds fits int64
	}
	if v, ok := props["NeedDaemonReload"].Value().(bool); ok {
		st.NeedReload = v
	}
	return st, nil
}

func (s *busSession) RestartPortal(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	mgr := s.conn.Object(systemdBusName, dbus.ObjectPath(systemdPath))
	if err := mgr.CallWithContext(ctx, systemdManager+".Reload", 0).Err; err != nil {
		return fmt.Errorf("reload user manager: %w", err)
	}
	var job dbus.ObjectPath
	if err := mgr.CallWithContext(ctx, systemdManager+".TryRestartUnit", 0, PortalUnit, "replace").Store(&job); err != nil {
		return fmt.Errorf("restart %s: %w", PortalUnit, err)
	}
	return nil
}

// BridgeSessions is the Sessions over one stdio-bridge connection per
// user, reconnected when lost.
type BridgeSessions struct {
	// RunDir is where user runtime directories live (default /run/user).
	RunDir string
	// Bridge is the systemd-stdio-bridge executable (default from PATH).
	Bridge string
	// OnChange, when set, is called for every change in a user's
	// permission store.
	OnChange ChangeFunc

	mu    sync.Mutex
	conns map[uint32]*dbus.Conn
}

// List implements Sessions.
func (b *BridgeSessions) List(context.Context) []systemd.UserSession {
	return systemd.ListUserSessions(b.RunDir)
}

// Open implements Sessions.
func (b *BridgeSessions) Open(ctx context.Context, user systemd.UserSession) (Session, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conns == nil {
		b.conns = map[uint32]*dbus.Conn{}
	}
	if c := b.conns[user.UID]; c != nil {
		if c.Connected() {
			return &busSession{conn: c}, nil
		}
		_ = c.Close()
		delete(b.conns, user.UID)
	}
	conn, err := systemd.DialUserBus(user, b.Bridge)
	if err != nil {
		return nil, err
	}
	if b.OnChange != nil {
		if err := b.watch(ctx, conn, user.UID); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	b.conns[user.UID] = conn
	return &busSession{conn: conn}, nil
}

// watch subscribes to the store's Changed signal on one connection.
func (b *BridgeSessions) watch(ctx context.Context, conn *dbus.Conn, uid uint32) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	if err := conn.AddMatchSignalContext(ctx,
		dbus.WithMatchObjectPath(dbus.ObjectPath(storePath)),
		dbus.WithMatchInterface(storeIface),
		dbus.WithMatchMember("Changed"),
	); err != nil {
		return fmt.Errorf("watch permission store of uid %d: %w", uid, err)
	}
	ch := make(chan *dbus.Signal, 64)
	conn.Signal(ch)
	onChange := b.OnChange
	go func() {
		// The channel is closed when the connection ends.
		for sig := range ch {
			if sig.Name != storeIface+".Changed" || len(sig.Body) < 2 {
				continue
			}
			table, _ := sig.Body[0].(string)
			id, _ := sig.Body[1].(string)
			onChange(uid, table, id)
		}
	}()
	return nil
}

// Close ends every connection.
func (b *BridgeSessions) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for uid, c := range b.conns {
		_ = c.Close()
		delete(b.conns, uid)
	}
}
