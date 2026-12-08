// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package portals

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/VuteTech/Bor/agent/internal/systemd"
)

// FakeSession is an in-memory Session for tests.
type FakeSession struct {
	mu sync.Mutex
	// Perms maps "table/id" to the permissions of each application.
	Perms map[string]map[string][]string
	// Restarts counts RestartPortal calls.
	Restarts int
	// Portal is what PortalStatus reports; RestartPortal updates it.
	Portal PortalStatus
	// Pending is what PortalPending reports; RestartPortal clears it.
	Pending bool
	// Err, when set, fails every call.
	Err error
}

// NewFakeSession returns an empty store.
func NewFakeSession() *FakeSession {
	return &FakeSession{Perms: map[string]map[string][]string{}, Portal: PortalStatus{Active: true}}
}

// Lookup implements Session.
func (f *FakeSession) Lookup(_ context.Context, table, id string) (map[string][]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return nil, f.Err
	}
	out := map[string][]string{}
	for app, p := range f.Perms[table+"/"+id] {
		out[app] = append([]string(nil), p...)
	}
	return out, nil
}

// SetPermission implements Session.
func (f *FakeSession) SetPermission(_ context.Context, table, id, app string, perms []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return f.Err
	}
	key := table + "/" + id
	if f.Perms[key] == nil {
		f.Perms[key] = map[string][]string{}
	}
	f.Perms[key][app] = append([]string(nil), perms...)
	return nil
}

// DeletePermission implements Session.
func (f *FakeSession) DeletePermission(_ context.Context, table, id, app string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return f.Err
	}
	delete(f.Perms[table+"/"+id], app)
	return nil
}

// PortalPending implements Session.
func (f *FakeSession) PortalPending(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Pending, f.Err
}

// PortalStatus implements Session.
func (f *FakeSession) PortalStatus(context.Context) (PortalStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Portal, f.Err
}

// RestartPortal implements Session.
func (f *FakeSession) RestartPortal(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Restarts++
	if f.Err == nil {
		f.Portal.Since = time.Now()
		f.Pending = false
		f.Portal.NeedReload = false
	}
	return f.Err
}

// Get returns the stored permissions of one application.
func (f *FakeSession) Get(table, id, app string) ([]string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.Perms[table+"/"+id][app]
	return p, ok
}

// FakeSessions is an in-memory Sessions for tests.
type FakeSessions struct {
	Users []systemd.UserSession
	// ByUID maps a uid to its session; a user without one cannot be
	// reached, like a user whose bridge does not start.
	ByUID map[uint32]*FakeSession
}

// List implements Sessions.
func (f *FakeSessions) List(context.Context) []systemd.UserSession { return f.Users }

// Open implements Sessions.
func (f *FakeSessions) Open(_ context.Context, user systemd.UserSession) (Session, error) {
	if s, ok := f.ByUID[user.UID]; ok {
		return s, nil
	}
	return nil, fmt.Errorf("no session bus for %s", user)
}
