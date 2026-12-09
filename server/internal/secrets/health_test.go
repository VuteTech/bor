// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package secrets

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/VuteTech/Bor/server/internal/escrow"
)

// meetingBackend answers Health only once all its peers are asked too,
// which backends asked one after another never are.
type meetingBackend struct {
	Backend
	name    string
	arrived *sync.WaitGroup
	all     <-chan struct{}
}

func (b *meetingBackend) Name() string { return b.name }

func (b *meetingBackend) Health(ctx context.Context) error {
	b.arrived.Done()
	select {
	case <-b.all:
		return errors.New(b.name + " is down")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestHealthAsksTheBackendsAtTheSameTime(t *testing.T) {
	var arrived sync.WaitGroup
	arrived.Add(2)
	all := make(chan struct{})
	go func() {
		arrived.Wait()
		close(all)
	}()
	builtin := NewBuiltinBackend(escrow.NewService(nil))
	st, err := NewStore(newMemRepo(), BackendBuiltin, builtin,
		&meetingBackend{Backend: builtin, name: BackendVaultTransit, arrived: &arrived, all: all},
		&meetingBackend{Backend: builtin, name: BackendVaultKV, arrived: &arrived, all: all})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := st.Health(ctx)
	for _, name := range []string{BackendVaultTransit, BackendVaultKV} {
		if want := name + " is down"; got[name] != want {
			t.Errorf("%s: got %q, want %q", name, got[name], want)
		}
	}
	if _, ok := got[BackendBuiltin]; !ok {
		t.Error("the builtin backend is missing from the report")
	}
}

func TestWritesReturnTheTimesOfTheRecord(t *testing.T) {
	st, _ := newTestStore(t)
	ctx := context.Background()
	acc := Access{User: "admin", Global: true}
	rec, err := st.Create(ctx, acc, &CreateInput{Name: "wifi", Kind: "passphrase", Value: NewValue("first-value")})
	if err != nil {
		t.Fatal(err)
	}
	if rec.CreatedAt.IsZero() || rec.UpdatedAt.IsZero() {
		t.Fatalf("create: times not set: %v %v", rec.CreatedAt, rec.UpdatedAt)
	}
	created := rec.UpdatedAt
	time.Sleep(2 * time.Millisecond)
	rec, err = st.Replace(ctx, acc, rec.ID, NewValue("second-value"))
	if err != nil {
		t.Fatal(err)
	}
	if !rec.UpdatedAt.After(created) {
		t.Errorf("replace: the time of the change did not move: %v", rec.UpdatedAt)
	}
	replaced := rec.UpdatedAt
	time.Sleep(2 * time.Millisecond)
	name := "office wifi"
	rec, err = st.Update(ctx, acc, rec.ID, UpdateInput{Name: &name})
	if err != nil {
		t.Fatal(err)
	}
	if !rec.UpdatedAt.After(replaced) {
		t.Errorf("update: the time of the change did not move: %v", rec.UpdatedAt)
	}
}
