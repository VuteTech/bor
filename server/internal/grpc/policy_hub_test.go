// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"fmt"
	"testing"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func makeTestPolicy(id, name string) *pb.Policy {
	return &pb.Policy{
		Id:        id,
		Name:      name,
		Type:      "Firefox",
		Content:   `{"DisableAppUpdate": true}`,
		Version:   1,
		CreatedAt: timestamppb.Now(),
		UpdatedAt: timestamppb.Now(),
		Enabled:   true,
	}
}

func TestPolicyHub_RevisionStartsAtZero(t *testing.T) {
	hub := NewPolicyHub()
	if got := hub.Revision(); got != 0 {
		t.Errorf("initial revision = %d, want 0", got)
	}
}

func TestPolicyHub_PublishIncrementsRevision(t *testing.T) {
	hub := NewPolicyHub()

	hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p1", "Policy 1"))
	if got := hub.Revision(); got != 1 {
		t.Errorf("revision after 1 publish = %d, want 1", got)
	}

	hub.Publish(pb.PolicyUpdate_UPDATED, makeTestPolicy("p1", "Policy 1"))
	if got := hub.Revision(); got != 2 {
		t.Errorf("revision after 2 publishes = %d, want 2", got)
	}
}

func TestPolicyHub_EventsSince_AllEvents(t *testing.T) {
	hub := NewPolicyHub()

	hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p1", "Policy 1"))
	hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p2", "Policy 2"))
	hub.Publish(pb.PolicyUpdate_UPDATED, makeTestPolicy("p1", "Policy 1 v2"))

	events := hub.EventsSince(0)
	if len(events) != 3 {
		t.Fatalf("EventsSince(0) returned %d events, want 3", len(events))
	}

	if events[0].Revision != 1 || events[1].Revision != 2 || events[2].Revision != 3 {
		t.Errorf("unexpected revisions: %d, %d, %d", events[0].Revision, events[1].Revision, events[2].Revision)
	}
}

func TestPolicyHub_EventsSince_Partial(t *testing.T) {
	hub := NewPolicyHub()

	hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p1", "Policy 1"))
	hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p2", "Policy 2"))
	hub.Publish(pb.PolicyUpdate_UPDATED, makeTestPolicy("p1", "Policy 1 v2"))

	events := hub.EventsSince(1)
	if len(events) != 2 {
		t.Fatalf("EventsSince(1) returned %d events, want 2", len(events))
	}

	if events[0].Revision != 2 {
		t.Errorf("first delta event revision = %d, want 2", events[0].Revision)
	}
}

func TestPolicyHub_EventsSince_UpToDate(t *testing.T) {
	hub := NewPolicyHub()

	hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p1", "Policy 1"))

	events := hub.EventsSince(1)
	if len(events) != 0 {
		t.Fatalf("EventsSince(current) returned %d events, want 0", len(events))
	}
}

func TestPolicyHub_EventsSince_EmptyHub(t *testing.T) {
	hub := NewPolicyHub()

	// Up-to-date on empty hub.
	events := hub.EventsSince(0)
	if len(events) != 0 {
		t.Fatalf("EventsSince(0) on empty hub returned %d events, want 0", len(events))
	}
}

func TestPolicyHub_EventsSince_Compacted(t *testing.T) {
	hub := NewPolicyHub()
	// Use a small log size to force compaction.
	hub.maxLogSize = 5

	for i := 0; i < 10; i++ {
		hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p", "P"))
	}

	// Asking for revision 0 should return nil because early events
	// were compacted away.
	events := hub.EventsSince(0)
	if events != nil {
		t.Fatalf("EventsSince(0) after compaction should return nil, got %d events", len(events))
	}

	// Asking for a recent revision should still work.
	events = hub.EventsSince(hub.Revision() - 1)
	if events == nil {
		t.Fatal("EventsSince(recent) after compaction should not return nil")
	}
}

func TestPolicyHub_Subscribe_ReceivesPublishedEvents(t *testing.T) {
	hub := NewPolicyHub()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch, unsub := hub.Subscribe(ctx, "")
	defer unsub()

	p := makeTestPolicy("p1", "Policy 1")
	hub.Publish(pb.PolicyUpdate_CREATED, p)

	select {
	case ev := <-ch:
		if ev.update.Revision != 1 {
			t.Errorf("received event revision = %d, want 1", ev.update.Revision)
		}
		if ev.update.Type != pb.PolicyUpdate_CREATED {
			t.Errorf("received event type = %v, want CREATED", ev.update.Type)
		}
		if ev.update.Policy.GetId() != "p1" {
			t.Errorf("received policy id = %q, want p1", ev.update.Policy.GetId())
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for event")
	}
}

func TestPolicyHub_Subscribe_UnsubStopsDelivery(t *testing.T) {
	hub := NewPolicyHub()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch, unsub := hub.Subscribe(ctx, "")

	// Unsubscribe immediately.
	unsub()

	hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p1", "Policy 1"))

	select {
	case <-ch:
		t.Fatal("received event after unsubscribe")
	case <-time.After(100 * time.Millisecond):
		// expected
	}
}

func TestPolicyHub_MultipleSubscribers(t *testing.T) {
	hub := NewPolicyHub()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch1, unsub1 := hub.Subscribe(ctx, "")
	defer unsub1()
	ch2, unsub2 := hub.Subscribe(ctx, "")
	defer unsub2()

	hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p1", "Policy 1"))

	for _, ch := range []<-chan *hubEvent{ch1, ch2} {
		select {
		case ev := <-ch:
			if ev.update.Revision != 1 {
				t.Errorf("subscriber got revision %d, want 1", ev.update.Revision)
			}
		case <-time.After(time.Second):
			t.Fatal("subscriber timed out")
		}
	}
}

func TestPolicyHub_EventTypes(t *testing.T) {
	hub := NewPolicyHub()

	tests := []struct {
		updateType pb.PolicyUpdate_UpdateType
	}{
		{pb.PolicyUpdate_CREATED},
		{pb.PolicyUpdate_UPDATED},
		{pb.PolicyUpdate_DELETED},
		{pb.PolicyUpdate_SNAPSHOT},
	}

	for _, tt := range tests {
		hub.Publish(tt.updateType, makeTestPolicy("p", "P"))
	}

	events := hub.EventsSince(0)
	if len(events) != 4 {
		t.Fatalf("got %d events, want 4", len(events))
	}

	for i, tt := range tests {
		if events[i].Type != tt.updateType {
			t.Errorf("event %d type = %v, want %v", i, events[i].Type, tt.updateType)
		}
	}
}

func TestPolicyHub_ConcurrentPublishAndSubscribe(t *testing.T) {
	hub := NewPolicyHub()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch, unsub := hub.Subscribe(ctx, "")
	defer unsub()

	const numEvents = 50
	done := make(chan struct{})

	// Receive in a goroutine to keep up with the publisher.
	received := make(chan int, 1)
	go func() {
		count := 0
		for {
			select {
			case <-ch:
				count++
				if count == numEvents {
					received <- count
					return
				}
			case <-time.After(2 * time.Second):
				received <- count
				return
			}
		}
	}()

	for i := 0; i < numEvents; i++ {
		hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p", "P"))
	}
	close(done)

	count := <-received
	if count != numEvents {
		t.Errorf("received %d events, want %d", count, numEvents)
	}
}

func TestPolicyHub_PublishResync_IncrementsRevision(t *testing.T) {
	hub := NewPolicyHub()

	hub.PublishResync()
	if got := hub.Revision(); got != 1 {
		t.Errorf("revision after PublishResync = %d, want 1", got)
	}
}

func TestPolicyHub_PublishResync_IsResyncSignal(t *testing.T) {
	hub := NewPolicyHub()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch, unsub := hub.Subscribe(ctx, "")
	defer unsub()

	hub.PublishResync()

	select {
	case ev := <-ch:
		if !IsResyncSignal(ev.update) {
			t.Error("PublishResync event should be identified as resync signal")
		}
		if ev.update.Policy != nil {
			t.Error("resync signal should have nil policy")
		}
		if ev.update.Type != pb.PolicyUpdate_SNAPSHOT {
			t.Errorf("resync signal type = %v, want SNAPSHOT", ev.update.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for resync event")
	}
}

func TestIsResyncSignal_RegularEventsAreNotResync(t *testing.T) {
	tests := []struct {
		name string
		ev   *pb.PolicyUpdate
		want bool
	}{
		{
			name: "SNAPSHOT with policy is not resync",
			ev: &pb.PolicyUpdate{
				Type:   pb.PolicyUpdate_SNAPSHOT,
				Policy: makeTestPolicy("p1", "Policy 1"),
			},
			want: false,
		},
		{
			name: "CREATED is not resync",
			ev: &pb.PolicyUpdate{
				Type:   pb.PolicyUpdate_CREATED,
				Policy: makeTestPolicy("p1", "Policy 1"),
			},
			want: false,
		},
		{
			name: "UPDATED is not resync",
			ev: &pb.PolicyUpdate{
				Type: pb.PolicyUpdate_UPDATED,
			},
			want: false,
		},
		{
			name: "SNAPSHOT with nil policy is resync",
			ev: &pb.PolicyUpdate{
				Type:   pb.PolicyUpdate_SNAPSHOT,
				Policy: nil,
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsResyncSignal(tt.ev); got != tt.want {
				t.Errorf("IsResyncSignal() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPolicyHub_PublishResync_SubscriberReceivesSignal(t *testing.T) {
	hub := NewPolicyHub()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Publish some regular events first.
	hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p1", "Policy 1"))
	hub.Publish(pb.PolicyUpdate_UPDATED, makeTestPolicy("p1", "Policy 1 v2"))

	ch, unsub := hub.Subscribe(ctx, "")
	defer unsub()

	// Then publish a resync.
	hub.PublishResync()

	select {
	case ev := <-ch:
		if !IsResyncSignal(ev.update) {
			t.Error("expected resync signal, got regular event")
		}
		if ev.update.Revision != 3 {
			t.Errorf("resync revision = %d, want 3", ev.update.Revision)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for resync event")
	}
}

func TestPolicyHub_SendResync_TargetsOneClient(t *testing.T) {
	hub := NewPolicyHub()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	chA, unsubA := hub.Subscribe(ctx, "node-a")
	defer unsubA()
	chB, unsubB := hub.Subscribe(ctx, "node-b")
	defer unsubB()

	if hub.SendResync("node-c") {
		t.Error("SendResync to an unknown client should return false")
	}
	if !hub.SendResync("node-a") {
		t.Fatal("SendResync to a connected client should return true")
	}

	select {
	case ev := <-chA:
		if !IsResyncSignal(ev.update) {
			t.Errorf("node-a got %v, want a resync signal", ev.update.Type)
		}
		if len(ev.affectedGroupIDs) != 0 {
			t.Errorf("a targeted resync must not carry group filters, got %v", ev.affectedGroupIDs)
		}
	case <-time.After(time.Second):
		t.Fatal("node-a did not receive the resync")
	}
	select {
	case ev := <-chB:
		t.Errorf("node-b must not receive a resync addressed to node-a, got %v", ev.update.Type)
	case <-time.After(50 * time.Millisecond):
	}
	if hub.Revision() != 0 {
		t.Errorf("a targeted resync must not advance the revision, got %d", hub.Revision())
	}
}

// fakeRevisionStore is an in-memory RevisionStore for tests. Like the
// database implementation, it only ever raises the stored high-water mark.
type fakeRevisionStore struct {
	revision int64
	loadErr  error
	saveErr  error
	saves    int
}

func (f *fakeRevisionStore) LoadRevision(_ context.Context) (int64, error) {
	if f.loadErr != nil {
		return 0, f.loadErr
	}
	return f.revision, nil
}

func (f *fakeRevisionStore) SaveRevision(_ context.Context, revision int64) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.saves++
	if revision > f.revision {
		f.revision = revision
	}
	return nil
}

func TestNewPersistentPolicyHub_SeedsRevisionFromStore(t *testing.T) {
	store := &fakeRevisionStore{revision: 42}

	hub, err := NewPersistentPolicyHub(context.Background(), store)
	if err != nil {
		t.Fatalf("NewPersistentPolicyHub() error = %v", err)
	}
	if got := hub.Revision(); got != 42 {
		t.Errorf("seeded revision = %d, want 42", got)
	}

	hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p1", "Policy 1"))
	if got := hub.Revision(); got != 43 {
		t.Errorf("revision after publish = %d, want 43", got)
	}
	if store.revision != 43 {
		t.Errorf("persisted revision = %d, want 43", store.revision)
	}
	if store.saves != 1 {
		t.Errorf("SaveRevision calls = %d, want 1", store.saves)
	}
}

func TestNewPersistentPolicyHub_LoadErrorFails(t *testing.T) {
	store := &fakeRevisionStore{loadErr: context.DeadlineExceeded}

	if _, err := NewPersistentPolicyHub(context.Background(), store); err == nil {
		t.Error("NewPersistentPolicyHub() should fail when the store cannot be read")
	}
}

func TestNewPersistentPolicyHub_SaveErrorStillDelivers(t *testing.T) {
	store := &fakeRevisionStore{saveErr: context.DeadlineExceeded}

	hub, err := NewPersistentPolicyHub(context.Background(), store)
	if err != nil {
		t.Fatalf("NewPersistentPolicyHub() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, unsub := hub.Subscribe(ctx, "")
	defer unsub()

	hub.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p1", "Policy 1"))

	select {
	case ev := <-ch:
		if ev.update.Revision != 1 {
			t.Errorf("revision = %d, want 1", ev.update.Revision)
		}
	case <-time.After(time.Second):
		t.Fatal("event was not delivered after a persistence failure")
	}
}

func TestNewPersistentPolicyHub_RevisionSurvivesRestart(t *testing.T) {
	store := &fakeRevisionStore{}

	// First server lifetime: three events reach revision 3.
	hub1, err := NewPersistentPolicyHub(context.Background(), store)
	if err != nil {
		t.Fatalf("NewPersistentPolicyHub() error = %v", err)
	}
	hub1.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p1", "Policy 1"))
	hub1.Publish(pb.PolicyUpdate_CREATED, makeTestPolicy("p2", "Policy 2"))
	hub1.Publish(pb.PolicyUpdate_UPDATED, makeTestPolicy("p1", "Policy 1 v2"))

	// Simulated restart: a fresh hub seeded from the same store continues
	// counting instead of reusing revisions 1..3 for different events.
	hub2, err := NewPersistentPolicyHub(context.Background(), store)
	if err != nil {
		t.Fatalf("NewPersistentPolicyHub() after restart error = %v", err)
	}
	if got := hub2.Revision(); got != 3 {
		t.Fatalf("revision after restart = %d, want 3", got)
	}

	// An agent that was fully synced before the restart is up to date.
	if events := hub2.EventsSince(3); len(events) != 0 {
		t.Errorf("EventsSince(3) after restart returned %d events, want 0", len(events))
	}

	// A new event continues the sequence and is delta-visible to that agent.
	hub2.Publish(pb.PolicyUpdate_DELETED, makeTestPolicy("p2", "Policy 2"))
	events := hub2.EventsSince(3)
	if len(events) != 1 {
		t.Fatalf("EventsSince(3) returned %d events, want 1", len(events))
	}
	if events[0].Revision != 4 {
		t.Errorf("new event revision = %d, want 4", events[0].Revision)
	}
}

func TestPolicyHub_ApplyResync(t *testing.T) {
	hub := NewPolicyHub()
	events, cancel := hub.Subscribe(context.Background(), "node")
	defer cancel()

	hub.ApplyResync(1, []string{"g1"})
	if ev := <-events; !IsResyncSignal(ev.update) || len(ev.affectedGroupIDs) != 1 {
		t.Fatalf("event %+v, want a resync of g1", ev)
	}
	// A revision seen before, as after catching up.
	hub.ApplyResync(1, []string{"g1"})
	if len(events) != 0 {
		t.Error("a known revision was signalled again")
	}
	// Revisions 2 and 3 are missing: nobody knows which groups they were
	// about, and no delta can be computed across them.
	hub.ApplyResync(4, []string{"g1"})
	if ev := <-events; ev.affectedGroupIDs != nil {
		t.Errorf("groups %v after a gap, want all agents", ev.affectedGroupIDs)
	}
	if hub.Revision() != 4 {
		t.Errorf("revision %d, want 4", hub.Revision())
	}
	if hub.EventsSince(1) != nil {
		t.Error("a delta was computed across missing revisions")
	}
	if got := hub.EventsSince(3); len(got) != 1 {
		t.Errorf("%d events since 3, want 1", len(got))
	}
}

// fakeBus records what the hub hands to the other servers.
type fakeBus struct {
	groups    []string
	forwarded []string
	elsewhere map[string]bool
}

func (b *fakeBus) PublishResync(groupIDs []string) { b.groups = append(b.groups, groupIDs...) }

func (b *fakeBus) ForwardToNode(node string, _ *pb.PolicyUpdate) bool {
	if b.elsewhere[node] {
		b.forwarded = append(b.forwarded, node)
	}
	return b.elsewhere[node]
}

func (b *fakeBus) RequestMetadataElsewhere() int { return len(b.elsewhere) }

func TestPolicyHub_Bus(t *testing.T) {
	hub := NewPolicyHub()
	bus := &fakeBus{elsewhere: map[string]bool{"moved": true}}
	hub.SetBus(bus)
	here, cancelHere := hub.Subscribe(t.Context(), "here")
	defer cancelHere()
	// The dead stream of a node that connected to another server.
	moved, cancelMoved := hub.Subscribe(t.Context(), "moved")
	defer cancelMoved()

	hub.PublishResync("g1")
	if len(here) != 0 || hub.Revision() != 0 || len(bus.groups) != 1 {
		t.Errorf("change: %d events, revision %d, announced %v; want it only announced", len(here), hub.Revision(), bus.groups)
	}
	if !hub.SendResync("moved") || len(moved) != 0 || len(bus.forwarded) != 1 {
		t.Error("an update for a node on another server was not forwarded")
	}
	if !hub.SendResync("here") || len(here) != 1 {
		t.Error("an update for a node on this server was not delivered")
	}
	if n := hub.RequestMetadataFromAll(); n != 3 {
		t.Errorf("metadata requested from %d agents, want 3", n)
	}
}

// A change for one node must reach it also when it is offline: the revision
// is raised, so the node is behind when it connects, and the delta it would
// get holds a resync signal, which makes the server send a snapshot.
func TestPolicyHub_PublishNodeResync(t *testing.T) {
	hub := NewPolicyHub()
	ctx := t.Context()
	other, unsub := hub.Subscribe(ctx, "node-b")
	defer unsub()

	before := hub.Revision()
	if hub.PublishNodeResync("node-a") {
		t.Error("PublishNodeResync reports an offline node as connected")
	}
	if hub.Revision() != before+1 {
		t.Fatalf("revision = %d, want %d", hub.Revision(), before+1)
	}
	events := hub.EventsSince(before)
	if len(events) != 1 || !IsResyncSignal(events[0]) {
		t.Fatalf("events since the change = %v, want one resync signal", events)
	}

	// Other nodes see the event and know that it is not theirs.
	select {
	case ev := <-other:
		if !isNodeResync(ev) || groupsOverlap([]string{"3f0c0d7e-6f0e-4d3c-9d55-0a4f3b3e9d10"}, ev.affectedGroupIDs) {
			t.Errorf("another node would take a snapshot for %v", ev.affectedGroupIDs)
		}
	default:
		t.Fatal("no event")
	}

	// A connected node gets its own signal after it.
	own, unsubOwn := hub.Subscribe(ctx, "node-a")
	defer unsubOwn()
	if !hub.PublishNodeResync("node-a") {
		t.Fatal("PublishNodeResync reports a connected node as offline")
	}
	first, second := <-own, <-own
	if !isNodeResync(first) || isNodeResync(second) || !IsResyncSignal(second.update) {
		t.Errorf("node-a got %v then %v, want the scoped event and then its own signal", first, second)
	}
	if second.update.GetRevision() != hub.Revision() {
		t.Errorf("the signal has revision %d, want %d", second.update.GetRevision(), hub.Revision())
	}
}

func TestIsNodeResync(t *testing.T) {
	for _, tt := range []struct {
		groups []string
		want   bool
	}{
		{nil, false},
		{[]string{"node:a"}, true},
		{[]string{"node:a", "node:b"}, true},
		{[]string{"node:a", "3f0c0d7e-6f0e-4d3c-9d55-0a4f3b3e9d10"}, false},
	} {
		if got := isNodeResync(&hubEvent{affectedGroupIDs: tt.groups}); got != tt.want {
			t.Errorf("isNodeResync(%v) = %v, want %v", tt.groups, got, tt.want)
		}
	}
}

// The stream that a client replaced must not count as its stream any more.
func TestPolicyHub_IsCurrent(t *testing.T) {
	hub := NewPolicyHub()
	ctx := t.Context()
	old, cancelOld := hub.Subscribe(ctx, "node-a")
	if !hub.IsCurrent("node-a", old) {
		t.Fatal("the only stream is not current")
	}
	replacement, cancelNew := hub.Subscribe(ctx, "node-a")
	if hub.IsCurrent("node-a", old) || !hub.IsCurrent("node-a", replacement) {
		t.Error("after a reconnect the old stream is current, or the new one is not")
	}
	cancelOld()
	if !hub.IsCurrent("node-a", replacement) {
		t.Error("the end of the old stream took the new one away")
	}
	cancelNew()
	if hub.IsCurrent("node-a", replacement) {
		t.Error("an ended stream is current")
	}
}

// An agent that reads slowly must not end up with policies that are out of
// date: what does not fit into its queue is made up by a fresh snapshot.
func TestPolicyHub_SlowSubscriberGetsASnapshot(t *testing.T) {
	hub := NewPolicyHub()
	ch, unsub := hub.Subscribe(t.Context(), "slow-node")
	defer unsub()

	// A request to the node waits in the queue, then more policy changes
	// than the queue holds.
	if !hub.DeliverLocal("slow-node", &pb.PolicyUpdate{Type: pb.PolicyUpdate_REMOTE_SHELL_ACCESS}) {
		t.Fatal("the request to the node was not queued")
	}
	for i := range cap(ch) + 10 {
		hub.Publish(pb.PolicyUpdate_UPDATED, makeTestPolicy("p", fmt.Sprintf("version %d", i)))
	}

	var resyncs, requests, contents int
	for {
		select {
		case ev := <-ch:
			switch {
			case IsResyncSignal(ev.update):
				resyncs++
				if len(ev.affectedGroupIDs) != 0 || isNodeResync(ev) {
					t.Error("the snapshot request is limited to some groups")
				}
			case ev.update.GetType() == pb.PolicyUpdate_REMOTE_SHELL_ACCESS:
				requests++
			default:
				contents++
			}
			continue
		default:
		}
		break
	}
	if resyncs == 0 {
		t.Error("no fresh snapshot was requested for the events that were dropped")
	}
	if requests != 1 {
		t.Errorf("%d requests to the node are left, want the 1 that waited", requests)
	}
	if resyncs+contents > cap(ch) {
		t.Errorf("%d events for a queue of %d", resyncs+contents, cap(ch))
	}
}
