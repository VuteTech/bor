// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"log"
	"strings"
	"sync"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// defaultEventLogSize is the maximum number of events kept in the
// ring buffer for delta computation. Events beyond this are compacted
// (dropped), forcing reconnecting clients to do a full snapshot.
const defaultEventLogSize = 1000

// hubEvent is an internal event that carries a pb.PolicyUpdate along with
// routing metadata used by the streaming handler to decide whether to
// forward the event to a specific connected agent.
type hubEvent struct {
	update           *pb.PolicyUpdate
	affectedGroupIDs []string // nil/empty = broadcast to all agents
}

// RevisionStore persists the hub's revision high-water mark so revision
// numbers stay monotonic across server restarts. Implemented by
// database.PolicyHubStateRepository.
type RevisionStore interface {
	LoadRevision(ctx context.Context) (int64, error)
	SaveRevision(ctx context.Context, revision int64) error
}

// Bus connects the hubs of several servers on one database (ext.Cluster
// implements it).
type Bus interface {
	// PublishResync announces a change to every server. The hub of each,
	// this one included, gets it through ApplyResync.
	PublishResync(groupIDs []string)
	// ForwardToNode hands an update to the server an agent is connected
	// to; false when that is no other server, or the update needs an
	// answer here.
	ForwardToNode(nodeName string, update *pb.PolicyUpdate) bool
	// RequestMetadataElsewhere asks the agents of the other servers for a
	// heartbeat and returns their number.
	RequestMetadataElsewhere() int
}

// PolicyHub is an in-process publish/subscribe hub that tracks policy
// change events and fans them out to connected gRPC streaming clients.
//
// It maintains:
//   - a monotonically increasing revision counter,
//   - a bounded ring buffer of past events (for delta sync),
//   - a set of subscriber channels (one per streaming client), and
//   - a per-client channel map for targeted dispatch.
type PolicyHub struct {
	mu          sync.RWMutex
	revision    int64
	eventLog    []*pb.PolicyUpdate
	maxLogSize  int
	subscribers map[chan *hubEvent]struct{}
	clients     map[string]chan *hubEvent // clientID → channel
	store       RevisionStore             // nil = revision is not persisted
	bus         Bus                       // nil = this server runs alone
}

// NewPolicyHub creates a ready-to-use PolicyHub whose revision counter starts
// at zero and is not persisted. Production code uses NewPersistentPolicyHub.
func NewPolicyHub() *PolicyHub {
	return &PolicyHub{
		maxLogSize:  defaultEventLogSize,
		subscribers: make(map[chan *hubEvent]struct{}),
		clients:     make(map[string]chan *hubEvent),
	}
}

// NewPersistentPolicyHub creates a PolicyHub whose revision counter is seeded
// from store and persisted back on every publish. Without this, the counter
// would restart at zero after a server restart and revision numbers already
// handed to agents would be reused for different events; an agent whose
// last-known revision falls inside the reused range would then be served a
// delta that silently skips events.
func NewPersistentPolicyHub(ctx context.Context, store RevisionStore) (*PolicyHub, error) {
	revision, err := store.LoadRevision(ctx)
	if err != nil {
		return nil, err
	}
	h := NewPolicyHub()
	h.revision = revision
	h.store = store
	return h, nil
}

// SetBus connects the hub to other servers.
func (h *PolicyHub) SetBus(bus Bus) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.bus = bus
}

func (h *PolicyHub) connectedBus() Bus {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.bus
}

// Revision returns the current revision (thread-safe).
func (h *PolicyHub) Revision() int64 {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.revision
}

// publish is the internal broadcast method. It bumps the revision,
// appends to the event log, and fans out to all subscribers.
// affectedGroupIDs is forwarded to subscribers for per-agent filtering;
// it is NOT stored in the event log (log is used for delta catch-up only).
//
// With a bus the change is announced to all servers as a resync: the
// revision comes from the database and the event arrives in ApplyResync.
func (h *PolicyHub) publish(updateType pb.PolicyUpdate_UpdateType, policy *pb.Policy, affectedGroupIDs []string) {
	if bus := h.connectedBus(); bus != nil {
		bus.PublishResync(affectedGroupIDs)
		return
	}

	h.mu.Lock()
	protoUpdate := &pb.PolicyUpdate{
		Type:     updateType,
		Policy:   policy,
		Revision: h.revision + 1,
	}
	subs := h.recordLocked(protoUpdate)
	h.mu.Unlock()

	// Persist the new high-water mark before fan-out, so an agent can never
	// observe a revision number that is not durable yet (a crash would reuse
	// it for different events). On failure the event is still delivered:
	// dropping it would desync every connected agent, which is worse than
	// the narrow reuse window (a persistence failure followed by a crash).
	if h.store != nil {
		if err := h.store.SaveRevision(context.Background(), protoUpdate.Revision); err != nil {
			log.Printf("policy_hub: failed to persist revision %d: %v", protoUpdate.Revision, err)
		}
	}

	fanOut(subs, &hubEvent{update: protoUpdate, affectedGroupIDs: affectedGroupIDs})
}

// ApplyResync takes over a revision another hub, or this one, announced on
// the bus, and signals the connected agents like PublishResync. Revisions
// this hub has seen are ignored. When revisions in between are missing,
// what they were about is unknown: every agent is signalled, and agents
// that reconnect get a snapshot instead of a delta.
func (h *PolicyHub) ApplyResync(revision int64, affectedGroupIDs []string) {
	h.mu.Lock()
	if revision <= h.revision {
		h.mu.Unlock()
		return
	}
	if revision != h.revision+1 {
		h.eventLog = nil
		affectedGroupIDs = nil
	}
	update := &pb.PolicyUpdate{Type: pb.PolicyUpdate_SNAPSHOT, Revision: revision}
	subs := h.recordLocked(update)
	h.mu.Unlock()
	fanOut(subs, &hubEvent{update: update, affectedGroupIDs: affectedGroupIDs})
}

// recordLocked makes update the latest event and returns the subscribers
// to send it to. h.mu is held.
func (h *PolicyHub) recordLocked(update *pb.PolicyUpdate) []chan *hubEvent {
	h.revision = update.Revision

	// Append to event log, evicting oldest entries when full.
	h.eventLog = append(h.eventLog, update)
	if len(h.eventLog) > h.maxLogSize {
		drop := len(h.eventLog) / 2
		copy(h.eventLog, h.eventLog[drop:])
		h.eventLog = h.eventLog[:len(h.eventLog)-drop]
	}

	subs := make([]chan *hubEvent, 0, len(h.subscribers))
	for ch := range h.subscribers {
		subs = append(subs, ch)
	}
	return subs
}

func fanOut(subs []chan *hubEvent, ev *hubEvent) {
	// Fan-out without holding the lock. Non-blocking send so a slow
	// subscriber does not stall the publisher.
	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
			makeUp(ch, ev)
		}
	}
}

// policyContent reports whether an event tells of the policies themselves.
// A fresh snapshot makes up for any number of those; the others are single
// requests to a node.
func policyContent(ev *hubEvent) bool {
	switch ev.update.GetType() {
	case pb.PolicyUpdate_CREATED, pb.PolicyUpdate_UPDATED, pb.PolicyUpdate_DELETED, pb.PolicyUpdate_SNAPSHOT:
		return true
	default:
		return false
	}
}

// makeUp is for a subscriber whose queue is full, so that ev cannot be
// added. Dropping it would leave that agent with policies that are out of
// date until something else changes. The policy events that wait in the
// queue are replaced by one request for a fresh snapshot, which covers them
// and ev; the requests to the node that wait there are kept.
func makeUp(ch chan *hubEvent, ev *hubEvent) {
	log.Printf("policy_hub: a subscriber is slow; its waiting policy events become one fresh snapshot")
	kept := make([]*hubEvent, 0, cap(ch))
	lost := policyContent(ev)
	if !lost {
		kept = append(kept, ev)
	}
drain:
	for {
		select {
		case queued := <-ch:
			if policyContent(queued) {
				lost = true
			} else {
				kept = append(kept, queued)
			}
		default:
			break drain
		}
	}
	if lost {
		// For every group: this subscriber missed events of any of them.
		kept = append([]*hubEvent{{update: &pb.PolicyUpdate{Type: pb.PolicyUpdate_SNAPSHOT}}}, kept...)
	}
	for _, e := range kept {
		select {
		case ch <- e:
		default:
			log.Printf("policy_hub: dropping a request to a node whose queue is full")
		}
	}
}

// Publish records a policy change event and broadcasts it to all agents.
// Use this for CREATED/UPDATED/DELETED events that affect all connected clients.
func (h *PolicyHub) Publish(updateType pb.PolicyUpdate_UpdateType, policy *pb.Policy) {
	h.publish(updateType, policy, nil)
}

// EventsSince returns all events with revision > sinceRevision.
// Returns nil if the requested revision has been compacted (too old).
func (h *PolicyHub) EventsSince(sinceRevision int64) []*pb.PolicyUpdate {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if len(h.eventLog) == 0 {
		if sinceRevision >= h.revision {
			return []*pb.PolicyUpdate{}
		}
		return nil
	}

	oldestAvailable := h.eventLog[0].Revision
	if sinceRevision < oldestAvailable-1 {
		return nil
	}

	var result []*pb.PolicyUpdate
	for _, ev := range h.eventLog {
		if ev.Revision > sinceRevision {
			result = append(result, ev)
		}
	}
	return result
}

// PublishResync bumps the revision and broadcasts a resync signal.
// affectedGroupIDs scopes the signal: only agents whose node groups overlap
// with affectedGroupIDs will trigger a fresh snapshot. When affectedGroupIDs
// is empty (or nil), all connected agents are signalled.
func (h *PolicyHub) PublishResync(affectedGroupIDs ...string) {
	h.publish(pb.PolicyUpdate_SNAPSHOT, nil, affectedGroupIDs)
}

// IsResyncSignal returns true if the event is a resync signal
// (published by PublishResync).
func IsResyncSignal(ev *pb.PolicyUpdate) bool {
	return ev.Type == pb.PolicyUpdate_SNAPSHOT && ev.Policy == nil
}

// Subscribe returns a channel that will receive future events and a
// cancel function. The caller MUST call cancel when done (e.g. when
// the gRPC stream ends) to avoid resource leaks. clientID is used
// for targeted dispatch via SendMetadataRefreshRequest.
func (h *PolicyHub) Subscribe(_ context.Context, clientID string) (<-chan *hubEvent, func()) { //nolint:gocritic,revive // named returns conflict with internal channel variables; hubEvent is intentionally unexported
	ch := make(chan *hubEvent, 64)

	h.mu.Lock()
	h.subscribers[ch] = struct{}{}
	if clientID != "" {
		h.clients[clientID] = ch
	}
	h.mu.Unlock()

	cancel := func() {
		h.mu.Lock()
		delete(h.subscribers, ch)
		if clientID != "" {
			if h.clients[clientID] == ch {
				delete(h.clients, clientID)
			}
		}
		h.mu.Unlock()
	}

	return ch, cancel
}

// SendMetadataRefreshRequest sends a METADATA_REQUEST event directly to
// the named client's stream. Returns false if the client is not connected.
func (h *PolicyHub) SendMetadataRefreshRequest(clientID string) bool {
	return h.sendNodeEvent(clientID, pb.PolicyUpdate_METADATA_REQUEST)
}

// RequestMetadataFromAll sends a METADATA_REQUEST event to every connected
// agent, which answers with a heartbeat. It returns how many agents were
// asked.
func (h *PolicyHub) RequestMetadataFromAll() int {
	sent := h.RequestMetadataFromLocal()
	if bus := h.connectedBus(); bus != nil {
		sent += bus.RequestMetadataElsewhere()
	}
	return sent
}

// RequestMetadataFromLocal is RequestMetadataFromAll for the agents
// connected to this server.
func (h *PolicyHub) RequestMetadataFromLocal() int {
	h.mu.RLock()
	ids := make([]string, 0, len(h.clients))
	for id := range h.clients {
		ids = append(ids, id)
	}
	h.mu.RUnlock()

	sent := 0
	for _, id := range ids {
		if h.DeliverLocal(id, &pb.PolicyUpdate{Type: pb.PolicyUpdate_METADATA_REQUEST}) {
			sent++
		}
	}
	return sent
}

// SendDiskEncryptionTask sends a DISK_ENCRYPTION_TASK event directly to the
// named client's stream, asking the agent to fetch and run its pending
// disk-encryption tasks. Returns false if the client is not connected.
func (h *PolicyHub) SendDiskEncryptionTask(clientID string) bool {
	return h.sendNodeEvent(clientID, pb.PolicyUpdate_DISK_ENCRYPTION_TASK)
}

// SendSystemdUnitAction sends a SYSTEMD_UNIT_ACTION command (start, stop
// or restart of one unit) directly to the named client's stream. Returns
// false if the client is not connected.
func (h *PolicyHub) SendSystemdUnitAction(clientID string, action *pb.SystemdUnitAction) bool {
	return h.sendNodeUpdate(clientID, &pb.PolicyUpdate{
		Type:              pb.PolicyUpdate_SYSTEMD_UNIT_ACTION,
		SystemdUnitAction: action,
	})
}

// SendMacAction sends a MAC_ACTION command (a policy proposal request)
// directly to the named client's stream. Returns false if the client is
// not connected.
func (h *PolicyHub) SendMacAction(clientID string, action *pb.MacAction) bool {
	return h.sendNodeUpdate(clientID, &pb.PolicyUpdate{
		Type:      pb.PolicyUpdate_MAC_ACTION,
		MacAction: action,
	})
}

// SendUpdatesAction sends an UPDATES_ACTION command (a check, install or
// reboot) directly to the named client's stream. Returns false if the
// client is not connected.
func (h *PolicyHub) SendUpdatesAction(clientID string, action *pb.UpdatesAction) bool {
	return h.sendNodeUpdate(clientID, &pb.PolicyUpdate{
		Type:          pb.PolicyUpdate_UPDATES_ACTION,
		UpdatesAction: action,
	})
}

// SendRemoteShellStart sends a REMOTE_SHELL_START command (open a
// terminal session) directly to the named client's stream. Returns false
// if the client is not connected.
func (h *PolicyHub) SendRemoteShellStart(clientID string, start *pb.RemoteShellStart) bool {
	return h.sendNodeUpdate(clientID, &pb.PolicyUpdate{
		Type:             pb.PolicyUpdate_REMOTE_SHELL_START,
		RemoteShellStart: start,
	})
}

// SendRemoteDesktopStart sends a REMOTE_DESKTOP_START command (show the
// screen of the logged-in user) directly to the named client's stream.
// Returns false if the client is not connected.
func (h *PolicyHub) SendRemoteDesktopStart(clientID string, start *pb.RemoteDesktopStart) bool {
	return h.sendNodeUpdate(clientID, &pb.PolicyUpdate{
		Type:               pb.PolicyUpdate_REMOTE_DESKTOP_START,
		RemoteDesktopStart: start,
	})
}

// SendRemoteShellAccess sends a REMOTE_SHELL_ACCESS command (ask the
// user of the node to allow a terminal session, or withdraw the request)
// directly to the named client's stream. Returns false if the client is
// not connected.
func (h *PolicyHub) SendRemoteShellAccess(clientID string, access *pb.RemoteShellAccess) bool {
	return h.sendNodeUpdate(clientID, &pb.PolicyUpdate{
		Type:              pb.PolicyUpdate_REMOTE_SHELL_ACCESS,
		RemoteShellAccess: access,
	})
}

// SendResync asks one connected agent to take a fresh snapshot, for a
// change that concerns that node alone (its node group membership).
// Returns false if the client is not connected.
func (h *PolicyHub) SendResync(clientID string) bool {
	return h.sendNodeEvent(clientID, pb.PolicyUpdate_SNAPSHOT)
}

// PublishNodeResync is SendResync for a change that must also reach a node
// that is not connected now. The revision is raised with a scope that
// matches no node group, so no connected agent takes a snapshot for it,
// and a node that connects later is behind and gets one. Without that, a
// node that was offline during the change would come back "up to date"
// with what it had.
// It reports whether the node is connected.
func (h *PolicyHub) PublishNodeResync(clientID string) bool {
	h.PublishResync(nodeResyncScope + clientID)
	return h.SendResync(clientID)
}

// isNodeResync reports whether a resync was published for single nodes
// only, which get their own signal.
func isNodeResync(ev *hubEvent) bool {
	if len(ev.affectedGroupIDs) == 0 {
		return false
	}
	for _, id := range ev.affectedGroupIDs {
		if !strings.HasPrefix(id, nodeResyncScope) {
			return false
		}
	}
	return true
}

// nodeResyncScope starts the scope of a resync for one node. A node group
// ID is a UUID, so no group matches it.
const nodeResyncScope = "node:"

// IsCurrent reports whether updates, as Subscribe returned it, is still
// the stream of clientID: a client that connects again replaces the stream
// it had, which may end much later.
func (h *PolicyHub) IsCurrent(clientID string, updates <-chan *hubEvent) bool { //nolint:revive // hubEvent is intentionally unexported
	h.mu.RLock()
	defer h.mu.RUnlock()
	var current <-chan *hubEvent = h.clients[clientID]
	return current != nil && current == updates
}

// sendNodeEvent sends a policy-less targeted event to one client's stream.
func (h *PolicyHub) sendNodeEvent(clientID string, eventType pb.PolicyUpdate_UpdateType) bool {
	return h.sendNodeUpdate(clientID, &pb.PolicyUpdate{Type: eventType})
}

// sendNodeUpdate sends a targeted update to one client, on whichever
// server it is connected to. The other servers are asked first: a client
// that moved may have left a dead stream here.
func (h *PolicyHub) sendNodeUpdate(clientID string, update *pb.PolicyUpdate) bool {
	if bus := h.connectedBus(); bus != nil && bus.ForwardToNode(clientID, update) {
		return true
	}
	return h.DeliverLocal(clientID, update)
}

// DeliverLocal stamps the current revision on a targeted update and queues
// it for the stream of a client connected to this server.
func (h *PolicyHub) DeliverLocal(clientID string, update *pb.PolicyUpdate) bool {
	h.mu.RLock()
	ch, ok := h.clients[clientID]
	rev := h.revision
	h.mu.RUnlock()

	if !ok {
		return false
	}

	update.Revision = rev
	ev := &hubEvent{update: update}

	select {
	case ch <- ev:
		return true
	default:
		log.Printf("policy_hub: dropping %s for slow subscriber %s", update.GetType(), clientID)
		return false
	}
}
