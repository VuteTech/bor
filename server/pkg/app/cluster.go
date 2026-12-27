// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"

	"google.golang.org/grpc"

	platformpki "dev.vute.tech/Bor/platform/pki"
	"github.com/VuteTech/Bor/server/internal/api"
	"github.com/VuteTech/Bor/server/internal/database"
	grpcserver "github.com/VuteTech/Bor/server/internal/grpc"
	"github.com/VuteTech/Bor/server/internal/pki"
	"github.com/VuteTech/Bor/server/internal/services"
	"github.com/VuteTech/Bor/server/pkg/ext"
)

// clusterHost lets an extension module connect this server to others on
// the same database. The embedded hub provides the policy side.
type clusterHost struct {
	*grpcserver.PolicyHub
	version  string
	kekID    string
	db       *database.DB
	trust    *pki.TrustState
	sessions *database.RemoteShellRepository
	shell    *services.RemoteShellService

	// attached is the cluster a module connected, nil for a server that
	// runs alone.
	attached ext.Cluster
	// peers answers requests other servers pass on, nil until the server
	// is ready.
	peers atomic.Pointer[http.Handler]
}

func (h *clusterHost) Identity() (ext.ServerIdentity, error) {
	previous, err := h.trust.Rotation().Previous()
	if err != nil {
		return ext.ServerIdentity{}, fmt.Errorf("read the previous CA certificates: %w", err)
	}
	if rot, ok := h.trust.PostQuantumRotation(); ok {
		pqPrevious, pqErr := rot.Previous()
		if pqErr != nil {
			return ext.ServerIdentity{}, fmt.Errorf("read the previous post-quantum CA certificates: %w", pqErr)
		}
		previous = append(previous, pqPrevious...)
	}
	id := ext.ServerIdentity{
		Version:         h.version,
		CAFingerprint:   h.trust.ActiveIssuer(),
		PQCAFingerprint: h.trust.PostQuantumIssuer(),
		KEKID:           h.kekID,
	}
	for _, cert := range previous {
		id.PreviousCAs = append(id.PreviousCAs, platformpki.CertFingerprint(cert))
	}
	return id, nil
}

func (h *clusterHost) ReloadCATrust() error { return h.trust.Reload() }

func (h *clusterHost) Listen(ctx context.Context, channel string, receive func(payload string), connected func()) error {
	return h.db.Listen(ctx, channel, receive, connected)
}

func (h *clusterHost) EndLostSessions(ctx context.Context, running []string) {
	if len(running) == 0 {
		// Would end every session.
		return
	}
	h.shell.CloseStale(ctx, running...)
}

func (h *clusterHost) Attach(c ext.Cluster) error {
	if h.attached != nil {
		return errors.New("ext: a cluster is attached already")
	}
	h.attached = c
	h.sessions.SetServerID(c.ServerID())
	h.SetBus(c)
	return nil
}

// ─── Requests for a node or session of another server ─────────────────────

// clientAddressHeader tells the other server whose request it gets.
const clientAddressHeader = "X-Bor-Client-Address"

// passedOnKey marks a request that came from another server. It is
// answered here in any case, so that it cannot go round in circles.
type passedOnKey struct{}

// atNode has the server a node is connected to answer a request for the
// node {id} of the route. Actions and remote sessions need it: the node
// sends its answer there.
func (h *clusterHost) atNode(next http.HandlerFunc) http.Handler {
	return h.at(next, func(r *http.Request) (string, error) {
		return h.attached.ServerOfNode(r.Context(), r.PathValue("id"))
	})
}

// atSession is atNode for the server that relays the session {sid}.
func (h *clusterHost) atSession(next http.HandlerFunc) http.Handler {
	return h.at(next, func(r *http.Request) (string, error) {
		return h.sessions.ServerOf(r.Context(), r.PathValue("sid"))
	})
}

func (h *clusterHost) at(next http.HandlerFunc, find func(r *http.Request) (string, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.attached == nil || r.Context().Value(passedOnKey{}) != nil {
			next(w, r)
			return
		}
		server, err := find(r)
		if err != nil {
			// This server may still be the right one.
			log.Printf("cluster: %s: %v", r.Pattern, err) //nolint:gosec // G706: the route, not what the client sent
		}
		if server == "" || server == h.attached.ServerID() {
			next(w, r)
			return
		}
		out := r.Clone(r.Context())
		for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Real-Ip"} {
			out.Header.Del(name)
		}
		out.Header.Set(clientAddressHeader, api.ClientAddress(r))
		h.attached.ForwardHTTP(server, w, out)
	})
}

// DialSession implements grpcserver.SessionPeers.
func (h *clusterHost) DialSession(ctx context.Context, sessionID string) (grpc.ClientConnInterface, error) {
	server, err := h.sessions.ServerOf(ctx, sessionID)
	if err != nil || server == "" || server == h.attached.ServerID() {
		return nil, err
	}
	return h.attached.DialServer(ctx, server)
}

// serve sets what answers the requests other servers pass on: web for
// HTTP, calls for gRPC.
func (h *clusterHost) serve(web http.Handler, calls *grpc.Server) {
	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isGRPC(r) {
			calls.ServeHTTP(w, r)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), passedOnKey{}, true))
		// The audit log gets the address of the client, not of the server
		// in between.
		r.RemoteAddr = net.JoinHostPort(r.Header.Get(clientAddressHeader), "0")
		r.Header.Del(clientAddressHeader)
		web.ServeHTTP(w, r)
	})
	h.peers.Store(&handler)
}

func (h *clusterHost) PeerHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler := h.peers.Load()
		if handler == nil {
			http.Error(w, `{"error":"the server is starting"}`, http.StatusServiceUnavailable)
			return
		}
		(*handler).ServeHTTP(w, r)
	})
}

func isGRPC(r *http.Request) bool {
	return r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc")
}

// exclusiveJob runs fn unless another server on the database is running
// the same job.
func exclusiveJob(db *database.DB) func(ctx context.Context, job string, fn func()) {
	return func(ctx context.Context, job string, fn func()) {
		if _, err := db.TryLock(ctx, job, fn); err != nil && ctx.Err() == nil {
			log.Printf("job %s: %v", job, err)
		}
	}
}
