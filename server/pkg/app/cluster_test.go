// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	grpcserver "github.com/VuteTech/Bor/server/internal/grpc"
	"github.com/VuteTech/Bor/server/pkg/ext"
)

// fakeCluster knows where nodes are and passes requests to the peer
// handlers of the servers of a test.
type fakeCluster struct {
	ext.Cluster
	id      string
	nodes   map[string]string
	servers map[string]*clusterHost
}

func (f *fakeCluster) ServerID() string { return f.id }

func (f *fakeCluster) ServerOfNode(_ context.Context, nodeID string) (string, error) {
	server, ok := f.nodes[nodeID]
	if !ok {
		return "", errors.New("lookup failed")
	}
	return server, nil
}

func (f *fakeCluster) ForwardHTTP(server string, w http.ResponseWriter, r *http.Request) {
	r.RemoteAddr = "10.0.0.9:1234" // the server in between
	f.servers[server].PeerHandler().ServeHTTP(w, r)
}

func TestRequestsReachTheServerOfTheNode(t *testing.T) {
	// The servers disagree about "moved": each believes the other has it.
	one := &clusterHost{attached: &fakeCluster{id: "one", nodes: map[string]string{"here": "one", "there": "two", "moved": "two", "off": ""}}}
	two := &clusterHost{attached: &fakeCluster{id: "two", nodes: map[string]string{"here": "one", "there": "two", "moved": "one", "off": ""}}}
	alone := &clusterHost{}
	servers := map[string]*clusterHost{"one": one, "two": two}
	handlers := map[*clusterHost]http.Handler{}
	for name, h := range map[string]*clusterHost{"one": one, "two": two, "alone": alone} {
		mux := http.NewServeMux()
		mux.Handle("/nodes/{id}", h.atNode(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Answered-By", name)
			w.Header().Set("Client", r.RemoteAddr)
			w.Header().Set("Forwarding", r.Header.Get("X-Forwarded-For")+r.Header.Get("X-Real-IP")+r.Header.Get(clientAddressHeader))
		}))
		handlers[h] = mux
		if c, ok := h.attached.(*fakeCluster); ok {
			c.servers = servers
		}
	}

	get := func(h *clusterHost, node string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/nodes/"+node, http.NoBody)
		r.RemoteAddr = "192.0.2.7:5555"
		// A client may claim to be another one.
		r.Header.Set("X-Forwarded-For", "198.51.100.1")
		r.Header.Set("X-Real-IP", "198.51.100.1")
		w := httptest.NewRecorder()
		handlers[h].ServeHTTP(w, r)
		return w
	}
	if w := get(one, "there"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("a server that is not ready answered %d", w.Code)
	}
	for _, h := range servers {
		h.serve(handlers[h], grpcserver.NewPeerServer(nil))
	}
	for _, tt := range []struct {
		from       *clusterHost
		node, want string
	}{
		{one, "here", "one"}, {one, "there", "two"}, {one, "moved", "two"}, {one, "off", "one"},
		{one, "unknown", "one"}, {two, "here", "one"}, {alone, "there", "alone"},
	} {
		w := get(tt.from, tt.node)
		if got := w.Header().Get("Answered-By"); got != tt.want {
			t.Errorf("%s: answered by %q, want %q", tt.node, got, tt.want)
		}
		if tt.want == "two" {
			if c, f := w.Header().Get("Client"), w.Header().Get("Forwarding"); c != "192.0.2.7:0" || f != "" {
				t.Errorf("%s: client %q, forwarding headers %q", tt.node, c, f)
			}
		}
	}

	// A client cannot name another address for itself.
	r := httptest.NewRequest(http.MethodPost, "/nodes/there", http.NoBody)
	r.RemoteAddr = "192.0.2.7:5555"
	r.Header.Set(clientAddressHeader, "198.51.100.1")
	w := httptest.NewRecorder()
	handlers[one].ServeHTTP(w, r)
	if c := w.Header().Get("Client"); c != "192.0.2.7:0" {
		t.Errorf("client %q after a forged header", c)
	}
}
