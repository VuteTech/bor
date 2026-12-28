// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
)

// NetworkHandler serves the helpers of the network policy editor.
type NetworkHandler struct {
	store  NetworkStore
	resync func(groupIDs ...string)
	// mayUse answers whether the caller may see the policy and, with a
	// write action, change it; it writes the refusal itself.
	mayUse func(w http.ResponseWriter, r *http.Request, policyID, writeAction string) bool
}

// WithPolicyAccess makes the routes of one policy follow the node-group
// scope of the caller, like the policy itself does.
func (h *NetworkHandler) WithPolicyAccess(mayUse func(w http.ResponseWriter, r *http.Request, policyID, writeAction string) bool) *NetworkHandler {
	h.mayUse = mayUse
	return h
}

// NewNetworkHandler creates the handler.
func NewNetworkHandler() *NetworkHandler { return &NetworkHandler{} }

// NetworkStore is what the server keeps for Network policies besides
// their content (database.NetworkRepository implements it).
type NetworkStore interface {
	ListWireguardPeers(ctx context.Context, policyID string) ([]database.WireguardPeer, error)
	GetRollout(ctx context.Context, policyID string) (*database.NetworkRollout, error)
	DecideRollout(ctx context.Context, policyID string, version int, state, reason string) (bool, error)
	BoundNodes(ctx context.Context, policyID string) (nodeIDs, groupIDs []string, err error)
}

// WithStore enables the routes under /api/v1/network/policies/. resync
// makes the nodes of the given groups fetch their policies again.
func (h *NetworkHandler) WithStore(store NetworkStore, resync func(groupIDs ...string)) *NetworkHandler {
	h.store, h.resync = store, resync
	return h
}

var networkPolicyIDRE = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

// Policy handles the routes under /api/v1/network/policies/{id}/:
//
//	GET  wireguard-peers          the keys and addresses of the nodes
//	GET  wireguard-peers?format=conf&connection=NAME   as [Peer] sections; connection may repeat
//	GET  rollout                  the staged rollout of the policy
//	POST rollout/resume           give a halted or waiting version to all nodes
func (h *NetworkHandler) Policy(w http.ResponseWriter, r *http.Request) {
	id, action, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/network/policies/"), "/")
	if h.store == nil || !networkPolicyIDRE.MatchString(id) {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	// The keys and addresses of the nodes of a policy, and its rollout,
	// are for those who may see the policy; resuming a rollout changes
	// what its nodes get.
	if h.mayUse != nil {
		writeAction := ""
		if r.Method != http.MethodGet {
			writeAction = "edit"
		}
		if !h.mayUse(w, r, id, writeAction) {
			return
		}
	}
	switch {
	case action == "wireguard-peers" && r.Method == http.MethodGet:
		h.wireguardPeers(w, r, id)
	case action == "rollout" && r.Method == http.MethodGet:
		ro, err := h.store.GetRollout(r.Context(), id)
		if err != nil {
			log.Printf("Failed to load a network rollout: %v", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to load the rollout")
			return
		}
		writeNetworkJSON(w, map[string]any{"rollout": ro})
	case action == "rollout/resume" && r.Method == http.MethodPost:
		h.resumeRollout(w, r, id)
	case action == "wireguard-peers" || action == "rollout" || action == "rollout/resume":
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func writeNetworkJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("Failed to encode a network response: %v", err)
	}
}

func (h *NetworkHandler) wireguardPeers(w http.ResponseWriter, r *http.Request, id string) {
	peers, err := h.store.ListWireguardPeers(r.Context(), id)
	if err != nil {
		log.Printf("Failed to list WireGuard peers: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to list the peers")
		return
	}
	if r.URL.Query().Get("format") != "conf" {
		writeNetworkJSON(w, map[string]any{"peers": peers})
		return
	}
	// The form a WireGuard gateway reads: one [Peer] section per node.
	want := map[string]bool{}
	for _, c := range r.URL.Query()["connection"] {
		want[strings.ToLower(c)] = true
	}
	var b strings.Builder
	for i := range peers {
		p := &peers[i]
		if len(want) > 0 && !want[p.Connection] {
			continue
		}
		var allowed []string
		if p.AddressV4 != "" {
			allowed = append(allowed, p.AddressV4+"/32")
		}
		if p.AddressV6 != "" {
			allowed = append(allowed, p.AddressV6+"/128")
		}
		fmt.Fprintf(&b, "# %s\n[Peer]\nPublicKey = %s\n", strings.NewReplacer("\n", " ", "\r", " ").Replace(p.NodeName), p.PublicKey)
		if len(allowed) > 0 {
			fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
		}
		b.WriteString("\n")
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := w.Write([]byte(b.String())); err != nil {
		log.Printf("Failed to write the WireGuard peers: %v", err)
	}
}

func (h *NetworkHandler) resumeRollout(w http.ResponseWriter, r *http.Request, id string) {
	ro, err := h.store.GetRollout(r.Context(), id)
	if err != nil {
		log.Printf("Failed to load a network rollout: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load the rollout")
		return
	}
	if ro == nil || ro.State == database.RolloutReleased {
		writeJSONError(w, http.StatusConflict, "the policy has no rollout that is waiting or halted")
		return
	}
	who := "an administrator"
	if claims := GetUserFromContext(r.Context()); claims != nil {
		who = claims.Username
	}
	changed, err := h.store.DecideRollout(r.Context(), id, ro.Version, database.RolloutReleased, "released to all nodes by "+who)
	if err != nil {
		log.Printf("Failed to resume a network rollout: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to resume the rollout")
		return
	}
	if changed {
		if _, groups, gerr := h.store.BoundNodes(r.Context(), id); gerr == nil && len(groups) > 0 && h.resync != nil {
			h.resync(groups...)
		}
	}
	ro, _ = h.store.GetRollout(r.Context(), id)
	writeNetworkJSON(w, map[string]any{"rollout": ro})
}

// networkImportRequest is the body of POST /api/v1/network/import-profile.
// The field is named "secret_keyfile" on purpose: a profile file can
// hold passwords, and the audit middleware redacts fields whose name
// contains "secret".
type networkImportRequest struct {
	SecretKeyfile string `json:"secret_keyfile"`
	// Filename tells an OpenVPN or WireGuard file apart and names the
	// connection.
	Filename string `json:"filename"`
}

// ImportProfile handles POST /api/v1/network/import-profile: it turns a
// NetworkManager profile file into a connection for the policy editor.
// Nothing is stored.
func (h *NetworkHandler) ImportProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	var req networkImportRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*services.NetworkImportMaxBytes)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	res, err := services.ImportNetworkProfile(req.SecretKeyfile, req.Filename)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(res); err != nil {
		log.Printf("Failed to encode network import response: %v", err)
	}
}

// networkCertificatesRequest is the body of
// POST /api/v1/network/inspect-certificates.
type networkCertificatesRequest struct {
	PEM string `json:"pem"`
}

// InspectCertificates handles POST /api/v1/network/inspect-certificates:
// it parses a PEM bundle and answers what each certificate is, or why
// it cannot be used as a CA certificate.
func (h *NetworkHandler) InspectCertificates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	var req networkCertificatesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	certs, err := services.ParseNetworkCertificates(req.PEM)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{"certificates": certs}); err != nil {
		log.Printf("Failed to encode certificate inspection response: %v", err)
	}
}

// Network handles GET /api/v1/nodes/{id}/network: what the node last
// reported about its network devices, connections and certificates.
func (h *NodeHandler) Network(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if h.facts == nil {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	if _, ok := h.loadVisibleNode(w, r, id); !ok {
		return
	}
	var inv models.NetworkInventoryData
	fact, err := h.facts.GetNodeFact(r.Context(), id, models.FactNetwork, &inv)
	if err != nil {
		log.Printf("Failed to load a node network inventory: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load the network inventory")
		return
	}
	out := map[string]any{"reported": fact != nil}
	if fact != nil {
		out["reported_at"] = fact.ReportedAt
		out["inventory"] = inv
	}
	writeNetworkJSON(w, out)
}
