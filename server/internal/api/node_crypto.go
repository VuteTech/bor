// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"strings"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/pkg/cryptoinventory"
	"github.com/VuteTech/Bor/server/pkg/outboundtls"
)

// NodeFactsReader loads what nodes reported, by kind.
type NodeFactsReader interface {
	GetNodeFact(ctx context.Context, nodeID, kind string, dest any) (*models.NodeFact, error)
	ListNodeFacts(ctx context.Context, nodeID string) ([]models.NodeFact, error)
}

// WithNodeFacts enables GET /api/v1/nodes/{id}/facts and
// GET /api/v1/nodes/{id}/crypto.
func (h *NodeHandler) WithNodeFacts(r NodeFactsReader) *NodeHandler {
	h.facts = r
	return h
}

// Facts handles GET /api/v1/nodes/{id}/facts: which kinds of data the
// node reported and when.
func (h *NodeHandler) Facts(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	if h.facts == nil {
		http.Error(w, `{"error":"not available"}`, http.StatusNotFound)
		return
	}
	if _, ok := h.loadVisibleNode(w, r, id); !ok {
		return
	}
	facts, err := h.facts.ListNodeFacts(r.Context(), id)
	if err != nil {
		log.Printf("Failed to list node facts: %v", err)
		http.Error(w, `{"error":"failed to load the node facts"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(facts); err != nil {
		log.Printf("Failed to encode node facts response: %v", err)
	}
}

// WithCryptoInventory enables GET /api/v1/nodes/{id}/crypto and
// GET /api/v1/nodes/crypto-inventory.
func (h *NodeHandler) WithCryptoInventory(s *cryptoinventory.Store) *NodeHandler {
	h.cryptoInv = s
	return h
}

// outboundConnections returns the recorded outbound handshakes,
// classified.
func outboundConnections() []cryptoinventory.OutboundTLS {
	conns := outboundtls.Snapshot()
	out := make([]cryptoinventory.OutboundTLS, 0, len(conns))
	for i := range conns {
		c := &conns[i]
		out = append(out, cryptoinventory.OutboundTLS{
			Integration: c.Integration, Endpoint: c.Endpoint, TLSVersion: c.TLSVersion,
			Group: c.Group, Status: cryptoinventory.ClassifyTLSGroup(c.Group),
			CertKeyAlgorithm: c.CertKeyAlgorithm, LastSeen: c.LastSeen, Connections: c.Connections,
		})
	}
	return out
}

// WithWebTLS adds the handshake counts of the web interface port to the
// fleet inventory.
func (h *NodeHandler) WithWebTLS(snapshot func() []cryptoinventory.WebTLSCount) *NodeHandler {
	h.webTLS = snapshot
	return h
}

// CryptoInventory handles GET /api/v1/nodes/{id}/crypto: the node's
// cryptography with each asset classified. It answers 204 when nothing
// is known about the node's cryptography yet.
func (h *NodeHandler) CryptoInventory(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	if h.cryptoInv == nil {
		http.Error(w, `{"error":"not available"}`, http.StatusNotFound)
		return
	}
	if _, ok := h.loadVisibleNode(w, r, id); !ok {
		return
	}
	inv, err := h.cryptoInv.Node(r.Context(), id)
	if err != nil {
		log.Printf("Failed to load a node crypto inventory: %v", err)
		http.Error(w, `{"error":"failed to load the cryptography inventory"}`, http.StatusInternalServerError)
		return
	}
	if inv == nil || inv.Worst == cryptoinventory.StatusNotReported {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(inv); err != nil {
		log.Printf("Failed to encode crypto inventory response: %v", err)
	}
}

// FleetCryptoInventory handles GET /api/v1/nodes/crypto-inventory: the
// classified cryptography of every node the caller may view, with the
// findings across them.
func (h *NodeHandler) FleetCryptoInventory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	if h.cryptoInv == nil {
		http.Error(w, `{"error":"not available"}`, http.StatusNotFound)
		return
	}
	scope := cryptoinventory.Scope{All: true}
	if f := requestScope(r, "node", "view").Filter(); f != nil {
		scope = cryptoinventory.Scope{NodeGroupIDs: f.GroupIDs}
	}
	unscoped := scope.All
	fleet, err := h.cryptoInv.Fleet(r.Context(), scope)
	if err != nil {
		log.Printf("Failed to load the fleet crypto inventory: %v", err)
		http.Error(w, `{"error":"failed to load the cryptography inventory"}`, http.StatusInternalServerError)
		return
	}
	// ?node_group=NAME keeps the nodes of one node group and ?flag=NAME
	// the assets carrying a flag; the summary describes what is kept.
	flag := r.URL.Query().Get("flag")
	if flag != "" && !slices.Contains(cryptoinventory.Flags, flag) {
		http.Error(w, `{"error":"unknown flag"}`, http.StatusBadRequest)
		return
	}
	fleet = fleet.Filter(r.URL.Query().Get("node_group"), flag)
	// ?finding=category|component|usage|algorithm|parameter keeps only
	// the nodes with such an asset.
	if finding := r.URL.Query().Get("finding"); finding != "" {
		fleet.Nodes = nodesWithFinding(fleet.Nodes, finding)
	}
	if h.webTLS != nil {
		fleet.WebTLS = h.webTLS()
	}
	// The services the server connects to are server configuration:
	// callers limited to some node groups do not see them.
	if unscoped {
		fleet.OutboundTLS = outboundConnections()
	}
	// The fleet view lists nodes and findings; the assets of one node
	// are served by its own endpoint.
	for i := range fleet.Nodes {
		fleet.Nodes[i].Assets = nil
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(fleet); err != nil {
		log.Printf("Failed to encode fleet crypto inventory response: %v", err)
	}
}

// nodesWithFinding returns the nodes holding an asset whose category,
// component, usage, algorithm and parameter equal the "|"-separated key.
func nodesWithFinding(nodes []cryptoinventory.NodeInventory, key string) []cryptoinventory.NodeInventory {
	out := []cryptoinventory.NodeInventory{}
	for i := range nodes {
		for j := range nodes[i].Assets {
			a := &nodes[i].Assets[j]
			if strings.Join([]string{a.Category, a.Component, a.Usage, a.Algorithm, a.Parameter}, "|") == key {
				out = append(out, nodes[i])
				break
			}
		}
	}
	return out
}
