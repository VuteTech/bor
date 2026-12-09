// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"strings"

	"github.com/VuteTech/Bor/server/internal/services"
	"github.com/VuteTech/Bor/server/internal/tang"
)

// TangResponderHandler serves the Tang protocol on its own listener:
//
//	GET  /adv, /adv/{kid}   the signed advertisement (signing key only)
//	POST /rec/{kid}         the recovery exchange for one node's key
//
// The listener is plain HTTP like every Tang server: clients call it from
// the initramfs and released Clevis cannot pin a private CA. The exchange
// is blinded, so an eavesdropper learns nothing that unlocks a disk.
type TangResponderHandler struct {
	svc          *services.TangResponderService
	allowed      []netip.Prefix
	anonymizeIPs bool
}

// NewTangResponderHandler creates the handler. networks limits recovery
// requests to the given CIDRs; none allows every network.
func NewTangResponderHandler(svc *services.TangResponderService, networks []string, anonymizeIPs bool) (*TangResponderHandler, error) {
	h := &TangResponderHandler{svc: svc, anonymizeIPs: anonymizeIPs}
	for _, n := range networks {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		p, err := netip.ParsePrefix(n)
		if err != nil {
			// A bare address is a network of one.
			a, aerr := netip.ParseAddr(n)
			if aerr != nil {
				return nil, errors.New("invalid network " + n + " in the Tang responder allowlist")
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		h.allowed = append(h.allowed, p.Masked())
	}
	return h, nil
}

// allowedPeer reports whether the request comes from a permitted network.
// The address is the client address as the server sees it: forwarding
// headers count only behind a configured trusted proxy.
func (h *TangResponderHandler) allowedPeer(r *http.Request) bool {
	if len(h.allowed) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(extractIP(r))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range h.allowed {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (h *TangResponderHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.Trim(r.URL.Path, "/")
	switch {
	case r.Method == http.MethodGet && (path == "adv" || strings.HasPrefix(path, "adv/")):
		adv, err := h.svc.PublicAdvertisement(r.Context())
		if err != nil {
			log.Printf("tang responder: advertisement: %v", err)
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/jose+json")
		_, _ = w.Write(adv)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "rec/"):
		h.recover(w, r, strings.TrimPrefix(path, "rec/"))
	default:
		http.NotFound(w, r)
	}
}

func (h *TangResponderHandler) recover(w http.ResponseWriter, r *http.Request, kid string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if kid == "" || len(kid) > 128 || strings.Contains(kid, "/") {
		http.NotFound(w, r)
		return
	}
	reply, err := h.svc.Recover(r.Context(), kid, body, extractAuditIP(r, h.anonymizeIPs), h.allowedPeer(r))
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/jwk+json")
		_, _ = w.Write(reply) //nolint:gosec // G705: a JWK the server built, served as application/jwk+json
	case errors.Is(err, services.ErrTangKeyUnknown):
		http.NotFound(w, r)
	case errors.Is(err, services.ErrTangKeyDisabled):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, tang.ErrBadRecoveryRequest):
		http.Error(w, "bad request", http.StatusBadRequest)
	default:
		log.Printf("tang responder: recovery: %v", err)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}
}

// NodeLostHandler serves the network-unlock state of a node and the "mark
// as lost" action.
type NodeLostHandler struct {
	nodes        *NodeHandler
	lostSvc      *services.NodeLostService
	tangSvc      *services.TangResponderService // nil without the responder
	anonymizeIPs bool
}

// NewNodeLostHandler creates the handler. tangSvc may be nil.
func NewNodeLostHandler(nodes *NodeHandler, lostSvc *services.NodeLostService, tangSvc *services.TangResponderService, anonymizeIPs bool) *NodeLostHandler {
	return &NodeLostHandler{nodes: nodes, lostSvc: lostSvc, tangSvc: tangSvc, anonymizeIPs: anonymizeIPs}
}

// Get handles GET /api/v1/nodes/{id}/network-unlock: whether the server
// runs the Tang responder and the state of the node's key.
func (h *NodeLostHandler) Get(w http.ResponseWriter, r *http.Request) {
	node, ok := h.nodes.loadVisibleNode(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	respondJSON(w, map[string]interface{}{
		"responder_enabled": h.tangSvc.Enabled(),
		"key":               h.tangSvc.NodeKeyInfo(r.Context(), node.ID),
	})
}

// MarkLost handles POST /api/v1/nodes/{id}/mark-lost. The service writes
// the audit event.
func (h *NodeLostHandler) MarkLost(w http.ResponseWriter, r *http.Request) {
	node, ok := h.nodes.loadWritableNode(w, r, r.PathValue("id"), "mark_lost")
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
			return
		}
	}
	reason := strings.TrimSpace(req.Reason)
	if len(reason) > 500 {
		http.Error(w, `{"error":"the reason is too long"}`, http.StatusBadRequest)
		return
	}
	actor := ""
	if claims := GetUserFromContext(r.Context()); claims != nil {
		actor = claims.Username
	}
	disabled, err := h.lostSvc.MarkLost(r.Context(), actor, extractAuditIP(r, h.anonymizeIPs), node, reason)
	if err != nil {
		log.Printf("mark node %s as lost: %v", node.ID, err)
		http.Error(w, `{"error":"failed to mark the node as lost"}`, http.StatusInternalServerError)
		return
	}
	respondJSON(w, map[string]interface{}{"status": "lost", "network_unlock_disabled": disabled})
}

func respondJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("Failed to encode response: %v", err)
	}
}
