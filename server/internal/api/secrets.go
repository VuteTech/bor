// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/secrets"
)

// SecretStore is the secrets manager as the REST API uses it
// (*secrets.Store implements it). Nothing in it returns a value.
type SecretStore interface {
	Create(ctx context.Context, acc secrets.Access, in *secrets.CreateInput) (*database.SecretRow, error)
	Items(ctx context.Context, view, manage secrets.Access) ([]secrets.Item, error)
	Item(ctx context.Context, view, manage secrets.Access, id string) (secrets.Item, error)
	Update(ctx context.Context, acc secrets.Access, id string, in secrets.UpdateInput) (*database.SecretRow, error)
	Replace(ctx context.Context, acc secrets.Access, id string, v secrets.Value) (*database.SecretRow, error)
	Delete(ctx context.Context, acc secrets.Access, id string) error
	UsedBy(ctx context.Context) (map[string][]secrets.UserRef, error)
	Rewrap(ctx context.Context, acc secrets.Access) (changed, failed int, err error)
	Health(ctx context.Context) map[string]string
	Backends() []string
	DefaultBackend() string
}

// SecretsHandler serves /api/v1/secrets (Settings -> Secrets). The API
// is write-only: a value can be set and replaced, never read.
//
// The routes are not behind the audit middleware, which stores request
// bodies: the store records every change itself, without the value.
type SecretsHandler struct {
	store SecretStore
}

// NewSecretsHandler creates a SecretsHandler.
func NewSecretsHandler(store SecretStore) *SecretsHandler {
	return &SecretsHandler{store: store}
}

// secretAccess turns the node-group scope in which the caller holds
// resource:action into the access of the secrets manager.
func secretAccess(r *http.Request, resource, action string) secrets.Access {
	sc := requestScope(r, resource, action)
	acc := secrets.Access{Global: sc.IsGlobal(), Groups: sc.GroupIDs()}
	if claims := GetUserFromContext(r.Context()); claims != nil {
		acc.User = claims.Username
		acc.Origin = &secrets.Origin{UserID: claims.UserID, SourceIP: auditSrcIP(r)}
	}
	return acc
}

// SecretAccess returns the node groups in which the caller of r may do
// action on resource, as the secrets manager needs it.
func SecretAccess(r *http.Request, resource, action string) secrets.Access {
	return secretAccess(r, resource, action)
}

// withSecretAccess records, for the code that saves policy content, the
// node groups in which the caller may do action on policies.
func withSecretAccess(r *http.Request, action string) *http.Request {
	return r.WithContext(secrets.WithAccess(r.Context(), secretAccess(r, "policy", action)))
}

const maxSecretBody = 128 * 1024

// secretView is a secret as the API shows it. There is no value field.
type secretView struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Kind         string            `json:"kind"`
	Description  string            `json:"description"`
	Backend      string            `json:"backend"`
	External     bool              `json:"external"`
	ExternalRef  string            `json:"external_ref,omitempty"`
	Version      int               `json:"version"`
	Scoped       bool              `json:"scoped"`
	NodeGroupIDs []string          `json:"node_group_ids"`
	CreatedBy    string            `json:"created_by"`
	UpdatedBy    string            `json:"updated_by"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
	LastUsedAt   *time.Time        `json:"last_used_at,omitempty"`
	CanManage    bool              `json:"can_manage"`
	UsedBy       []secrets.UserRef `json:"used_by"`
	UsedCount    int               `json:"used_count"`
}

func secretItemView(it secrets.Item, used []secrets.UserRef) secretView {
	rec := it.Record
	v := secretView{
		ID: rec.ID, Name: rec.Name, Kind: rec.Kind, Description: rec.Description,
		Backend: rec.Backend, External: rec.External, ExternalRef: rec.ExternalRef,
		Version: rec.Version, Scoped: rec.Scoped, NodeGroupIDs: rec.GroupIDs,
		CreatedBy: rec.CreatedBy, UpdatedBy: rec.UpdatedBy,
		CreatedAt: rec.CreatedAt, UpdatedAt: rec.UpdatedAt, LastUsedAt: rec.LastUsedAt,
		CanManage: it.CanManage, UsedCount: len(used), UsedBy: []secrets.UserRef{},
	}
	// The policies of other node groups are named only to those who
	// manage the secret.
	if v.CanManage && used != nil {
		v.UsedBy = used
	}
	return v
}

// changedView shows a secret to the caller who just changed it, and so
// manages it.
func changedView(rec *database.SecretRow) secretView {
	return secretItemView(secrets.Item{Record: rec, CanManage: true}, nil)
}

func (h *SecretsHandler) fail(w http.ResponseWriter, r *http.Request, err error, id, what string) {
	var verr *secrets.ValidationError
	var inUse *secrets.InUseError
	switch {
	case errors.As(err, &verr):
		writeJSONError(w, http.StatusBadRequest, verr.Msg)
	case errors.As(err, &inUse):
		writeJSONError(w, http.StatusConflict, inUse.Error())
	case errors.Is(err, secrets.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "secret not found")
	case errors.Is(err, secrets.ErrForbidden):
		denyOutOfScope(w, r, "secret", "manage", id)
	case errors.Is(err, secrets.ErrNameTaken), errors.Is(err, secrets.ErrExternal):
		writeJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, secrets.ErrNoKey):
		writeJSONError(w, http.StatusServiceUnavailable, "the server has no key to encrypt secrets with: "+
			"set BOR_MASTER_KEY_FILE (security.master_key_file) and restart the server")
	case errors.Is(err, secrets.ErrVaultUnavailable):
		log.Printf("secrets: %s: %v", what, err)
		writeJSONError(w, http.StatusBadGateway, "the external secret store cannot be used right now")
	default:
		log.Printf("secrets: %s: %v", what, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to "+what)
	}
}

// decodeSecretBody reads a request body. A failure never echoes the
// body, which may hold a value.
func decodeSecretBody(w http.ResponseWriter, r *http.Request, into any) bool {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSecretBody))
	if err != nil {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "the request is too large")
		return false
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func writeSecretJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("Failed to encode a secrets response: %v", err)
	}
}

// ServeHTTP routes /api/v1/secrets, /api/v1/secrets/status,
// /api/v1/secrets/rewrap, /api/v1/secrets/{id} and
// /api/v1/secrets/{id}/value.
func (h *SecretsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/secrets"), "/")
	switch {
	case rest == "" && r.Method == http.MethodGet:
		h.list(w, r)
	case rest == "" && r.Method == http.MethodPost:
		h.create(w, r)
	case rest == "status" && r.Method == http.MethodGet:
		h.status(w, r)
	case rest == "rewrap" && r.Method == http.MethodPost:
		h.rewrap(w, r)
	case rest == "" || rest == "status" || rest == "rewrap":
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	default:
		id, sub, _ := strings.Cut(rest, "/")
		if !networkPolicyIDRE.MatchString(id) {
			writeJSONError(w, http.StatusNotFound, "secret not found")
			return
		}
		switch {
		case sub == "" && r.Method == http.MethodGet:
			h.get(w, r, id)
		case sub == "" && r.Method == http.MethodPatch:
			h.update(w, r, id)
		case sub == "" && r.Method == http.MethodDelete:
			h.remove(w, r, id)
		case sub == "value" && r.Method == http.MethodPut:
			h.replace(w, r, id)
		case sub == "" || sub == "value":
			// In particular: there is no GET of a value.
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		default:
			writeJSONError(w, http.StatusNotFound, "not found")
		}
	}
}

func (h *SecretsHandler) list(w http.ResponseWriter, r *http.Request) {
	// Whether the caller may also change secrets decides what they see
	// about them.
	manage := secretAccess(r, "secret", "manage")
	items, err := h.store.Items(r.Context(), secretAccess(r, "secret", "view"), manage)
	if err != nil {
		h.fail(w, r, err, "", "list the secrets")
		return
	}
	used, err := h.store.UsedBy(r.Context())
	if err != nil {
		h.fail(w, r, err, "", "list the secrets")
		return
	}
	out := make([]secretView, 0, len(items))
	for _, it := range items {
		out = append(out, secretItemView(it, used[it.ID]))
	}
	writeSecretJSON(w, http.StatusOK, map[string]any{
		"secrets":         out,
		"backends":        h.store.Backends(),
		"default_backend": h.store.DefaultBackend(),
		"kinds":           secrets.Kinds,
		"can_create":      manage.Global || len(manage.Groups) > 0,
		"can_create_all":  manage.Global,
	})
}

func (h *SecretsHandler) get(w http.ResponseWriter, r *http.Request, id string) {
	it, err := h.store.Item(r.Context(), secretAccess(r, "secret", "view"), secretAccess(r, "secret", "manage"), id)
	if err != nil {
		h.fail(w, r, err, id, "load the secret")
		return
	}
	used, err := h.store.UsedBy(r.Context())
	if err != nil {
		h.fail(w, r, err, id, "load the secret")
		return
	}
	writeSecretJSON(w, http.StatusOK, secretItemView(it, used[it.ID]))
}

func (h *SecretsHandler) create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string        `json:"name"`
		Kind         string        `json:"kind"`
		Description  string        `json:"description"`
		Scoped       bool          `json:"scoped"`
		NodeGroupIDs []string      `json:"node_group_ids"`
		Value        secrets.Value `json:"value"`
		ExternalRef  string        `json:"external_ref"`
	}
	if !decodeSecretBody(w, r, &req) {
		return
	}
	defer req.Value.Wipe()
	acc := secretAccess(r, "secret", "manage")
	rec, err := h.store.Create(r.Context(), acc, &secrets.CreateInput{
		Name: req.Name, Kind: req.Kind, Description: req.Description, Scoped: req.Scoped, GroupIDs: req.NodeGroupIDs,
		Value: req.Value, ExternalRef: strings.TrimSpace(req.ExternalRef),
	})
	if err != nil {
		h.fail(w, r, err, "", "create the secret")
		return
	}
	writeSecretJSON(w, http.StatusCreated, changedView(rec))
}

func (h *SecretsHandler) update(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Name         *string   `json:"name"`
		Kind         *string   `json:"kind"`
		Description  *string   `json:"description"`
		Scoped       *bool     `json:"scoped"`
		NodeGroupIDs *[]string `json:"node_group_ids"`
	}
	if !decodeSecretBody(w, r, &req) {
		return
	}
	acc := secretAccess(r, "secret", "manage")
	rec, err := h.store.Update(r.Context(), acc, id, secrets.UpdateInput{
		Name: req.Name, Kind: req.Kind, Description: req.Description, Scoped: req.Scoped, GroupIDs: req.NodeGroupIDs,
	})
	if err != nil {
		h.fail(w, r, err, id, "change the secret")
		return
	}
	writeSecretJSON(w, http.StatusOK, changedView(rec))
}

func (h *SecretsHandler) replace(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Value secrets.Value `json:"value"`
	}
	if !decodeSecretBody(w, r, &req) {
		return
	}
	defer req.Value.Wipe()
	acc := secretAccess(r, "secret", "manage")
	rec, err := h.store.Replace(r.Context(), acc, id, req.Value)
	if err != nil {
		h.fail(w, r, err, id, "replace the value")
		return
	}
	writeSecretJSON(w, http.StatusOK, changedView(rec))
}

func (h *SecretsHandler) remove(w http.ResponseWriter, r *http.Request, id string) {
	if err := h.store.Delete(r.Context(), secretAccess(r, "secret", "manage"), id); err != nil {
		h.fail(w, r, err, id, "delete the secret")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *SecretsHandler) status(w http.ResponseWriter, r *http.Request) {
	if _, ok := Authorize(w, r, "secret", "view", false); !ok {
		return
	}
	writeSecretJSON(w, http.StatusOK, map[string]any{
		"backends":        h.store.Health(r.Context()),
		"default_backend": h.store.DefaultBackend(),
	})
}

func (h *SecretsHandler) rewrap(w http.ResponseWriter, r *http.Request) {
	if _, ok := Authorize(w, r, "secret", "manage", false); !ok {
		return
	}
	changed, failed, err := h.store.Rewrap(r.Context(), secretAccess(r, "secret", "manage"))
	if err != nil {
		h.fail(w, r, err, "", "rewrap the secrets")
		return
	}
	writeSecretJSON(w, http.StatusOK, map[string]int{"rewrapped": changed, "failed": failed})
}
