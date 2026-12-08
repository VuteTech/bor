// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package harness

import (
	"context"
	"net/http"
)

// SecretRefPrefix precedes the id of a secret in a policy setting.
const SecretRefPrefix = "bor-secret:"

// Secret is what the API tells about a stored secret. There is no value:
// the API never returns one.
type Secret struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Version   int      `json:"version"`
	Scoped    bool     `json:"scoped"`
	GroupIDs  []string `json:"node_group_ids"`
	UsedCount int      `json:"used_count"`
}

// Ref is the text that stands for the secret in a policy setting.
func (s *Secret) Ref() string { return SecretRefPrefix + s.ID }

// CreateSecret stores a secret for all node groups.
func (a *API) CreateSecret(ctx context.Context, name, value string) (*Secret, error) {
	var s Secret
	err := a.Do(ctx, http.MethodPost, "/api/v1/secrets", map[string]any{
		"name": name, "kind": "password", "description": "end-to-end test",
		"scoped": false, "node_group_ids": []string{}, "value": value,
	}, &s)
	return &s, err
}

// GetSecret returns a secret as the API shows it.
func (a *API) GetSecret(ctx context.Context, id string) (*Secret, error) {
	var s Secret
	err := a.Do(ctx, http.MethodGet, "/api/v1/secrets/"+id, nil, &s)
	return &s, err
}

// ReplaceSecretValue stores a new value as the next version of a secret.
func (a *API) ReplaceSecretValue(ctx context.Context, id, value string) (*Secret, error) {
	var s Secret
	err := a.Do(ctx, http.MethodPut, "/api/v1/secrets/"+id+"/value", map[string]string{"value": value}, &s)
	return &s, err
}

// ScopeSecret limits a secret to the given node groups, or opens it to
// all of them when none is given.
func (a *API) ScopeSecret(ctx context.Context, id string, groupIDs ...string) error {
	if groupIDs == nil {
		groupIDs = []string{}
	}
	return a.Do(ctx, http.MethodPatch, "/api/v1/secrets/"+id, map[string]any{
		"scoped": len(groupIDs) > 0, "node_group_ids": groupIDs,
	}, nil)
}

// DeleteSecret deletes a secret.
func (a *API) DeleteSecret(ctx context.Context, id string) error {
	return a.Do(ctx, http.MethodDelete, "/api/v1/secrets/"+id, nil, nil)
}

// Raw sends a request and returns the response body as text.
func (a *API) Raw(ctx context.Context, method, path string) (string, error) {
	var out rawBody
	err := a.Do(ctx, method, path, nil, &out)
	return string(out), err
}

// rawBody keeps a JSON response as it came.
type rawBody []byte

// UnmarshalJSON implements json.Unmarshaler.
func (r *rawBody) UnmarshalJSON(b []byte) error {
	*r = append((*r)[:0], b...)
	return nil
}
