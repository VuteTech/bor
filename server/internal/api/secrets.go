// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"net/http"

	"dev.vute.tech/Bor/platform/httpapi"

	"github.com/VuteTech/Bor/server/internal/secrets"
)

// SecretStore is the secrets manager as the REST API uses it
// (*secrets.Store implements it). Nothing in it returns a value.
type SecretStore = httpapi.SecretStore

// SecretsHandler serves /api/v1/secrets (Settings -> Secrets). The API
// is write-only: a value can be set and replaced, never read.
type SecretsHandler = httpapi.SecretsHandler

// NewSecretsHandler creates the secrets API of the shared platform with
// the names Bor uses in it.
func NewSecretsHandler(store SecretStore) *SecretsHandler {
	return httpapi.NewSecretsHandler(store, httpapi.SecretsOptions{
		GroupsField: "node_group_ids",
		NoKeyHint:   "set BOR_MASTER_KEY_FILE (security.master_key_file) and restart the server",
	})
}

// SecretAccess returns the node groups in which the caller of r may do
// action on resource, as the secrets manager needs it.
func SecretAccess(r *http.Request, resource, action string) secrets.Access {
	return httpapi.SecretAccess(r, resource, action)
}

// withSecretAccess records, for the code that saves policy content, the
// node groups in which the caller may do action on policies.
func withSecretAccess(r *http.Request, action string) *http.Request {
	return httpapi.WithSecretAccess(r, "policy", action)
}
