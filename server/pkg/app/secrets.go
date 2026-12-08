// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package app

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/VuteTech/Bor/server/internal/config"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/escrow"
	"github.com/VuteTech/Bor/server/internal/policysecret"
	"github.com/VuteTech/Bor/server/internal/secrets"
	"github.com/VuteTech/Bor/server/internal/services"
	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
)

// newSecretStore builds the secrets manager with the backends the
// configuration asks for. A misconfigured backend stops the server:
// starting without it would make policies fail later, one by one.
func newSecretStore(cfg *config.Config, repo *database.SecretRepository, kek *escrow.Service) *secrets.Store {
	backends := []secrets.Backend{secrets.NewBuiltinBackend(kek)}
	def := cfg.Secrets.Backend
	if def == "" {
		def = secrets.BackendBuiltin
	}
	if v := cfg.Secrets.Vault; v.Address != "" {
		client, err := secrets.NewVaultClient(&secrets.VaultConfig{
			Address: v.Address, Namespace: v.Namespace, CAFile: v.CAFile,
			AuthMethod: v.AuthMethod, AuthMount: v.AuthMount, TokenFile: v.TokenFile,
			RoleID: v.RoleID, SecretIDFile: v.SecretIDFile,
			KubernetesRole: v.KubernetesRole, KubernetesJWTFile: v.KubernetesJWTFile,
			TransitMount: v.TransitMount, TransitKey: v.TransitKey,
			KVMount: v.KVMount, KVPrefix: v.KVPrefix,
			Timeout: time.Duration(v.TimeoutSeconds) * time.Second,
		})
		if err != nil {
			log.Fatalf("Failed to configure the external secret store: %v", err)
		}
		if v.TransitKey != "" || def == secrets.BackendVaultTransit {
			b, berr := secrets.NewVaultTransitBackend(client)
			if berr != nil {
				log.Fatalf("Failed to configure the external secret store: %v", berr)
			}
			backends = append(backends, b)
		}
		kv, kerr := secrets.NewVaultKVBackend(client)
		if kerr != nil {
			log.Fatalf("Failed to configure the external secret store: %v", kerr)
		}
		backends = append(backends, kv)
		log.Printf("External secret store configured at %s (%s authentication)", v.Address, firstOf(v.AuthMethod, "token"))
	}
	store, err := secrets.NewStore(repo, def, backends...)
	if err != nil {
		log.Fatalf("Failed to start the secrets manager: %v (set secrets.vault.address, or secrets.backend to builtin)", err)
	}
	if def == secrets.BackendBuiltin && !kek.Configured() {
		log.Println("Secrets manager: no key-encryption key; secrets cannot be stored until BOR_MASTER_KEY_FILE is set")
	} else {
		log.Printf("Secrets manager enabled (new secrets use the %s backend)", def)
	}
	return store
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// configSecret returns the value of a setting that may name a secret
// of the manager ("bor-secret:<id>") instead of holding the value.
func configSecret(store *secrets.Store, setting, value string) string {
	id, ok := secrets.RefID(value)
	if !ok {
		return value
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	v, err := store.ResolveInternal(ctx, id)
	if err != nil {
		log.Fatalf("The secret that %s refers to cannot be read: %v", setting, err) //nolint:gocritic // exitAfterDefer: intentional fatal on misconfiguration at startup
	}
	return v.RevealString()
}

// secretAudit records the changes of the secrets manager. An event
// names the secret and what happened to it, never its value.
func secretAudit(auditSvc *services.AuditService) func(ctx context.Context, e *secrets.Event) {
	return func(ctx context.Context, e *secrets.Event) {
		outcome := auditpb.Outcome_OUTCOME_SUCCESS
		if !e.Success {
			outcome = auditpb.Outcome_OUTCOME_FAILURE
		}
		// What the record says about the change: the name of the secret
		// and what happened, never the value.
		body, _ := json.Marshal(map[string]string{"name": e.Name, "detail": e.Detail})
		auditSvc.Emit(ctx, &auditpb.AuditEvent{
			OccurredAt: timestamppb.Now(),
			Actor:      &auditpb.Actor{UserId: e.ActorID, Username: e.Actor},
			Action:     e.Action,
			Resource:   &auditpb.Resource{Type: "secret", Id: e.ID, Name: e.Name},
			Outcome:    outcome,
			SrcIp:      e.SrcIP,
			Payload: &auditpb.AuditEvent_HttpChange{
				HttpChange: &auditpb.HttpPayload{BodyJson: string(body)},
			},
		})
	}
}

// migrateSealedPolicySecrets moves the values that an earlier version
// sealed inside the content of policies into the secrets manager.
func migrateSealedPolicySecrets(ctx context.Context, repo *database.SecretRepository) {
	users, err := repo.PoliciesWithReferences(ctx, policysecret.Prefix)
	if err != nil {
		log.Printf("WARNING: secrets: policies with values sealed in place could not be listed: %v", err)
		return
	}
	for _, u := range users {
		content, changed, merr := policysecret.MigrateContent(ctx, u.Type, u.Name, u.Content)
		if merr != nil {
			log.Printf("WARNING: secrets: the secrets of policy %s stay sealed in place: %v", u.PolicyID, merr)
			continue
		}
		if !changed {
			continue
		}
		if serr := repo.SetPolicyContent(ctx, u.PolicyID, content); serr != nil {
			log.Printf("WARNING: secrets: policy %s could not be updated: %v", u.PolicyID, serr)
			continue
		}
		log.Printf("Secrets manager: the secrets of policy %q moved into the secrets manager", u.Name)
	}
}
