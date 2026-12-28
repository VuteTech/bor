// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package exthost

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	platform "dev.vute.tech/Bor/platform/exthost"

	"github.com/VuteTech/Bor/server/internal/api"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/policysecret"
	"github.com/VuteTech/Bor/server/internal/secrets"
	"github.com/VuteTech/Bor/server/internal/services"
	"github.com/VuteTech/Bor/server/pkg/ext"
)

func (h *host) Sharing() ext.Sharing {
	return &sharing{base: h.Host, deps: h.deps, module: h.name, objects: database.NewSharedObjectRepository(h.deps.DB)}
}

// sharing implements ext.Sharing.
type sharing struct {
	base    *platform.Host
	deps    *Deps
	module  string
	objects *database.SharedObjectRepository
}

func (s *sharing) NodeGroups(ctx context.Context) ([]ext.NodeGroup, error) {
	groups, err := database.NewNodeGroupRepository(s.deps.DB).ListAll(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ext.NodeGroup, 0, len(groups))
	for _, g := range groups {
		out = append(out, ext.NodeGroup{ID: g.ID, Name: g.Name, Managed: g.ManagedBy != ""})
	}
	return out, nil
}

func (s *sharing) UserGroups(ctx context.Context) ([]ext.UserGroup, error) {
	groups, err := s.deps.Groups.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ext.UserGroup, 0, len(groups))
	for _, g := range groups {
		out = append(out, ext.UserGroup{ID: g.ID, Name: g.Name, Managed: g.SharedBy != ""})
	}
	return out, nil
}

func (s *sharing) SensitiveAccess(ctx context.Context) (bool, error) {
	value, err := database.NewSettingsRepository(s.deps.DB).Get(ctx, database.CentralSensitiveAccessKey)
	return value == "true", err
}

func (s *sharing) SetSensitiveAccess(r *http.Request, allowed bool) error {
	ctx := r.Context()
	claims := api.GetUserFromContext(ctx)
	if claims == nil {
		return ext.ErrNotLocalAdmin
	}
	admin, err := s.deps.Auth.IsLocalSuperAdmin(ctx, claims.UserID)
	if err != nil {
		return err
	}
	if !admin {
		return ext.ErrNotLocalAdmin
	}
	return database.NewSettingsRepository(s.deps.DB).Set(ctx, database.CentralSensitiveAccessKey, strconv.FormatBool(allowed))
}

func (s *sharing) Export(ctx context.Context, nodeGroupIDs, userGroupIDs []string) (*ext.SharedSet, []ext.SharedProblem, error) {
	set, err := s.objects.Export(ctx, nodeGroupIDs, userGroupIDs)
	if err != nil {
		return nil, nil, err
	}
	var known map[string]ext.SharedSecret
	var problems []ext.SharedProblem
	policies := set.Policies[:0]
	for i := range set.Policies {
		p := set.Policies[i]
		if strings.Contains(p.Content, policysecret.Prefix) {
			// Encrypted with the key of this server, so of no use elsewhere.
			problems = append(problems, ext.SharedProblem{Kind: ext.SharedKindPolicy, ID: p.ID, Name: p.Name,
				Message: "the policy contains a secret that is not in the secrets manager; restart the server to move it there"})
			continue
		}
		refs := secrets.FindRefs(p.Content)
		if len(refs) > 0 && known == nil {
			if known, err = s.secrets(ctx); err != nil {
				return nil, nil, err
			}
		}
		for _, id := range refs {
			secret, ok := known[id]
			if !ok {
				secret = ext.SharedSecret{ID: id, Name: id}
			}
			p.Secrets = append(p.Secrets, secret)
		}
		policies = append(policies, p)
	}
	set.Policies = policies
	return set, problems, nil
}

func (s *sharing) secrets(ctx context.Context) (map[string]ext.SharedSecret, error) {
	out := map[string]ext.SharedSecret{}
	if s.deps.SecretStore == nil {
		return out, nil
	}
	rows, err := s.deps.SecretStore.List(ctx, secrets.System("ext:"+s.module))
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.ID] = ext.SharedSecret{ID: r.ID, Name: r.Name, Kind: r.Kind}
	}
	return out, nil
}

// check says why this server cannot apply a policy.
func check(p *ext.SharedPolicy) error {
	if !services.KnownPolicyType(p.Type) {
		return fmt.Errorf("this version of the server does not know policies of the type %q; update it", p.Type)
	}
	if err := services.ValidatePolicyContentByType(p.Type, p.Content); err != nil {
		return fmt.Errorf("this version of the server does not accept the policy: %w", err)
	}
	return nil
}

func (s *sharing) Apply(ctx context.Context, set *ext.SharedSet) ([]ext.SharedProblem, error) {
	if set == nil {
		set = &ext.SharedSet{}
	}
	res, err := s.objects.Apply(ctx, s.module, set, check)
	if err != nil {
		return nil, err
	}
	for _, c := range res.Changes {
		s.audit(ctx, "shared_"+c.Kind+"."+c.Action, c.Kind, c.ID, map[string]string{"name": c.Name})
	}
	if len(res.Groups) > 0 {
		s.resync(res.Groups)
	}
	problems := res.Problems
	names := map[string]ext.SharedSecret{}
	users := map[string][]string{}
	var ids []string
	for i := range set.Policies {
		p := &set.Policies[i]
		for _, secret := range p.Secrets {
			if _, seen := names[secret.ID]; !seen {
				ids = append(ids, secret.ID)
			}
			names[secret.ID] = secret
			users[secret.ID] = append(users[secret.ID], p.Name)
		}
	}
	if len(ids) == 0 {
		return problems, nil
	}
	missing, err := s.objects.MissingSecrets(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if missing[id] {
			problems = append(problems, ext.SharedProblem{Kind: ext.SharedKindSecret, ID: id, Name: names[id].Name,
				Message: "there is no value for the secret yet; nodes do not get " + strings.Join(users[id], ", ") + " without it"})
		}
	}
	return problems, nil
}

func (s *sharing) Release(ctx context.Context) error {
	n, err := s.objects.Release(ctx, s.module)
	if err != nil || n == 0 {
		return err
	}
	log.Printf("%s: %d shared objects are local now", s.module, n)
	s.audit(ctx, "shared_objects.released", "policy", "", map[string]string{"objects": fmt.Sprint(n)})
	return nil
}

func (s *sharing) AdoptNodeGroup(ctx context.Context, localID string, shared *ext.SharedNodeGroup) error {
	if err := s.objects.Adopt(ctx, s.module, localID, shared); err != nil {
		return err
	}
	s.audit(ctx, "shared_node_group.adopted", "node_group", shared.ID, map[string]string{"name": shared.Name, "local_id": localID})
	// The nodes are the same, under another id.
	s.resync([]string{shared.ID})
	return nil
}

func (s *sharing) resync(groupIDs []string) {
	if s.deps.ResyncGroups != nil {
		s.deps.ResyncGroups(groupIDs...)
	}
}

func (s *sharing) audit(ctx context.Context, action, resourceType, resourceID string, details map[string]string) {
	s.base.AuditChange(ctx, action, resourceType, resourceID, details)
}
