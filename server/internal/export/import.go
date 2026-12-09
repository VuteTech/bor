// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package export

import (
	"context"
	"fmt"
	"strings"

	"github.com/VuteTech/Bor/server/internal/models"
)

// Store interfaces — implemented by the policy/binding/node-group services.

// PolicyStore is the slice of PolicyService the importer needs.
type PolicyStore interface {
	ListAllPolicies(ctx context.Context) ([]*models.Policy, error)
	CreatePolicy(ctx context.Context, req *models.CreatePolicyRequest, createdBy string) (*models.Policy, error)
	UpdatePolicy(ctx context.Context, id string, req *models.UpdatePolicyRequest) (*models.Policy, error)
	// SavePolicyRevision stores the pending revision of a released policy.
	SavePolicyRevision(ctx context.Context, id string, req *models.SavePolicyRevisionRequest, actor string) (*models.PolicyRevision, error)
}

// BindingStore is the slice of PolicyBindingService the importer needs.
type BindingStore interface {
	ListBindings(ctx context.Context) ([]*models.PolicyBindingWithDetails, error)
	UpdateBinding(ctx context.Context, id string, req *models.UpdatePolicyBindingRequest) (*models.PolicyBinding, error)
	CreateBinding(ctx context.Context, req *models.CreatePolicyBindingRequest) (*models.PolicyBinding, error)
}

// GroupStore is the slice of NodeGroupService the importer needs.
type GroupStore interface {
	ListNodeGroups(ctx context.Context) ([]*models.NodeGroup, error)
}

// Conflict handling for policies whose display name already exists and for
// bindings whose policy and node group are already bound.
const (
	OnConflictError      = "error"
	OnConflictSkip       = "skip"
	OnConflictNewVersion = "new-version"
)

// Options controls import behavior.
type Options struct {
	DryRun     bool
	OnConflict string // OnConflict* constants; default OnConflictError
	Actor      string // username recorded as created_by
}

// DocResult reports the outcome for one document in the bundle.
type DocResult struct {
	Doc     int    `json:"doc"` // 1-based document index
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Status  string `json:"status"` // created | updated | skipped | error
	Message string `json:"message,omitempty"`
}

// Report is the structured result of an import (or dry run).
type Report struct {
	Ok      bool        `json:"ok"`
	DryRun  bool        `json:"dry_run"`
	Created int         `json:"created"`
	Updated int         `json:"updated"`
	Skipped int         `json:"skipped"`
	Errors  int         `json:"errors"`
	Results []DocResult `json:"results"`
	// Conflicts lists, for a dry run, the bindings of the bundle that
	// would meet another policy of the same type at the same priority
	// with different settings. They are warnings: the import goes ahead.
	Conflicts []ConflictWarning `json:"conflicts,omitempty"`
	// Planned holds the bindings a dry run would create or change. The
	// caller derives Conflicts from it.
	Planned []PlannedBinding `json:"-"`
}

// PlannedBinding is a binding a dry run would create or change, with its
// policy as it would be after the import. The policy has no ID when the
// bundle creates it.
type PlannedBinding struct {
	Doc       int
	Name      string
	Policy    *models.Policy
	GroupID   string
	GroupName string
	Priority  int
	// ExistingBindingID is the binding whose priority would change.
	ExistingBindingID string
}

// ConflictWarning names the policies a binding of the bundle would be in
// conflict with.
type ConflictWarning struct {
	Doc        int                      `json:"doc"`
	Name       string                   `json:"name"`
	PolicyName string                   `json:"policy_name"`
	GroupName  string                   `json:"group_name"`
	Conflicts  []models.BindingConflict `json:"conflicts"`
}

// ContentValidator is injected by the API layer to run the per-type service
// validators (services.Validate*Content) without an import cycle.
type ContentValidator func(policyType, content string) error

type pendingPolicy struct {
	doc      int
	slug     string
	name     string
	desc     string
	ptype    string
	content  string
	existing *models.Policy // non-nil when OnConflict resolves to update
	// asRevision: the existing policy is released, so the import becomes
	// its pending revision and nodes keep the released content.
	asRevision bool
	skip       bool
}

type pendingBinding struct {
	doc        int
	name       string
	policyRef  string
	groupID    string
	groupName  string
	priority   int
	policySlug bool // ref resolved against an in-file slug
	policyID   string
	existing   *models.PolicyBinding // binding already on the server for this policy and group
	skip       bool                  // leave the existing binding untouched
	skipReason string
}

// bindingKey identifies a binding by the pair the database keeps unique.
type bindingKey struct{ policyID, groupID string }

// Import validates the whole bundle first and creates resources only when
// every document is valid ("validate all, then execute"): nothing is written
// for a bundle containing any invalid document. Execution-stage failures
// (e.g. concurrent deletes) are reported per document.
func Import(ctx context.Context, policies PolicyStore, bindings BindingStore, groups GroupStore, validate ContentValidator, data []byte, opts Options) (*Report, error) {
	if opts.OnConflict == "" {
		opts.OnConflict = OnConflictError
	}
	switch opts.OnConflict {
	case OnConflictError, OnConflictSkip, OnConflictNewVersion:
	default:
		return nil, fmt.Errorf("invalid on_conflict %q", opts.OnConflict)
	}

	report := &Report{DryRun: opts.DryRun}
	fail := func(doc int, kind, name, msg string) {
		report.Errors++
		report.Results = append(report.Results, DocResult{Doc: doc, Kind: kind, Name: name, Status: "error", Message: msg})
	}

	docs, err := SplitAndConvert(data)
	if err != nil {
		return nil, err
	}

	existing, err := policies.ListAllPolicies(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list policies: %w", err)
	}
	byName := make(map[string]*models.Policy, len(existing))
	for _, p := range existing {
		byName[p.Name] = p
	}
	groupList, err := groups.ListNodeGroups(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list node groups: %w", err)
	}
	groupByName := make(map[string]string, len(groupList))
	for _, g := range groupList {
		groupByName[g.Name] = g.ID
	}
	bindingList, err := bindings.ListBindings(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list policy bindings: %w", err)
	}
	bindingByKey := make(map[bindingKey]*models.PolicyBinding, len(bindingList))
	for _, eb := range bindingList {
		bindingByKey[bindingKey{eb.PolicyID, eb.GroupID}] = &eb.PolicyBinding
	}

	// ── Pass 1: parse + validate every document ──
	var pendingPolicies []*pendingPolicy
	var pendingBindings []*pendingBinding
	slugs := make(map[string]*pendingPolicy)
	bindingsInFile := make(map[bindingKey]bool)
	namesInFile := make(map[string]bool)

	for i, doc := range docs {
		n := i + 1
		res, err := ParseResource(doc)
		if err != nil {
			fail(n, "", "", err.Error())
			continue
		}
		switch res.Kind {
		case "Policy":
			spec := res.GetPolicy()
			if spec == nil {
				fail(n, res.Kind, "", "missing spec")
				continue
			}
			name := strings.TrimSpace(res.GetMetadata().GetDisplayName())
			if name == "" {
				name = strings.TrimSpace(res.GetMetadata().GetName())
			}
			if name == "" {
				fail(n, res.Kind, "", "metadata.displayName (or name) is required")
				continue
			}
			if namesInFile[name] {
				fail(n, res.Kind, name, "duplicate policy name in bundle")
				continue
			}
			namesInFile[name] = true
			raw, err := ContentJSON(spec)
			if err != nil {
				fail(n, res.Kind, name, err.Error())
				continue
			}
			// Canonicalize (schema check + casing normalization), then run
			// the same per-type validator the create API uses.
			canon, err := CanonicalizeContent(spec.GetType(), raw)
			if err != nil {
				fail(n, res.Kind, name, err.Error())
				continue
			}
			if validate != nil {
				if err := validate(spec.GetType(), canon); err != nil {
					fail(n, res.Kind, name, err.Error())
					continue
				}
			}
			p := &pendingPolicy{
				doc:     n,
				slug:    res.GetMetadata().GetName(),
				name:    name,
				desc:    res.GetMetadata().GetDescription(),
				ptype:   spec.GetType(),
				content: canon,
			}
			if prev, ok := byName[name]; ok {
				switch opts.OnConflict {
				case OnConflictError:
					fail(n, res.Kind, name, "a policy with this name already exists (on_conflict=error)")
					continue
				case OnConflictSkip:
					p.skip = true
				case OnConflictNewVersion:
					switch prev.State {
					case models.PolicyStateDraft:
					case models.PolicyStateReleased:
						p.asRevision = true
					default:
						fail(n, res.Kind, name, fmt.Sprintf("existing policy is %s; restore it to draft before importing a new version", prev.State))
						continue
					}
					p.existing = prev
				}
			}
			if p.slug != "" {
				if _, dup := slugs[p.slug]; dup {
					fail(n, res.Kind, name, fmt.Sprintf("duplicate metadata.name %q in bundle", p.slug))
					continue
				}
				slugs[p.slug] = p
			}
			pendingPolicies = append(pendingPolicies, p)

		case "PolicyBinding":
			spec := res.GetBinding()
			if spec == nil {
				fail(n, res.Kind, "", "missing spec")
				continue
			}
			name := res.GetMetadata().GetName()
			if spec.GetPolicy() == "" || spec.GetGroup() == "" {
				fail(n, res.Kind, name, "spec.policy and spec.group are required")
				continue
			}
			b := &pendingBinding{
				doc:       n,
				name:      name,
				policyRef: spec.GetPolicy(),
				priority:  int(spec.GetPriority()),
			}
			gid, ok := groupByName[spec.GetGroup()]
			if !ok {
				fail(n, res.Kind, name, fmt.Sprintf("node group %q does not exist on this server", spec.GetGroup()))
				continue
			}
			b.groupID = gid
			b.groupName = spec.GetGroup()
			// existingPolicyID is the server-side policy the binding will
			// attach to, when there is one already: a policy that is updated
			// or skipped keeps its ID, a policy the bundle creates has none.
			existingPolicyID := ""
			if p, ok := slugs[b.policyRef]; ok {
				b.policySlug = true
				if prev, exists := byName[p.name]; exists {
					existingPolicyID = prev.ID
				}
			} else if prev, ok := byName[b.policyRef]; ok {
				b.policyID = prev.ID
				existingPolicyID = prev.ID
			} else {
				fail(n, res.Kind, name, fmt.Sprintf("policy %q not found in bundle or on this server", b.policyRef))
				continue
			}
			fileKey := bindingKey{existingPolicyID, gid}
			if existingPolicyID == "" {
				fileKey.policyID = "slug:" + b.policyRef
			}
			if bindingsInFile[fileKey] {
				fail(n, res.Kind, name, "duplicate binding for this policy and node group in bundle")
				continue
			}
			bindingsInFile[fileKey] = true
			if prev, ok := bindingByKey[bindingKey{existingPolicyID, gid}]; ok && existingPolicyID != "" {
				switch opts.OnConflict {
				case OnConflictError:
					fail(n, res.Kind, name, "a binding for this policy and node group already exists (on_conflict=error)")
					continue
				case OnConflictSkip:
					b.skip = true
					b.skipReason = "binding exists"
				case OnConflictNewVersion:
					b.existing = prev
					if prev.Priority == b.priority {
						b.skip = true
						b.skipReason = "binding exists with the same priority"
					}
				}
			}
			pendingBindings = append(pendingBindings, b)
		}
	}

	// A bundle with any invalid document is rejected wholesale.
	if report.Errors > 0 {
		report.Ok = false
		return report, nil
	}

	// ── Dry run: report what would happen ──
	if opts.DryRun {
		for _, p := range pendingPolicies {
			switch {
			case p.skip:
				report.Skipped++
				report.Results = append(report.Results, DocResult{Doc: p.doc, Kind: "Policy", Name: p.name, Status: "skipped", Message: "name exists"})
			case p.existing != nil:
				report.Updated++
				msg := "would update existing draft"
				if p.asRevision {
					msg = "would save a pending revision of the released policy; nodes keep the released version until it is published"
				}
				report.Results = append(report.Results, DocResult{Doc: p.doc, Kind: "Policy", Name: p.name, Status: "updated", Message: msg})
			default:
				report.Created++
				report.Results = append(report.Results, DocResult{Doc: p.doc, Kind: "Policy", Name: p.name, Status: "created", Message: "would create as draft"})
			}
		}
		for _, b := range pendingBindings {
			switch {
			case b.skip:
				report.Skipped++
				report.Results = append(report.Results, DocResult{Doc: b.doc, Kind: "PolicyBinding", Name: b.name, Status: "skipped", Message: b.skipReason})
			case b.existing != nil:
				report.Updated++
				report.Results = append(report.Results, DocResult{Doc: b.doc, Kind: "PolicyBinding", Name: b.name, Status: "updated",
					Message: fmt.Sprintf("would change priority from %d to %d", b.existing.Priority, b.priority)})
			default:
				report.Created++
				report.Results = append(report.Results, DocResult{Doc: b.doc, Kind: "PolicyBinding", Name: b.name, Status: "created", Message: "would create"})
			}
			if b.skip {
				continue
			}
			// The policy as the binding would deliver it after the import.
			policy := byName[b.policyRef]
			if p, ok := slugs[b.policyRef]; ok {
				policy = byName[p.name]
				if !p.skip {
					planned := &models.Policy{Name: p.name, Type: p.ptype, Content: p.content}
					if p.existing != nil {
						planned.ID = p.existing.ID
					}
					policy = planned
				}
			}
			if policy == nil {
				continue
			}
			pb := PlannedBinding{Doc: b.doc, Name: b.name, Policy: policy, GroupID: b.groupID, GroupName: b.groupName, Priority: b.priority}
			if b.existing != nil {
				pb.ExistingBindingID = b.existing.ID
			}
			report.Planned = append(report.Planned, pb)
		}
		report.Ok = true
		return report, nil
	}

	// ── Pass 2: execute ──
	createdBy := opts.Actor
	slugToID := make(map[string]string)
	skippedNames := make(map[string]bool)
	for _, p := range pendingPolicies {
		switch {
		case p.skip:
			report.Skipped++
			skippedNames[p.name] = true
			report.Results = append(report.Results, DocResult{Doc: p.doc, Kind: "Policy", Name: p.name, Status: "skipped", Message: "name exists"})
			if p.slug != "" {
				slugToID[p.slug] = byName[p.name].ID // bindings may still attach
			}
		case p.existing != nil && p.asRevision:
			if _, err := policies.SavePolicyRevision(ctx, p.existing.ID, &models.SavePolicyRevisionRequest{
				Description: &p.desc,
				Content:     &p.content,
			}, opts.Actor); err != nil {
				fail(p.doc, "Policy", p.name, err.Error())
				continue
			}
			report.Updated++
			if p.slug != "" {
				slugToID[p.slug] = p.existing.ID
			}
			report.Results = append(report.Results, DocResult{Doc: p.doc, Kind: "Policy", Name: p.name, Status: "updated",
				Message: "saved as a pending revision; publish it to apply"})
		case p.existing != nil:
			if _, err := policies.UpdatePolicy(ctx, p.existing.ID, &models.UpdatePolicyRequest{
				Description: &p.desc,
				Content:     &p.content,
			}); err != nil {
				fail(p.doc, "Policy", p.name, err.Error())
				continue
			}
			report.Updated++
			if p.slug != "" {
				slugToID[p.slug] = p.existing.ID
			}
			report.Results = append(report.Results, DocResult{Doc: p.doc, Kind: "Policy", Name: p.name, Status: "updated"})
		default:
			created, err := policies.CreatePolicy(ctx, &models.CreatePolicyRequest{
				Name:        p.name,
				Description: p.desc,
				Type:        p.ptype,
				Content:     p.content,
			}, createdBy)
			if err != nil {
				fail(p.doc, "Policy", p.name, err.Error())
				continue
			}
			report.Created++
			if p.slug != "" {
				slugToID[p.slug] = created.ID
			}
			report.Results = append(report.Results, DocResult{Doc: p.doc, Kind: "Policy", Name: p.name, Status: "created"})
		}
	}
	for _, b := range pendingBindings {
		if b.skip {
			report.Skipped++
			report.Results = append(report.Results, DocResult{Doc: b.doc, Kind: "PolicyBinding", Name: b.name, Status: "skipped", Message: b.skipReason})
			continue
		}
		if b.existing != nil {
			// Only the priority follows the bundle; whether the binding is
			// enabled stays an explicit decision made on the server.
			if _, err := bindings.UpdateBinding(ctx, b.existing.ID, &models.UpdatePolicyBindingRequest{Priority: &b.priority}); err != nil {
				fail(b.doc, "PolicyBinding", b.name, err.Error())
				continue
			}
			report.Updated++
			report.Results = append(report.Results, DocResult{Doc: b.doc, Kind: "PolicyBinding", Name: b.name, Status: "updated",
				Message: fmt.Sprintf("priority changed from %d to %d", b.existing.Priority, b.priority)})
			continue
		}
		id := b.policyID
		if b.policySlug {
			id = slugToID[b.policyRef]
		}
		if id == "" {
			fail(b.doc, "PolicyBinding", b.name, fmt.Sprintf("policy %q was not imported", b.policyRef))
			continue
		}
		if _, err := bindings.CreateBinding(ctx, &models.CreatePolicyBindingRequest{
			PolicyID: id,
			GroupID:  b.groupID,
			Priority: b.priority,
		}); err != nil {
			fail(b.doc, "PolicyBinding", b.name, err.Error())
			continue
		}
		report.Created++
		report.Results = append(report.Results, DocResult{Doc: b.doc, Kind: "PolicyBinding", Name: b.name, Status: "created"})
	}

	report.Ok = report.Errors == 0
	return report, nil
}
