// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/bindingconflict"
	"github.com/VuteTech/Bor/server/internal/export"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
)

// ExportHandler serves policy export/import in the bor.dev/v1 envelope
// format.
type ExportHandler struct {
	policySvc  *services.PolicyService
	bindingSvc *services.PolicyBindingService
	groupSvc   *services.NodeGroupService
	auditSvc   *services.AuditService
	// az backs the systemd:exec check on import; nil refuses every
	// command-running Systemd policy in a bundle (fail closed).
	az authz.Authorizer
	// OnBindingChange is called after an import changes the priority of an
	// enabled binding, so the nodes of that group pick up the new order.
	OnBindingChange func(b *models.PolicyBinding)
}

// NewExportHandler wires the export/import endpoints to their services.
func NewExportHandler(policySvc *services.PolicyService, bindingSvc *services.PolicyBindingService, groupSvc *services.NodeGroupService, auditSvc *services.AuditService) *ExportHandler {
	return &ExportHandler{policySvc: policySvc, bindingSvc: bindingSvc, groupSvc: groupSvc, auditSvc: auditSvc}
}

// WithAuthorizer attaches the authorizer behind the systemd:exec check.
func (h *ExportHandler) WithAuthorizer(az authz.Authorizer) *ExportHandler {
	h.az = az
	return h
}

// callerHasSystemdExec reports whether the caller holds systemd:exec.
func (h *ExportHandler) callerHasSystemdExec(r *http.Request) bool {
	return h.callerHas(r, "systemd", "exec")
}

// callerHasMacAuthor reports whether the caller holds mac:author.
func (h *ExportHandler) callerHasMacAuthor(r *http.Request) bool {
	return h.callerHas(r, "mac", "author")
}

func (h *ExportHandler) callerHas(r *http.Request, resource, action string) bool {
	claims := GetUserFromContext(r.Context())
	if claims == nil || h.az == nil {
		return false
	}
	ok, err := h.az.HasPermission(r.Context(), claims.UserID, resource, action)
	return ok && err == nil
}

// Export handles GET /api/v1/policies/export?ids=a,b&include_bindings=true&format=yaml|json
func (h *ExportHandler) Export(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	wantIDs := map[string]bool{}
	if ids := strings.TrimSpace(q.Get("ids")); ids != "" {
		for _, id := range strings.Split(ids, ",") {
			if id = strings.TrimSpace(id); id != "" {
				wantIDs[id] = true
			}
		}
	}
	includeBindings := q.Get("include_bindings") == "true"
	format := q.Get("format")
	if format == "" {
		format = "yaml"
	}
	if format != "yaml" && format != "json" {
		http.Error(w, `{"error":"format must be yaml or json"}`, http.StatusBadRequest)
		return
	}

	all, err := h.visiblePolicies(r)
	if err != nil {
		http.Error(w, `{"error":"failed to list policies"}`, http.StatusInternalServerError)
		return
	}
	var selected []*models.Policy
	for _, p := range all {
		if len(wantIDs) == 0 || wantIDs[p.ID] {
			selected = append(selected, p)
		}
	}
	if len(selected) == 0 {
		http.Error(w, `{"error":"no matching policies"}`, http.StatusNotFound)
		return
	}

	// Stable slugs, unique within the bundle.
	slugByID := make(map[string]string, len(selected))
	used := map[string]int{}
	for _, p := range selected {
		s := export.Slugify(p.Name)
		used[s]++
		if used[s] > 1 {
			s = fmt.Sprintf("%s-%d", s, used[s])
		}
		slugByID[p.ID] = s
	}

	var docs [][]byte
	for _, p := range selected {
		doc, derr := export.BuildPolicyDoc(p, slugByID[p.ID])
		if derr != nil {
			http.Error(w, fmt.Sprintf(`{"error":%q}`, derr.Error()), http.StatusInternalServerError)
			return
		}
		docs = append(docs, doc)
	}
	if includeBindings {
		bindings, berr := h.bindingSvc.ListBindings(r.Context())
		if berr != nil {
			http.Error(w, `{"error":"failed to list bindings"}`, http.StatusInternalServerError)
			return
		}
		bindingScope := requestScope(r, "binding", "view")
		for _, b := range bindings {
			slug, ok := slugByID[b.PolicyID]
			if !ok || !bindingScope.Allows(b.GroupID) {
				continue
			}
			doc, derr := export.BuildBindingDoc(slug, b.PolicyName, b.GroupName, b.Priority)
			if derr != nil {
				http.Error(w, fmt.Sprintf(`{"error":%q}`, derr.Error()), http.StatusInternalServerError)
				return
			}
			docs = append(docs, doc)
		}
	}

	var out []byte
	var contentType, filename string
	if format == "json" {
		out, err = export.MarshalBundleJSON(docs)
		contentType, filename = "application/json", "bor-policies.json"
	} else {
		out, err = export.MarshalBundle(docs)
		contentType, filename = "application/yaml", "bor-policies.yaml"
	}
	if err != nil {
		http.Error(w, `{"error":"failed to serialize bundle"}`, http.StatusInternalServerError)
		return
	}
	if len(selected) == 1 {
		filename = slugByID[selected[0].ID] + "." + format
	}

	h.audit(r, "policy.export", fmt.Sprintf(`{"policies":%d,"bindings_included":%t}`, len(selected), includeBindings))

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	if _, err := w.Write(out); err != nil { //nolint:gosec // YAML/JSON attachment download (Content-Disposition), served with nosniff; never rendered as HTML
		log.Printf("Failed to write export response: %v", err)
	}
}

// Import handles POST /api/v1/policies/import?dry_run=true&on_conflict=error|skip|new-version
func (h *ExportHandler) Import(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, export.MaxBundleBytes))
	if err != nil {
		http.Error(w, `{"error":"request body too large or unreadable"}`, http.StatusRequestEntityTooLarge)
		return
	}

	claims := GetUserFromContext(r.Context())
	actor := ""
	if claims != nil {
		actor = claims.Username
	}
	opts := export.Options{
		DryRun:     r.URL.Query().Get("dry_run") == "true",
		OnConflict: r.URL.Query().Get("on_conflict"),
		Actor:      actor,
	}

	// A Systemd policy that deploys tasks or raw Exec* directives runs
	// commands as root on nodes; importing one needs systemd:exec on top of
	// policy:create. The check runs inside content validation because the
	// bundle, not the route, says which policies run commands.
	var commandSummaries []string
	var macSummaries []string
	hasExec := h.callerHasSystemdExec(r)
	hasAuthor := h.callerHasMacAuthor(r)
	execDenied, authorDenied := false, false
	validate := func(policyType, content string) error {
		if systemdExecRequired(policyType, content) {
			if !hasExec {
				execDenied = true
				return fmt.Errorf("this policy runs commands on nodes; the systemd:exec permission is required to import it")
			}
			commandSummaries = append(commandSummaries, services.SystemdCommandSummary(content))
		}
		if macAuthorRequired(policyType, content) {
			if !hasAuthor {
				authorDenied = true
				return fmt.Errorf("this policy carries custom SELinux or AppArmor policy text; the mac:author permission is required to import it")
			}
			macSummaries = append(macSummaries, `{"type":"`+policyType+`","content":`+services.MacCustomSummary(policyType, content)+`}`)
		}
		return services.ValidatePolicyContentByType(policyType, content)
	}

	report, err := export.Import(r.Context(),
		scopedPolicyStore{h: h, r: r},
		scopedBindingStore{h: h, r: r},
		scopedGroupStore{h: h, r: r},
		validate, body, opts)
	if execDenied {
		auditDenial(r, "systemd", "exec", "", "import of a command-running Systemd policy without systemd:exec")
	}
	if authorDenied {
		auditDenial(r, "mac", "author", "", "import of an SELinux or AppArmor policy with custom policy text without mac:author")
	}
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	// The preview warns about bindings that would put different values at
	// the same priority on the same nodes. The warning is advice: a failed
	// check must not stand in the way of the import.
	if opts.DryRun && report.Ok && len(report.Planned) > 0 {
		if conflicts, cerr := h.plannedConflicts(r, report.Planned); cerr != nil {
			log.Printf("Failed to check the import bundle for binding conflicts: %v", cerr)
		} else {
			report.Conflicts = conflicts
		}
	}

	if !opts.DryRun {
		h.audit(r, "policy.import", fmt.Sprintf(`{"created":%d,"updated":%d,"skipped":%d,"errors":%d}`,
			report.Created, report.Updated, report.Skipped, report.Errors))
		if report.Ok && len(commandSummaries) > 0 {
			h.audit(r, "policy.systemd_exec", `{"verb":"import","commands":[`+strings.Join(commandSummaries, ",")+`]}`)
		}
		if report.Ok && len(macSummaries) > 0 {
			h.audit(r, "policy.mac_custom", `{"verb":"import","policies":[`+strings.Join(macSummaries, ",")+`]}`)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if !report.Ok {
		w.WriteHeader(http.StatusUnprocessableEntity)
	}
	if err := json.NewEncoder(w).Encode(report); err != nil {
		log.Printf("Failed to encode import report: %v", err)
	}
}

// plannedConflicts checks the bindings a dry run would create or change
// against the bindings the caller can see and against each other.
func (h *ExportHandler) plannedConflicts(r *http.Request, planned []export.PlannedBinding) ([]export.ConflictWarning, error) {
	ctx := r.Context()
	bindings, err := (scopedBindingStore{h: h, r: r}).ListBindings(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list policy bindings: %w", err)
	}
	return bindingconflict.DetectPlanned(planned, bindings,
		func(groupID string) (map[string]int, error) { return h.bindingSvc.SharedNodeCounts(ctx, groupID) },
		func(id string) (*models.Policy, error) { return h.bindingSvc.GetPolicy(ctx, id) },
	)
}

func (h *ExportHandler) audit(r *http.Request, action, details string) {
	if h.auditSvc == nil {
		return
	}
	claims := GetUserFromContext(r.Context())
	username := ""
	if claims != nil {
		username = claims.Username
	}
	h.auditSvc.LogEvent(r.Context(), &models.AuditLog{
		Username:     username,
		Action:       action,
		ResourceType: "policy",
		Details:      details,
	})
}

// visiblePolicies lists the policies the caller may view (all of them for a
// global grant).
func (h *ExportHandler) visiblePolicies(r *http.Request) ([]*models.Policy, error) {
	all, err := h.policySvc.ListAllPolicies(r.Context())
	if err != nil {
		return nil, err
	}
	scope := requestScope(r, "policy", "view")
	if scope.IsGlobal() {
		return all, nil
	}
	idx, err := loadPolicyGroupIndex(r.Context(), h.bindingSvc)
	if err != nil {
		return nil, err
	}
	return filterVisiblePolicies(all, idx, scope, callerID(r.Context())), nil
}

// errOutOfScope is returned by the scoped import stores for objects outside
// the caller's node-group scope. The importer reports it per document.
var errOutOfScope = errors.New("outside your node-group scope")

// scopedPolicyStore restricts import to what the caller may see and change:
// name-conflict detection only sees visible policies, created policies are
// owned by the caller, and updates need policy:edit reach.
type scopedPolicyStore struct {
	h *ExportHandler
	r *http.Request
}

func (s scopedPolicyStore) ListAllPolicies(context.Context) ([]*models.Policy, error) {
	return s.h.visiblePolicies(s.r)
}

func (s scopedPolicyStore) CreatePolicy(ctx context.Context, req *models.CreatePolicyRequest, createdBy string) (*models.Policy, error) {
	req.CreatedByUserID = callerID(ctx)
	return s.h.policySvc.CreatePolicy(ctx, req, createdBy)
}

func (s scopedPolicyStore) UpdatePolicy(ctx context.Context, id string, req *models.UpdatePolicyRequest) (*models.Policy, error) {
	if err := s.canEdit(ctx, id); err != nil {
		return nil, err
	}
	return s.h.policySvc.UpdatePolicy(ctx, id, req)
}

// SavePolicyRevision stores the pending revision of a released policy the
// caller may edit.
func (s scopedPolicyStore) SavePolicyRevision(ctx context.Context, id string, req *models.SavePolicyRevisionRequest, actor string) (*models.PolicyRevision, error) {
	if err := s.canEdit(ctx, id); err != nil {
		return nil, err
	}
	return s.h.policySvc.SavePolicyRevision(ctx, id, req, actor)
}

// canEdit checks policy:edit on one policy for a scoped caller.
func (s scopedPolicyStore) canEdit(ctx context.Context, id string) error {
	scope := requestScope(s.r, "policy", "edit")
	if scope.IsGlobal() {
		return nil
	}
	policy, err := s.h.policySvc.GetPolicy(ctx, id)
	if err != nil || policy == nil {
		return fmt.Errorf("policy not found")
	}
	groupIDs, err := s.h.bindingSvc.GetGroupIDsForPolicy(ctx, id)
	if err != nil {
		return err
	}
	if !canWritePolicy(scope, policy, groupIDs, callerID(ctx)) {
		return errOutOfScope
	}
	return nil
}

// scopedBindingStore only creates bindings to in-scope groups, for policies
// the caller can see. Existing bindings are matched among the ones the caller
// can view, and changing one needs the same reach as the bindings API.
type scopedBindingStore struct {
	h *ExportHandler
	r *http.Request
}

func (s scopedBindingStore) ListBindings(ctx context.Context) ([]*models.PolicyBindingWithDetails, error) {
	all, err := s.h.bindingSvc.ListBindings(ctx)
	if err != nil {
		return nil, err
	}
	scope := requestScope(s.r, "binding", "view")
	visible := make([]*models.PolicyBindingWithDetails, 0, len(all))
	for _, b := range all {
		if scope.Allows(b.GroupID) {
			visible = append(visible, b)
		}
	}
	return visible, nil
}

func (s scopedBindingStore) UpdateBinding(ctx context.Context, id string, req *models.UpdatePolicyBindingRequest) (*models.PolicyBinding, error) {
	existing, err := s.h.bindingSvc.GetBinding(ctx, id)
	if err != nil || existing == nil || !requestScope(s.r, "binding", "view").Allows(existing.GroupID) {
		return nil, fmt.Errorf("policy binding not found")
	}
	if !requestScope(s.r, "binding", "toggle").Allows(existing.GroupID) {
		return nil, errOutOfScope
	}
	updated, err := s.h.bindingSvc.UpdateBinding(ctx, id, req)
	if err != nil {
		return nil, err
	}
	// A disabled binding delivers nothing, so its priority is not yet
	// visible to any node.
	if s.h.OnBindingChange != nil && updated != nil && updated.State == models.BindingStateEnabled {
		s.h.OnBindingChange(updated)
	}
	return updated, nil
}

func (s scopedBindingStore) CreateBinding(ctx context.Context, req *models.CreatePolicyBindingRequest) (*models.PolicyBinding, error) {
	if !requestScope(s.r, "binding", "create").Allows(req.GroupID) {
		return nil, errOutOfScope
	}
	if bound, err := s.h.policySvc.GetPolicy(ctx, req.PolicyID); err == nil && bound != nil {
		if _, _, reason := bindingReachDenied(s.r, bound.Type, bound.Content, req.GroupID); reason != "" {
			return nil, errors.New(reason)
		}
	}
	policyScope := requestScope(s.r, "policy", "view")
	if !policyScope.IsGlobal() {
		policy, err := s.h.policySvc.GetPolicy(ctx, req.PolicyID)
		if err != nil || policy == nil {
			return nil, fmt.Errorf("policy not found")
		}
		groupIDs, err := s.h.bindingSvc.GetGroupIDsForPolicy(ctx, req.PolicyID)
		if err != nil {
			return nil, err
		}
		if !canViewPolicy(policyScope, policy, groupIDs, callerID(ctx)) {
			return nil, fmt.Errorf("policy not found")
		}
	}
	return s.h.bindingSvc.CreateBinding(ctx, req)
}

// scopedGroupStore resolves group names only among the caller's visible
// groups, so a binding to an out-of-scope group fails as an unknown group.
type scopedGroupStore struct {
	h *ExportHandler
	r *http.Request
}

func (s scopedGroupStore) ListNodeGroups(ctx context.Context) ([]*models.NodeGroup, error) {
	groups, err := s.h.groupSvc.ListNodeGroups(ctx)
	if err != nil {
		return nil, err
	}
	scope := requestScope(s.r, "node_group", "view")
	visible := make([]*models.NodeGroup, 0, len(groups))
	for _, g := range groups {
		if scope.Allows(g.ID) {
			visible = append(visible, g)
		}
	}
	return visible, nil
}
