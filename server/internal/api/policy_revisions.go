// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
)

// Revision routes /api/v1/policies/all/{id}/revision[/publish]: the pending
// edit of a released policy.
//
//	GET    .../revision          the pending revision (404 when there is none)
//	PUT    .../revision          create or update it
//	DELETE .../revision          discard it
//	POST   .../revision/publish  make it the released content
//
// Every change needs policy:edit on the policy, like the edit of a draft.
func (h *PolicyHandler) Revision(w http.ResponseWriter, r *http.Request, id, subpath string) {
	switch {
	case subpath == "revision" && r.Method == http.MethodGet:
		h.getRevision(w, r, id)
	case subpath == "revision" && r.Method == http.MethodPut:
		h.saveRevision(w, r, id)
	case subpath == "revision" && r.Method == http.MethodDelete:
		h.discardRevision(w, r, id)
	case subpath == "revision/publish" && r.Method == http.MethodPost:
		h.publishRevision(w, r, id)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// revisionActor is the user name of the caller.
func revisionActor(r *http.Request) string {
	if claims := GetUserFromContext(r.Context()); claims != nil {
		return claims.Username
	}
	return ""
}

// revisionError answers a failed revision request.
func revisionError(w http.ResponseWriter, err error, action string) {
	switch {
	case errors.Is(err, services.ErrPolicyNotFound), errors.Is(err, services.ErrNoPolicyRevision):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, services.ErrPolicyNotReleased), errors.Is(err, services.ErrManaged):
		writeJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, services.ErrRevisionNeedsSecondPerson):
		writeJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, services.ErrPolicyStorage):
		log.Printf("Failed to %s policy revision: %v", action, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to "+action+" the policy revision")
	default:
		// Validation errors name the field to correct.
		log.Printf("Failed to %s policy revision: %v", action, err)
		writeJSONError(w, http.StatusBadRequest, err.Error())
	}
}

func (h *PolicyHandler) getRevision(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := h.loadPolicy(w, r, id, ""); !ok {
		return
	}
	rev, err := h.policySvc.GetPolicyRevision(r.Context(), id)
	if err != nil {
		revisionError(w, err, "get")
		return
	}
	rev.NeedsSecondPerson = h.policySvc.RevisionNeedsSecondPerson(rev, revisionActor(r))
	respondJSON(w, rev)
}

func (h *PolicyHandler) saveRevision(w http.ResponseWriter, r *http.Request, id string) {
	existing, ok := h.loadPolicy(w, r, id, "edit")
	if !ok {
		return
	}
	r = withSecretAccess(r, "edit")

	var req models.SavePolicyRevisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// The saved content decides whether the revision runs commands.
	runsCommands := req.Content != nil && systemdExecRequired(existing.Type, *req.Content)
	if runsCommands && !h.allowSystemdExec(w, r, id, "save") {
		return
	}
	if req.Content != nil && macAuthorRequired(existing.Type, *req.Content) && !h.allowMacAuthor(w, r, id, "save") {
		return
	}

	actor := revisionActor(r)
	rev, err := h.policySvc.SavePolicyRevision(r.Context(), id, &req, actor)
	if err != nil {
		revisionError(w, err, "save")
		return
	}
	if req.Content != nil {
		if runsCommands {
			h.auditSystemdExec(r, id, "save", *req.Content)
		}
		h.auditMacCustom(r, id, "save", existing.Type, *req.Content)
		h.auditUpdatesHolds(r, id, "save", existing.Type, *req.Content)
	}
	rev.NeedsSecondPerson = h.policySvc.RevisionNeedsSecondPerson(rev, actor)
	respondJSON(w, rev)
}

func (h *PolicyHandler) discardRevision(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := h.loadPolicy(w, r, id, "edit"); !ok {
		return
	}
	if err := h.policySvc.DiscardPolicyRevision(r.Context(), id); err != nil {
		revisionError(w, err, "discard")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *PolicyHandler) publishRevision(w http.ResponseWriter, r *http.Request, id string) {
	existing, ok := h.loadPolicy(w, r, id, "edit")
	if !ok {
		return
	}
	rev, err := h.policySvc.GetPolicyRevision(r.Context(), id)
	if err != nil {
		revisionError(w, err, "publish")
		return
	}

	// A revision can be published by someone other than its author, so
	// publishing a command-running one needs systemd:exec too.
	runsCommands := systemdExecRequired(existing.Type, rev.Content)
	if runsCommands && !h.allowSystemdExec(w, r, id, "release") {
		return
	}
	if macAuthorRequired(existing.Type, rev.Content) && !h.allowMacAuthor(w, r, id, "release") {
		return
	}

	actor := revisionActor(r)
	policy, err := h.policySvc.PublishPolicyRevision(r.Context(), id, actor)
	if err != nil {
		revisionError(w, err, "publish")
		return
	}
	if runsCommands {
		h.auditSystemdExec(r, id, "release", rev.Content)
	}
	h.auditMacCustom(r, id, "release", existing.Type, rev.Content)
	h.auditUpdatesHolds(r, id, "release", existing.Type, rev.Content)

	respondJSON(w, policy)
	if h.OnPolicyChange != nil {
		h.OnPolicyChange(policy.ID)
	}
}
