// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"context"
	"net/http"
	"net/http/httptest"

	platformaudit "dev.vute.tech/Bor/platform/audit"
	"dev.vute.tech/Bor/platform/httpapi"

	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/services"
)

// reqWithUser builds a request of a signed-in user.
func reqWithUser(method, url string) *http.Request {
	r := httptest.NewRequest(method, url, http.NoBody)
	return httpapi.WithUser(r, &services.Claims{UserID: "test-user", Username: "tester"})
}

// scopeAuthorizer returns fixed grants for every user.
type scopeAuthorizer struct {
	grants map[string]authz.Scope
}

func (a *scopeAuthorizer) Grants(context.Context, string) (authz.Grants, error) {
	return authz.NewGrants(a.grants), nil
}

func (a *scopeAuthorizer) HasPermission(ctx context.Context, userID, resource, action string) (bool, error) {
	g, err := a.Grants(ctx, userID)
	return !g.Scope(resource, action).IsEmpty(), err
}

// captureSink records emitted audit events.
type captureSink struct {
	events []*platformaudit.Event
}

func (c *captureSink) Emit(_ context.Context, e *platformaudit.Event) {
	c.events = append(c.events, e)
}

func newAuditingGate(grants map[string]authz.Scope) (*PermissionGate, *captureSink) {
	sink := &captureSink{}
	auditSvc := services.NewAuditService(nil)
	auditSvc.AddSink(sink)
	return NewPermissionGate(&scopeAuthorizer{grants: grants}, auditSvc, false), sink
}

func serve(mw func(http.Handler) http.Handler, h http.HandlerFunc, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mw(h).ServeHTTP(rec, req)
	return rec
}
