// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/secrets"
	"github.com/VuteTech/Bor/server/internal/secrets/secretstest"
)

var secretMethods = []MethodPermission{
	{Method: http.MethodGet, Resource: "secret", Action: "view"},
	{Method: http.MethodPost, Resource: "secret", Action: "manage"},
	{Method: http.MethodPut, Resource: "secret", Action: "manage"},
	{Method: http.MethodPatch, Resource: "secret", Action: "manage"},
	{Method: http.MethodDelete, Resource: "secret", Action: "manage"},
}

type secretsAPI struct {
	t     *testing.T
	h     *SecretsHandler
	repo  *secretstest.Repo
	store *secrets.Store
	seen  strings.Builder // every response body and audit event
}

func newSecretsAPI(t *testing.T) *secretsAPI {
	t.Helper()
	st, repo := secretstest.NewStore(t)
	a := &secretsAPI{t: t, h: NewSecretsHandler(st), repo: repo, store: st}
	st.OnAudit(func(_ context.Context, e *secrets.Event) {
		enc, _ := json.Marshal(e)
		a.seen.Write(enc)
	})
	return a
}

func (a *secretsAPI) call(grants map[string]authz.Scope, method, path, body string) (code int, out map[string]any) {
	a.t.Helper()
	gate, sink := newAuditingGate(grants)
	req := reqWithUser(method, path)
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(req.Context())
	}
	rec := httptest.NewRecorder()
	gate.RequireScopedMethod(secretMethods)(a.h).ServeHTTP(rec, req)
	a.seen.WriteString(rec.Body.String())
	for _, e := range sink.events {
		fmt.Fprintf(&a.seen, "%+v %+v", e, e.Payload)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

var (
	secretAdmin = map[string]authz.Scope{"secret:view": authz.GlobalScope(), "secret:manage": authz.GlobalScope()}
	berlinAdmin = map[string]authz.Scope{"secret:view": authz.GroupScope("berlin"), "secret:manage": authz.GroupScope("berlin")}
	parisViewer = map[string]authz.Scope{"secret:view": authz.GroupScope("paris")}
)

func TestSecretsAPI_WriteOnly(t *testing.T) {
	const marker = "API-CANARY-51c0-value"
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	a := newSecretsAPI(t)

	code, out := a.call(secretAdmin, http.MethodPost, "/api/v1/secrets", `{"name":"Wi-Fi","kind":"passphrase","value":"`+marker+`"}`)
	if code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, out)
	}
	id, _ := out["id"].(string)
	for _, k := range []string{"value", "ciphertext", "wrapped_dek", "WrappedDEK", "Ciphertext"} {
		if _, ok := out[k]; ok {
			t.Errorf("the answer has a %q field", k)
		}
	}
	if out["version"] != float64(1) || out["created_by"] != "tester" || out["can_manage"] != true {
		t.Errorf("created: %v", out)
	}

	// Nothing reads a value back.
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/secrets/" + id + "/value"},
		{http.MethodPost, "/api/v1/secrets/" + id + "/value"},
		{http.MethodGet, "/api/v1/secrets/" + id + "/reveal"},
		{http.MethodGet, "/api/v1/secrets/" + id + "?reveal=true"},
		{http.MethodGet, "/api/v1/secrets?include=value"},
	} {
		code, _ = a.call(secretAdmin, c.method, c.path, "")
		if code == http.StatusOK && c.method == http.MethodGet && strings.Contains(c.path, "/value") {
			t.Errorf("%s %s answered 200", c.method, c.path)
		}
	}
	if code, _ = a.call(secretAdmin, http.MethodGet, "/api/v1/secrets/"+id+"/value", ""); code != http.StatusMethodNotAllowed {
		t.Errorf("GET of a value = %d, want 405", code)
	}

	code, out = a.call(secretAdmin, http.MethodPut, "/api/v1/secrets/"+id+"/value", `{"value":"`+marker+`-next"}`)
	if code != http.StatusOK || out["version"] != float64(2) {
		t.Errorf("replace = %d %v", code, out)
	}
	// Refusals: none repeats what was sent.
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPost, "/api/v1/secrets", `{"name":"Wi-Fi","value":"` + marker + `"}`, http.StatusConflict},
		{http.MethodPost, "/api/v1/secrets", `{"name":"x","value":"` + marker + `","surprise":1}`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/secrets", `{"name":"x","value":{"nested":"` + marker + `"}}`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/secrets", `{"name":"x","value":"` + marker, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/secrets", `{"name":"x","value":"` + marker + strings.Repeat("y", 70000) + `"}`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/secrets", `{"name":"x","value":"` + marker + strings.Repeat("y", 200000) + `"}`, http.StatusRequestEntityTooLarge},
		{http.MethodPut, "/api/v1/secrets/" + id + "/value", `{"value":""}`, http.StatusBadRequest},
		{http.MethodPut, "/api/v1/secrets/00000000-0000-4000-8000-000000000000/value", `{"value":"` + marker + `"}`, http.StatusNotFound},
		{http.MethodPut, "/api/v1/secrets/not-an-id/value", `{"value":"` + marker + `"}`, http.StatusNotFound},
		{http.MethodPost, "/api/v1/secrets", `{"name":"ext","external_ref":"a/b"}`, http.StatusBadRequest},
	} {
		if code, out = a.call(secretAdmin, c.method, c.path, c.body); code != c.want {
			t.Errorf("%s %s = %d %v, want %d", c.method, c.path, code, out, c.want)
		}
	}

	// In use: listed, and not deletable.
	a.repo.Policies = []database.SecretUser{{PolicyID: "p1", Name: "Office Wi-Fi", Type: "Network", Content: `{"psk":"` + secrets.Ref(id) + `"}`}}
	code, out = a.call(secretAdmin, http.MethodGet, "/api/v1/secrets", "")
	list, _ := out["secrets"].([]any)
	if code != http.StatusOK || len(list) != 1 || list[0].(map[string]any)["used_count"] != float64(1) {
		t.Fatalf("list = %d %v", code, out)
	}
	if code, out = a.call(secretAdmin, http.MethodDelete, "/api/v1/secrets/"+id, ""); code != http.StatusConflict || !strings.Contains(out["error"].(string), "Office Wi-Fi") {
		t.Errorf("delete while in use = %d %v", code, out)
	}
	a.repo.Policies = nil
	if code, _ = a.call(secretAdmin, http.MethodPatch, "/api/v1/secrets/"+id, `{"description":"lobby"}`); code != http.StatusOK {
		t.Errorf("patch = %d", code)
	}
	if code, _ = a.call(secretAdmin, http.MethodPost, "/api/v1/secrets/rewrap", ""); code != http.StatusOK {
		t.Errorf("rewrap = %d", code)
	}
	if code, _ = a.call(secretAdmin, http.MethodGet, "/api/v1/secrets/status", ""); code != http.StatusOK {
		t.Errorf("status = %d", code)
	}
	if code, _ = a.call(secretAdmin, http.MethodDelete, "/api/v1/secrets/"+id, ""); code != http.StatusNoContent {
		t.Errorf("delete = %d", code)
	}

	for name, text := range map[string]string{"log": logs.String(), "answers and audit events": a.seen.String()} {
		if strings.Contains(text, marker) {
			t.Errorf("the value appears in the %s", name)
		}
	}
	if !strings.Contains(a.seen.String(), "secret.create") || !strings.Contains(a.seen.String(), "secret.replace") || !strings.Contains(a.seen.String(), "secret.delete") {
		t.Error("the changes were not audited")
	}
}

func TestSecretsAPI_NodeGroupScope(t *testing.T) {
	a := newSecretsAPI(t)
	code, out := a.call(secretAdmin, http.MethodPost, "/api/v1/secrets", `{"name":"global","value":"v"}`)
	if code != http.StatusCreated {
		t.Fatal(code, out)
	}
	globalID := out["id"].(string)
	code, out = a.call(berlinAdmin, http.MethodPost, "/api/v1/secrets", `{"name":"berlin","value":"v","scoped":true,"node_group_ids":["berlin"]}`)
	if code != http.StatusCreated {
		t.Fatal(code, out)
	}
	berlinID := out["id"].(string)
	code, out = a.call(secretAdmin, http.MethodPost, "/api/v1/secrets", `{"name":"both","value":"v","scoped":true,"node_group_ids":["berlin","paris"]}`)
	if code != http.StatusCreated {
		t.Fatal(code, out)
	}
	bothID := out["id"].(string)

	for _, c := range []struct {
		name               string
		grants             map[string]authz.Scope
		method, path, body string
		want               int
	}{
		{"scoped admin creates a global secret", berlinAdmin, http.MethodPost, "/api/v1/secrets", `{"name":"x","value":"v"}`, http.StatusBadRequest},
		{"scoped admin creates for a foreign group", berlinAdmin, http.MethodPost, "/api/v1/secrets", `{"name":"x","value":"v","scoped":true,"node_group_ids":["paris"]}`, http.StatusForbidden},
		{"scoped admin reads a global secret", berlinAdmin, http.MethodGet, "/api/v1/secrets/" + globalID, "", http.StatusNotFound},
		{"scoped admin replaces a global secret", berlinAdmin, http.MethodPut, "/api/v1/secrets/" + globalID + "/value", `{"value":"v"}`, http.StatusNotFound},
		{"scoped admin replaces a shared secret", berlinAdmin, http.MethodPut, "/api/v1/secrets/" + bothID + "/value", `{"value":"v"}`, http.StatusForbidden},
		{"scoped admin deletes a shared secret", berlinAdmin, http.MethodDelete, "/api/v1/secrets/" + bothID, "", http.StatusForbidden},
		{"scoped admin widens a secret", berlinAdmin, http.MethodPatch, "/api/v1/secrets/" + berlinID, `{"node_group_ids":["berlin","paris"]}`, http.StatusForbidden},
		{"scoped admin makes a secret global", berlinAdmin, http.MethodPatch, "/api/v1/secrets/" + berlinID, `{"scoped":false}`, http.StatusBadRequest},
		{"scoped admin rewraps", berlinAdmin, http.MethodPost, "/api/v1/secrets/rewrap", "", http.StatusForbidden},
		{"viewer creates", parisViewer, http.MethodPost, "/api/v1/secrets", `{"name":"x","value":"v","scoped":true,"node_group_ids":["paris"]}`, http.StatusForbidden},
		{"viewer replaces", parisViewer, http.MethodPut, "/api/v1/secrets/" + bothID + "/value", `{"value":"v"}`, http.StatusForbidden},
		{"viewer of another group reads", parisViewer, http.MethodGet, "/api/v1/secrets/" + berlinID, "", http.StatusNotFound},
		{"viewer reads a shared secret", parisViewer, http.MethodGet, "/api/v1/secrets/" + bothID, "", http.StatusOK},
		{"no grant", map[string]authz.Scope{}, http.MethodGet, "/api/v1/secrets", "", http.StatusForbidden},
		{"scoped admin replaces own secret", berlinAdmin, http.MethodPut, "/api/v1/secrets/" + berlinID + "/value", `{"value":"v2"}`, http.StatusOK},
	} {
		if code, out = a.call(c.grants, c.method, c.path, c.body); code != c.want {
			t.Errorf("%s: %d %v, want %d", c.name, code, out, c.want)
		}
	}

	code, out = a.call(berlinAdmin, http.MethodGet, "/api/v1/secrets", "")
	list, _ := out["secrets"].([]any)
	if code != http.StatusOK || len(list) != 2 {
		t.Fatalf("berlin sees %d secrets: %v", len(list), out)
	}
	for _, it := range list {
		s := it.(map[string]any)
		groups, _ := json.Marshal(s["node_group_ids"])
		if strings.Contains(string(groups), "paris") {
			t.Errorf("berlin sees the groups of others: %s", groups)
		}
		if s["name"] == "both" && s["can_manage"] != false {
			t.Error("a shared secret is shown as manageable")
		}
	}
	if out["can_create"] != true || out["can_create_all"] != false {
		t.Errorf("flags: %v %v", out["can_create"], out["can_create_all"])
	}
	_, out = a.call(parisViewer, http.MethodGet, "/api/v1/secrets", "")
	if out["can_create"] != false {
		t.Error("a viewer is told they can create")
	}
}

func TestSecretAccessFromScope(t *testing.T) {
	gate, _ := newAuditingGate(map[string]authz.Scope{"policy:edit": authz.GroupScope("b", "a")})
	serve(gate.RequireScoped("policy", "edit"), func(_ http.ResponseWriter, r *http.Request) {
		acc := secrets.AccessFrom(withSecretAccess(r, "edit").Context())
		if acc.Global || strings.Join(acc.Groups, ",") != "a,b" || acc.User != "tester" {
			t.Errorf("access = %+v", acc)
		}
		if none := secrets.AccessFrom(withSecretAccess(r, "create").Context()); none.Global || len(none.Groups) != 0 {
			t.Errorf("a permission that is not held gave access: %+v", none)
		}
	}, reqWithUser(http.MethodPut, "/api/v1/policies/x"))
}
