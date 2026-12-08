// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/policysecret"
	"github.com/VuteTech/Bor/server/internal/secrets"
	"github.com/VuteTech/Bor/server/internal/secrets/secretstest"
)

// A secret must not get a value, and a policy must not be released with
// a secret, that the setting referring to the secret does not accept.
func TestSecretValuesAreCheckedEarly(t *testing.T) {
	const marker = "EARLY-CANARY"
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	st, repo := secretstest.NewStore(t)
	st.OnValidate(ValidatePolicyContentByType)
	ctx := context.Background()
	acc := secrets.System("t")
	create := func(name, value string) *database.SecretRow {
		t.Helper()
		rec, err := st.Create(ctx, acc, &secrets.CreateInput{Name: name, Value: secrets.NewValue(value)})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	isInvalid := func(err error) bool {
		var verr *secrets.ValidationError
		return errors.As(err, &verr)
	}

	home := create("home", "https://example.org/"+marker)
	other := create("other", "https://example.org/other")
	token := create("token", marker)
	homepage := func(ref string) string { return fmt.Sprintf(`{"Homepage":{"URL":%q}}`, ref) }
	repo.Policies = []database.SecretUser{
		{PolicyID: "p1", Name: "Browser", Type: "Firefox", Content: homepage(secrets.Ref(home.ID))},
		{PolicyID: "p2", Name: "Token", Type: "Chrome", Content: fmt.Sprintf(`{"CloudManagementEnrollmentToken":%q}`, secrets.Ref(token.ID))},
		// Fails the checks of its type on its own: not the secret's fault.
		{PolicyID: "p3", Name: "Broken draft", Type: "Firefox", Content: fmt.Sprintf(`{"Homepage":{"URL":%q},"DNSOverHTTPS":{"ProviderURL":"ftp://x"}}`, secrets.Ref(other.ID))},
	}

	t.Run("replace", func(t *testing.T) {
		_, err := st.Replace(ctx, acc, home.ID, secrets.NewValue("javascript:alert('"+marker+"')"))
		if !isInvalid(err) || !strings.Contains(err.Error(), `"Browser"`) {
			t.Fatalf("a value the policy does not accept: %v", err)
		}
		if strings.Contains(err.Error(), marker) {
			t.Fatalf("the error quotes the value: %v", err)
		}
		if rec, gerr := st.Get(ctx, acc, home.ID); gerr != nil || rec.Version != 1 {
			t.Fatalf("the secret changed: %+v, %v", rec, gerr)
		}
		if _, err = st.Replace(ctx, acc, home.ID, secrets.NewValue("https://example.org/new")); err != nil {
			t.Fatalf("an accepted value: %v", err)
		}
		// A setting without a check takes any value.
		if _, err = st.Replace(ctx, acc, token.ID, secrets.NewValue("javascript:"+marker)); err != nil {
			t.Fatalf("a token: %v", err)
		}
		// A policy that fails already does not stand in the way.
		if _, err = st.Replace(ctx, acc, other.ID, secrets.NewValue("javascript:"+marker)); err != nil {
			t.Fatalf("a secret of a policy that fails on its own: %v", err)
		}
	})

	t.Run("release", func(t *testing.T) {
		policysecret.SetManager(st)
		t.Cleanup(func() { policysecret.SetManager(nil) })
		bad := create("bad", "file:///etc/"+marker)
		if err := policysecret.CheckValues(ctx, "Firefox", homepage(secrets.Ref(bad.ID))); !isInvalid(err) {
			t.Fatalf("a policy whose secret holds a refused address: %v", err)
		} else if strings.Contains(err.Error(), marker) {
			t.Fatalf("the error quotes the value: %v", err)
		}
		if err := policysecret.CheckValues(ctx, "Firefox", homepage(secrets.Ref(home.ID))); err != nil {
			t.Fatalf("a policy whose secret holds an address: %v", err)
		}
		if err := policysecret.CheckValues(ctx, "Firefox", homepage("https://example.org/")); err != nil {
			t.Fatalf("a policy without secrets: %v", err)
		}
		// A secret that cannot be read is left to the delivery.
		if err := policysecret.CheckValues(ctx, "Firefox", homepage(secrets.Ref("11111111-1111-4111-8111-111111111111"))); err != nil {
			t.Fatalf("an unknown secret: %v", err)
		}
	})

	if strings.Contains(logs.String(), marker) {
		t.Errorf("the log quotes a value: %s", logs.String())
	}
}
