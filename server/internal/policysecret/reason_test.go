// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policysecret

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/server/internal/escrow"
	"github.com/VuteTech/Bor/server/internal/secrets"
)

func TestReasonNeverQuotesTheError(t *testing.T) {
	const marker = "REASON-CANARY"
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"none", nil, ""},
		{"no key", fmt.Errorf("%s: %w", marker, ErrNoKey), "no key-encryption key"},
		{"unknown key", fmt.Errorf("%w: %q", escrow.ErrUnknownKEK, marker), "does not know"},
		{"name taken", fmt.Errorf("%s: %w", marker, secrets.ErrNameTaken), "exists already"},
		{"refused", &secrets.ValidationError{Msg: marker}, "refused the value"},
		{"other", errors.New(marker), "could not be opened or stored"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Reason(tc.err)
			if !strings.Contains(got, tc.want) || strings.Contains(got, marker) {
				t.Fatalf("Reason = %q", got)
			}
		})
	}
}
