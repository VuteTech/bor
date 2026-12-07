// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"strings"
	"testing"
)

func TestValidateCryptoPolicyContent(t *testing.T) {
	many := `"A0","A1","A2","A3","A4","A5","A6","A7","A8","A9","A10","A11","A12","A13","A14","A15","A16"`
	cases := []struct {
		name, content, wantErr string
	}{
		{"profile only", `{"profile":"FUTURE"}`, ""},
		{"with subpolicies", `{"profile":"DEFAULT","subpolicies":["NO-SHA1"],"optionalSubpolicies":["PQ","TEST-PQ"]}`, ""},
		{"snake case field", `{"profile":"DEFAULT","optional_subpolicies":["PQ"]}`, ""},
		{"empty", `{}`, "empty"},
		{"blank", ` `, "empty"},
		{"malformed", `{"profile":`, "invalid crypto policy"},
		{"no profile", `{"subpolicies":["NO-SHA1"]}`, "needs a profile"},
		{"lower case profile", `{"profile":"default"}`, "capital letters"},
		{"profile with separator", `{"profile":"DEFAULT:PQ"}`, "capital letters"},
		{"profile with path", `{"profile":"../X"}`, "capital letters"},
		{"FIPS", `{"profile":"FIPS"}`, "FIPS mode"},
		{"bad subpolicy", `{"profile":"DEFAULT","subpolicies":["NO SHA1"]}`, "subpolicy"},
		{"option-like subpolicy", `{"profile":"DEFAULT","subpolicies":["--set"]}`, "subpolicy"},
		{"duplicate", `{"profile":"DEFAULT","subpolicies":["PQ"],"optionalSubpolicies":["PQ"]}`, "more than once"},
		{"too many", `{"profile":"DEFAULT","subpolicies":[` + many + `]}`, "too many"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCryptoPolicyContent(tc.content)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}
