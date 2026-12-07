// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"fmt"
	"regexp"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"google.golang.org/protobuf/encoding/protojson"
)

// cryptoPolicyNameRE is the charset of crypto-policies profile and
// subpolicy names. The names become an argument of update-crypto-policies
// and file names the agent looks up, so nothing else is accepted. The
// agent checks them again.
var cryptoPolicyNameRE = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_-]{0,63}$`)

// cryptoPolicyMaxSubpolicies bounds each subpolicy list.
const cryptoPolicyMaxSubpolicies = 16

// ValidateCryptoPolicyContent validates system crypto policy JSON content.
func ValidateCryptoPolicyContent(content string) error {
	if strings.TrimSpace(content) == "" || content == "{}" {
		return fmt.Errorf("crypto policy content is empty")
	}
	var pol pb.CryptoPolicy
	if err := protojson.Unmarshal([]byte(content), &pol); err != nil {
		return fmt.Errorf("invalid crypto policy: %w", err)
	}
	profile := pol.GetProfile()
	switch {
	case profile == "":
		return fmt.Errorf("crypto policy needs a profile, for example DEFAULT or FUTURE")
	case !cryptoPolicyNameRE.MatchString(profile):
		return fmt.Errorf("profile %q: use capital letters, digits, '-' and '_'", profile)
	case profile == "FIPS":
		return fmt.Errorf("the FIPS profile is not managed here: FIPS mode also needs the kernel and boot configuration")
	}
	seen := map[string]bool{}
	for _, list := range []struct {
		field string
		names []string
	}{{"subpolicies", pol.GetSubpolicies()}, {"optional subpolicies", pol.GetOptionalSubpolicies()}} {
		if len(list.names) > cryptoPolicyMaxSubpolicies {
			return fmt.Errorf("too many %s (at most %d)", list.field, cryptoPolicyMaxSubpolicies)
		}
		for _, name := range list.names {
			if !cryptoPolicyNameRE.MatchString(name) {
				return fmt.Errorf("subpolicy %q: use capital letters, digits, '-' and '_'", name)
			}
			if seen[name] {
				return fmt.Errorf("subpolicy %q is listed more than once", name)
			}
			seen[name] = true
		}
	}
	return nil
}
