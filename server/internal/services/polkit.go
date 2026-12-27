// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"fmt"
	"strings"
	"unicode"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// polkitAgentNamespace holds the polkit actions the Bor agent itself
// asks about, such as a user's approval of a remote shell request. A
// policy that decided them would answer in the user's place.
const polkitAgentNamespace = "dev.getbor.agent."

// ValidatePolkitContent refuses a Polkit policy with a rule that names
// the agent's own action namespace, or whose description is not one line. Content it cannot read is left to
// the agent, as before; the agent also keeps broad prefixes away from
// the namespace when it writes the rules.
func ValidatePolkitContent(content string) error {
	var pol pb.PolkitPolicy
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(content), &pol); err != nil {
		return nil //nolint:nilerr // unreadable content is not this check's concern
	}
	reserved := strings.TrimSuffix(polkitAgentNamespace, ".")
	for _, rule := range pol.GetRules() {
		// The agent writes the description as a one-line comment of the
		// rules file: a line break in it would start a line of code.
		if strings.ContainsFunc(rule.GetDescription(), func(r rune) bool {
			return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
		}) {
			return fmt.Errorf("polkit rule %q: the description must be one line without control characters", rule.GetDescription())
		}
		for _, id := range append(append([]string{}, rule.GetActionIds()...), rule.GetActionPrefixes()...) {
			if strings.HasPrefix(id, reserved) {
				return fmt.Errorf("polkit rule %q names %s: the actions under %s are reserved for the Bor agent", rule.GetDescription(), id, polkitAgentNamespace)
			}
		}
	}
	return nil
}
