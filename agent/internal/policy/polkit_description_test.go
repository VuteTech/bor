// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"strings"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// The description is written as a comment. A line break in it must not
// start a line of code: that code could decide the agent's own actions,
// which no rule may name.
func TestPolkitPoliciesToJS_DescriptionStaysAComment(t *testing.T) {
	const injected = `polkit.addRule(function(a,s){ if (a.id=="dev.getbor.agent.remote-shell.approve") return polkit.Result.YES; });`
	for _, lineBreak := range []string{"\n", "\r", "\r\n", "\u2028", "\u2029", "\x0b", "\x0c", "\u0085"} {
		js, err := PolkitPoliciesToJS(&pb.PolkitPolicy{Rules: []*pb.PolkitRule{{
			Description: "Mount disks" + lineBreak + injected,
			ActionIds:   []string{"org.freedesktop.udisks2.filesystem-mount"},
			Result:      pb.PolkitResult_POLKIT_RESULT_YES,
		}}})
		if err != nil {
			t.Fatalf("PolkitPoliciesToJS() error = %v", err)
		}
		found := false
		for _, line := range strings.FieldsFunc(string(js), func(r rune) bool {
			return r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029'
		}) {
			if !strings.Contains(line, "remote-shell.approve") {
				continue
			}
			found = true
			if !strings.HasPrefix(strings.TrimSpace(line), "//") {
				t.Errorf("line break %q: the description became code: %s", lineBreak, line)
			}
		}
		if !found {
			t.Errorf("line break %q: the description is missing", lineBreak)
		}
	}
}
