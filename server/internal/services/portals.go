// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"fmt"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/portalrules"
	"google.golang.org/protobuf/encoding/protojson"
)

// ValidatePortalsContent validates a PortalsPolicy JSON string for release.
// The rules live in pkg/portalrules, which the agent applies again.
func ValidatePortalsContent(content string) error {
	if strings.TrimSpace(content) == "" || content == "{}" {
		return fmt.Errorf("desktop portals policy content is empty")
	}
	var pol pb.PortalsPolicy
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(content), &pol); err != nil {
		return fmt.Errorf("invalid desktop portals policy: %w", err)
	}
	return portalrules.Validate(&pol)
}
