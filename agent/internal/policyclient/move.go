// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policyclient

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// MoveOrder is the order of a server to belong to another one.
type MoveOrder struct {
	ID             string
	Address        string
	EnrollmentPort int
	PolicyPort     int
	// CABundlePEM verifies the enrollment port of that server.
	CABundlePEM []byte
	Token       string
}

// ReportMoveResult tells the server that ordered a move how it went.
func (c *Client) ReportMoveResult(ctx context.Context, moveID string, success bool, message string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := c.client.ReportMoveResult(ctx, &pb.ReportMoveResultRequest{MoveId: moveID, Success: success, Message: message}); err != nil {
		return fmt.Errorf("ReportMoveResult RPC failed: %w", err)
	}
	return nil
}

// ConfirmMove tells the server the agent moved to that it stays. final
// reports whether asking again is pointless.
func (c *Client) ConfirmMove(ctx context.Context, moveID string) (final bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = c.client.ConfirmMove(ctx, &pb.ConfirmMoveRequest{MoveId: moveID})
	switch grpcstatus.Code(err) {
	case codes.OK:
		return true, nil
	case codes.NotFound, codes.Unimplemented:
		return true, fmt.Errorf("ConfirmMove RPC failed: %w", err)
	default:
		return false, fmt.Errorf("ConfirmMove RPC failed: %w", err)
	}
}
