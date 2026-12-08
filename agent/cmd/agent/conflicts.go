// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"context"
	"strings"
	"sync"

	"github.com/VuteTech/Bor/agent/internal/policy"
	"github.com/VuteTech/Bor/agent/internal/policyclient"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
	"google.golang.org/protobuf/proto"
)

// policySources maps policy ID -> name and binding priority of every
// policy received on the stream. The browser caches hold the policy
// content only, so their merges look the binding up here.
var (
	policySourcesMu sync.Mutex
	policySources   = make(map[string]prioritymerge.Source)
)

// rememberPolicySource records the name and binding priority a policy
// arrived with.
func rememberPolicySource(pi *policyclient.PolicyInfo) {
	if pi == nil || pi.ID == "" {
		return
	}
	policySourcesMu.Lock()
	defer policySourcesMu.Unlock()
	policySources[pi.ID] = prioritymerge.Source{ID: pi.ID, Name: pi.Name, Priority: pi.Priority}
}

// forgetPolicySource drops the record of a deleted policy.
func forgetPolicySource(id string) {
	policySourcesMu.Lock()
	defer policySourcesMu.Unlock()
	delete(policySources, id)
}

// policySource returns the recorded binding of a policy. A policy that
// was never recorded gets its ID as the name and priority 0.
func policySource(id string) prioritymerge.Source {
	policySourcesMu.Lock()
	defer policySourcesMu.Unlock()
	if s, ok := policySources[id]; ok {
		return s
	}
	return prioritymerge.Source{ID: id, Name: id}
}

// browserEntries pairs the cached policies of a browser type with their
// bindings and returns the policy IDs.
func browserEntries[P proto.Message](cache map[string]P) (entries []policy.BrowserEntry, ids []string) {
	for id, pol := range cache {
		entries = append(entries, policy.BrowserEntry{Source: policySource(id), Policy: pol})
		ids = append(ids, id)
	}
	return entries, ids
}

// withConflicts adds an error item for every conflict the policy takes
// part in to its compliance result and turns the result into an error.
// A policy outside every conflict keeps its result.
func withConflicts(policyID string, status pb.ComplianceStatus, message string, items []*pb.ComplianceItemResult, conflicts []prioritymerge.Conflict) (pb.ComplianceStatus, string, []*pb.ComplianceItemResult) {
	own := prioritymerge.InvolvedIn(conflicts, policyID)
	if len(own) == 0 {
		return status, message, items
	}
	out := make([]*pb.ComplianceItemResult, 0, len(items)+len(own))
	out = append(out, items...)
	msgs := make([]string, 0, len(own))
	for i := range own {
		c := &own[i]
		out = append(out, &pb.ComplianceItemResult{
			SchemaId: c.Schema,
			Key:      c.Key,
			Status:   pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
			Message:  c.Message(),
		})
		msgs = append(msgs, c.Key+": "+c.Message())
	}
	text := strings.Join(msgs, "; ")
	if status == pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR && message != "" {
		text = message + "; " + text
	}
	return pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, text, out
}

// reportWithConflicts reports the compliance of one policy, with the
// conflicts it takes part in.
func reportWithConflicts(ctx context.Context, client *policyclient.Client, policyID string, status pb.ComplianceStatus, message string, items []*pb.ComplianceItemResult, conflicts []prioritymerge.Conflict) {
	status, message, items = withConflicts(policyID, status, message, items, conflicts)
	_ = client.ReportComplianceWithStatus(ctx, policyID, status, message, items)
}

// reportDeployed reports the policies of a type whose result is the same
// for all of them as compliant, except those in a conflict.
func reportDeployed(ctx context.Context, client *policyclient.Client, ids []string, conflicts []prioritymerge.Conflict) {
	for _, id := range ids {
		if len(prioritymerge.InvolvedIn(conflicts, id)) == 0 {
			_ = client.ReportCompliance(ctx, id, true, "Deployed")
			continue
		}
		reportWithConflicts(ctx, client, id, pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, "Deployed", nil, conflicts)
	}
}
