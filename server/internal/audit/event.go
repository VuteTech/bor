// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package audit describes the audit events of Bor to the outputs in the
// audit package of the platform module.
package audit

import (
	"encoding/json"
	"fmt"
	"strings"

	platformaudit "dev.vute.tech/Bor/platform/audit"
	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
)

// Profile returns the name of Bor in audit messages and what its actions
// mean. The rules of log collectors match on both.
func Profile() *platformaudit.Profile {
	const (
		update, remove    = platformaudit.OCSFUpdate, platformaudit.OCSFDelete
		low, medium, high = platformaudit.OCSFLow, platformaudit.OCSFMedium, platformaudit.OCSFHigh
	)
	return &platformaudit.Profile{Product: "Bor", Actions: map[string]platformaudit.Action{
		"tamper_detected": {CEF: 8, OCSF: high, Syslog: 4, Activity: update, ActivityName: "Modify"},

		// A recovery key left the escrow towards a human, or a released key
		// was never rotated: the gravest disk encryption events.
		"recoverykey.reveal":              {CEF: 8, OCSF: high},
		"recoverykey.release_unconfirmed": {CEF: 8, OCSF: high},
		"recoverykey.reveal_denied":       {CEF: 7, OCSF: medium},
		"luks.clone_suspected":            {CEF: 7, OCSF: medium},
		"recoverykey.release":             {CEF: 6, OCSF: medium, Activity: update},
		"recoverykey.handed_over":         {CEF: 6, OCSF: medium, Activity: update},
		"luks.drift":                      {CEF: 5, OCSF: medium},
		"recoverykey.rotate_request":      {CEF: 3, OCSF: low, Activity: update},
		"recoverykey.destroy":             {CEF: 3, OCSF: low, Activity: remove},
		"luks.tpm_reseal":                 {CEF: 3, OCSF: low, Activity: update},
		"recoverykey.escrow":              {CEF: 2, OCSF: low, Activity: update},
		"recoverykey.confirm":             {CEF: 2, OCSF: low, Activity: update},
		"recoverykey.taken_over":          {CEF: 2, OCSF: low, Activity: update},
		"tangserver.check":                {CEF: 2, OCSF: low, Activity: update},
		"flatpakrepo.refresh":             {CEF: 2, Activity: update},
		"flatpakrepo.upload":              {CEF: 2, Activity: update},
	}}
}

// Event converts an event of Bor for the outputs.
func Event(e *auditpb.AuditEvent) *platformaudit.Event {
	out := &platformaudit.Event{
		Actor:    platformaudit.Actor{UserID: e.GetActor().GetUserId(), Username: e.GetActor().GetUsername()},
		Action:   e.GetAction(),
		Resource: platformaudit.Resource{Type: e.GetResource().GetType(), ID: e.GetResource().GetId(), Name: e.GetResource().GetName()},
		SourceIP: e.GetSrcIp(),
	}
	if e.GetOccurredAt() != nil {
		out.OccurredAt = e.GetOccurredAt().AsTime()
	}
	switch e.GetOutcome() {
	case auditpb.Outcome_OUTCOME_SUCCESS:
		out.Outcome = platformaudit.OutcomeSuccess
	case auditpb.Outcome_OUTCOME_FAILURE:
		out.Outcome = platformaudit.OutcomeFailure
	default:
	}
	switch p := e.GetPayload().(type) {
	case *auditpb.AuditEvent_HttpChange:
		out.Payload = &platformaudit.Request{
			Method: p.HttpChange.GetMethod(), Path: p.HttpChange.GetPath(), Body: p.HttpChange.GetBodyJson(),
		}
	case *auditpb.AuditEvent_Tamper:
		out.Payload = &tamper{TamperPayload: p.Tamper, node: out.Actor.Username}
	}
	return out
}

// tamper is a managed file, or another managed resource such as a systemd
// unit, that was changed on a node.
type tamper struct {
	*auditpb.TamperPayload
	node string
}

// Details implements platformaudit.Payload with the JSON that the audit log
// page of the web UI reads.
func (t *tamper) Details() string {
	type process struct {
		PID  int32  `json:"pid"`
		Comm string `json:"comm"`
		User string `json:"user"`
	}
	processes := make([]process, 0, len(t.GetProcesses()))
	for _, p := range t.GetProcesses() {
		processes = append(processes, process{PID: p.GetPid(), Comm: p.GetComm(), User: p.GetUser()})
	}
	b, err := json.Marshal(struct {
		File        string    `json:"file"`
		Node        string    `json:"node"`
		Resource    string    `json:"resource,omitempty"`
		Description string    `json:"description,omitempty"`
		Processes   []process `json:"processes,omitempty"`
	}{t.GetFilePath(), t.node, t.GetResource(), t.GetDescription(), processes})
	if err != nil {
		return ""
	}
	return string(b)
}

// CEF implements platformaudit.Payload.
func (t *tamper) CEF() []platformaudit.Field {
	fields := []platformaudit.Field{{Key: "filePath", Value: t.GetFilePath()}}
	if t.GetResource() != "" {
		fields = append(fields, platformaudit.Field{Key: "cs1Label", Value: "resource"},
			platformaudit.Field{Key: "cs1", Value: t.GetResource()})
	}
	var parts []string
	if t.GetDescription() != "" {
		parts = append(parts, t.GetDescription())
	}
	for _, p := range t.GetProcesses() {
		parts = append(parts, fmt.Sprintf("%s(pid=%d,user=%s)", p.GetComm(), p.GetPid(), p.GetUser()))
	}
	return append(fields, platformaudit.Field{Key: "msg", Value: strings.Join(parts, "; ")})
}

// OCSF implements platformaudit.Payload.
func (t *tamper) OCSF(*platformaudit.Event) platformaudit.OCSFPayload {
	type process struct {
		PID  int32  `json:"pid,omitempty"`
		Name string `json:"name,omitempty"`
		User string `json:"user,omitempty"`
	}
	type file struct {
		Path      string    `json:"path,omitempty"`
		Processes []process `json:"process,omitempty"`
	}
	// The resource stands in for the path when it is not a file.
	f, message := file{Path: t.GetFilePath()}, "managed file tampered: "+t.GetFilePath()
	if f.Path == "" {
		f.Path, message = t.GetResource(), "managed resource changed by hand: "+t.GetResource()
	}
	for _, p := range t.GetProcesses() {
		f.Processes = append(f.Processes, process{PID: p.GetPid(), Name: p.GetComm(), User: p.GetUser()})
	}
	if t.GetDescription() != "" {
		message += " (" + t.GetDescription() + ")"
	}
	return platformaudit.OCSFPayload{
		Class:   &platformaudit.OCSFClass{UID: 1001, Name: "File System Activity", CategoryUID: 1, CategoryName: "System Activity"},
		Message: message,
		Objects: map[string]any{"file": f},
	}
}
