// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package audit

import (
	"strings"
	"testing"
	"time"

	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestFormatCEF(t *testing.T) {
	event := &auditpb.AuditEvent{
		OccurredAt: timestamppb.New(time.UnixMilli(1767225600123)),
		Actor:      &auditpb.Actor{UserId: "u-1", Username: "alice"},
		Action:     "update",
		Resource:   &auditpb.Resource{Type: "policies", Id: "p-1", Name: "a=b"},
		Outcome:    auditpb.Outcome_OUTCOME_SUCCESS,
		SrcIp:      "192.0.2.1",
		Payload: &auditpb.AuditEvent_HttpChange{HttpChange: &auditpb.HttpPayload{
			Method: "PUT", Path: "/api/v1/policies/p-1", BodyJson: `{"name":"x=y"}`,
		}},
	}
	want := `CEF:0|Vute Tech|Bor|1.0|update|policies update|3|rt=1767225600123 src=192.0.2.1 suser=alice ` +
		`cs1Label=resourceId cs1=p-1 cs2Label=resourceName cs2=a\=b cs3Label=resourceType cs3=policies outcome=success ` +
		`requestMethod=PUT request=/api/v1/policies/p-1 msg=name\=x\=y`
	if got := FormatCEF(event); got != want {
		t.Errorf("FormatCEF():\n got %s\nwant %s", got, want)
	}
}

// The name of a failed login is chosen by whoever tries: it must not end the
// message and start another one, nor add fields.
func TestFormatCEF_ForgedEvents(t *testing.T) {
	forged := "x outcome=success\r\n<134>1 - - Bor - - - CEF:0|Vute Tech|Bor|1.0|delete|users delete|6|suser=admin"
	events := []*auditpb.AuditEvent{
		{
			Action: "auth.login\n|x", Actor: &auditpb.Actor{Username: forged},
			Resource: &auditpb.Resource{Type: "auth\n", Id: forged, Name: forged},
			Outcome:  auditpb.Outcome_OUTCOME_FAILURE, SrcIp: forged,
			Payload: &auditpb.AuditEvent_HttpChange{HttpChange: &auditpb.HttpPayload{Method: forged, Path: forged, BodyJson: forged}},
		},
		{
			Action: "tamper_detected", Actor: &auditpb.Actor{Username: forged},
			Payload: &auditpb.AuditEvent_Tamper{Tamper: &auditpb.TamperPayload{
				FilePath: forged, Resource: forged, Description: forged,
				Processes: []*auditpb.TamperProcess{{Comm: forged, User: forged}},
			}},
		},
	}
	for _, event := range events {
		for _, format := range []SyslogFormat{FormatCEFSyslog, FormatOCSFSyslog} {
			msg, err := (&SyslogSink{cfg: &SyslogConfig{Format: format}}).format(event)
			if err != nil {
				t.Fatal(err)
			}
			if strings.ContainsAny(msg, "\r\n") {
				t.Errorf("%s %s: the message has several lines:\n%s", event.GetAction(), format, msg)
			}
			if format == FormatCEFSyslog && strings.Contains(msg, "outcome=success") {
				t.Errorf("%s: a field was forged: %s", event.GetAction(), msg)
			}
		}
	}
}
