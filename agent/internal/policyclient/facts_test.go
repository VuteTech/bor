// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policyclient

import (
	"context"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"google.golang.org/grpc"
)

// fakeFactsServer stores sections like the server: by kind and sha256.
type fakeFactsServer struct {
	pb.PolicyServiceClient
	stored map[string]string
	calls  [][]*pb.NodeFactSection
}

func (f *fakeFactsServer) ReportNodeFacts(_ context.Context, req *pb.ReportNodeFactsRequest, _ ...grpc.CallOption) (*pb.ReportNodeFactsResponse, error) {
	f.calls = append(f.calls, req.GetSections())
	resp := &pb.ReportNodeFactsResponse{}
	for _, s := range req.GetSections() {
		r := &pb.NodeFactResult{Kind: s.GetKind()}
		if s.GetUnchanged() {
			r.Resend = f.stored[s.GetKind()] != s.GetSha256()
		} else {
			f.stored[s.GetKind()] = s.GetSha256()
		}
		resp.Results = append(resp.Results, r)
	}
	return resp, nil
}

func TestReportFactsSendsUnchangedSectionsWithoutBody(t *testing.T) {
	srv := &fakeFactsServer{stored: map[string]string{}}
	c := &Client{client: srv, clientID: "node"}
	hw := func(v string) *pb.NodeFactSection {
		return &pb.NodeFactSection{Body: &pb.NodeFactSection_Hardware{Hardware: &pb.HardwareInfo{SysVendor: v}}}
	}
	ctx := context.Background()

	if err := c.ReportFacts(ctx, false, hw("A")); err != nil {
		t.Fatal(err)
	}
	if err := c.ReportFacts(ctx, false, hw("A")); err != nil {
		t.Fatal(err)
	}
	if last := srv.calls[1][0]; !last.GetUnchanged() || last.GetBody() != nil || last.GetKind() != FactHardware {
		t.Fatalf("unchanged section sent as %+v", last)
	}

	// The server lost its copy: the body is sent again.
	srv.stored = map[string]string{}
	if err := c.ReportFacts(ctx, false, hw("A")); err != nil {
		t.Fatal(err)
	}
	if len(srv.calls) != 4 || srv.calls[3][0].GetBody() == nil {
		t.Fatalf("no resend after the server lost the section: %d calls", len(srv.calls))
	}

	// A change, a forced report and a new stream send the body.
	for i, send := range []func() error{
		func() error { return c.ReportFacts(ctx, false, hw("B")) },
		func() error { return c.ReportFacts(ctx, true, hw("B")) },
		func() error { c.ForgetSentFacts(); return c.ReportFacts(ctx, false, hw("B")) },
	} {
		if err := send(); err != nil {
			t.Fatal(err)
		}
		if last := srv.calls[len(srv.calls)-1][0]; last.GetUnchanged() {
			t.Fatalf("case %d: body left out", i)
		}
	}
}
