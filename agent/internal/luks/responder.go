// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"google.golang.org/protobuf/proto"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// ResponderBinding is the public part of a node's binding to the Bor Tang
// responder: where the initramfs asks and which signing key is pinned.
type ResponderBinding struct {
	URL        string `json:"url"`
	Thumbprint string `json:"thumbprint"`
}

// ResponderClient hands out the node's binding to the server's built-in
// Tang responder. Implemented by policyclient.Client.
type ResponderClient interface {
	GetTangBinding(ctx context.Context) (url, thumbprint string, advertisement []byte, err error)
}

// ResolveResponder turns a policy that selects the Bor Tang responder into
// one that lists it as an ordinary Tang server, so the rest of the
// enforcement treats it like any other. The advertisement the server
// returned travels with the entry and is used for binding; it holds this
// node's exchange key and came over the authenticated agent channel.
//
// When the server cannot be asked, the last known URL and thumbprint are
// used without an advertisement: existing bindings still verify as
// current, and a new binding fails safely because the responder's public
// advertisement has no exchange key. With nothing known, an error is
// returned and nothing must be enforced.
func ResolveResponder(ctx context.Context, cfg *Config, client ResponderClient, pol *pb.DiskEncryptionPolicy) (*pb.DiskEncryptionPolicy, error) {
	if !pol.GetTang().GetEnabled() || !pol.GetTang().GetBorResponder() {
		return pol, nil
	}
	state, err := LoadState(cfg)
	if err != nil {
		state = &State{Volumes: map[string]*VolumeState{}}
	}
	entry := &pb.TangServer{}
	url, thp, adv, err := client.GetTangBinding(ctx)
	switch {
	case err == nil && url != "" && thp != "" && json.Valid(adv):
		entry.Url, entry.Thumbprint, entry.Advertisement = url, thp, adv
		if state.Responder == nil || state.Responder.URL != url || state.Responder.Thumbprint != thp {
			state.Responder = &ResponderBinding{URL: url, Thumbprint: thp}
			if serr := state.Save(cfg); serr != nil {
				log.Printf("luks: remember the Tang responder binding: %v", serr)
			}
		}
	case state.Responder != nil:
		log.Printf("luks: the Tang responder binding could not be fetched (%v); using the last known one", err)
		entry.Url, entry.Thumbprint = state.Responder.URL, state.Responder.Thumbprint
	case err != nil:
		return nil, fmt.Errorf("the binding to the Bor Tang responder could not be fetched: %w", err)
	default:
		return nil, fmt.Errorf("the server returned an incomplete binding to the Bor Tang responder")
	}
	out, ok := proto.Clone(pol).(*pb.DiskEncryptionPolicy)
	if !ok {
		return nil, fmt.Errorf("luks: clone policy")
	}
	for _, s := range out.GetTang().GetServers() {
		if strings.TrimRight(s.GetUrl(), "/") == strings.TrimRight(entry.GetUrl(), "/") {
			return nil, fmt.Errorf("the policy lists the Bor Tang responder %s as an external server too", entry.GetUrl())
		}
	}
	out.Tang.Servers = append(out.Tang.Servers, entry)
	return out, nil
}
