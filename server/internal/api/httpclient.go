// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"crypto/tls"
	"fmt"
	"net/http"

	"github.com/VuteTech/Bor/server/pkg/outboundtls"
)

// packageMetadataTransport returns the transport of the package-metadata
// fetchers. Its handshakes are recorded like those of the other outbound
// connections and follow the strict outbound profile when that is on.
func packageMetadataTransport() http.RoundTripper {
	tr := http.DefaultTransport.(*http.Transport).Clone() //nolint:errcheck,forcetypeassert // DefaultTransport is always *http.Transport
	tr.TLSClientConfig = outboundtls.Observe(&tls.Config{MinVersion: tls.VersionTLS12}, "Package repository lookup")
	return tr
}

// maxOutboundRedirects caps redirect chains for the package-metadata fetchers.
const maxOutboundRedirects = 5

// allowlistedRedirect returns an http.Client CheckRedirect policy that permits
// redirects only to https URLs whose host is in allowedHosts. This is a
// defense-in-depth control for the server-side package-metadata fetchers
// (ppa-info, copr-info): the initial request URL is built from an allowlisted
// domain, but without this guard the client would transparently follow a 3xx
// redirect from that host to any address — including internal services or the
// cloud metadata endpoint — turning the fetchers into an SSRF primitive.
//
// A blocked redirect fails the request, which the callers already degrade
// gracefully (GPG verification is disabled and a warning is surfaced).
func allowlistedRedirect(allowedHosts ...string) func(*http.Request, []*http.Request) error {
	allowed := make(map[string]struct{}, len(allowedHosts))
	for _, h := range allowedHosts {
		allowed[h] = struct{}{}
	}
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxOutboundRedirects {
			return fmt.Errorf("stopped after %d redirects", maxOutboundRedirects)
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing non-https redirect to %s", req.URL.Redacted())
		}
		if _, ok := allowed[req.URL.Hostname()]; !ok {
			return fmt.Errorf("refusing redirect to non-allowlisted host %q", req.URL.Hostname())
		}
		return nil
	}
}
