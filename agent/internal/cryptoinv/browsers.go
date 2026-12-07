// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"encoding/json"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Browser packages, with the engine that decides which key exchange
// they offer.
var browserPackages = []struct{ component, pkg string }{
	{"firefox", "firefox"},
	{"firefox", "firefox-esr"},
	{"firefox", "MozillaFirefox"},
	{"chrome", "google-chrome-stable"},
	{"chromium", "chromium"},
	{"chromium", "chromium-browser"},
	{"edge", "microsoft-edge-stable"},
}

var browserFlatpaks = map[string]string{
	"org.mozilla.firefox":   "firefox",
	"com.google.Chrome":     "chrome",
	"org.chromium.Chromium": "chromium",
	"com.microsoft.Edge":    "edge",
}

var browserSnaps = map[string]string{"firefox": "firefox", "chromium": "chromium"}

// Browsers reports the installed web browsers and their major versions,
// from the package manager, Flatpak (system installation) and snap. The
// server decides from the version whether a browser offers post-quantum
// key exchange.
func (c *Collector) Browsers(ctx context.Context) []*pb.CryptoAsset {
	var assets []*pb.CryptoAsset
	add := func(component, product, version, source string) {
		major := majorVersion(version)
		if major == "" {
			return
		}
		engine := "chromium"
		if component == "firefox" {
			engine = "firefox"
		}
		assets = append(assets, &pb.CryptoAsset{
			Category: CategoryBrowser, Component: component, Product: product, Version: version,
			Usage: UsageLibrary, Algorithm: engine, Parameter: major, Source: source,
		})
	}
	for _, v := range c.packageVersions(ctx, browserPackages) {
		// Ubuntu ships transitional packages that only install the snap.
		if strings.Contains(v.version, "snap") {
			continue
		}
		add(v.component, v.pkg, v.version, "package "+v.pkg)
	}
	out := c.run(ctx, "flatpak", "list", "--system", "--app", "--columns=application,version")
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && browserFlatpaks[f[0]] != "" {
			add(browserFlatpaks[f[0]], f[0], f[1], "flatpak "+f[0])
		}
	}
	for _, line := range strings.Split(c.run(ctx, "snap", "list"), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && browserSnaps[f[0]] != "" {
			add(browserSnaps[f[0]], f[0], f[1], "snap "+f[0])
		}
	}
	return append(assets, c.firefoxKeyAgreement()...)
}

// firefoxPolicyFiles are the places Firefox reads enterprise policies
// from: the system-wide file, the distribution directory of the
// packages and the system Flatpak extension.
var firefoxPolicyFiles = []string{
	"/etc/firefox/policies/policies.json",
	"/etc/firefox-esr/policies/policies.json",
	"/usr/lib/firefox/distribution/policies.json",
	"/usr/lib64/firefox/distribution/policies.json",
	"/usr/lib/firefox-esr/distribution/policies.json",
	"/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/*/stable/policies/policies.json",
}

// firefoxKeyAgreement reports the key agreement the Firefox enterprise
// policies set: classical only when the post-quantum hybrid is turned
// off, and ML-KEM-1024 when the CNSA 2.0 key agreement is turned on.
// Without such a policy the version of the browser decides, which is
// reported on its own.
func (c *Collector) firefoxKeyAgreement() []*pb.CryptoAsset {
	var assets []*pb.CryptoAsset
	for _, pattern := range firefoxPolicyFiles {
		for _, path := range c.glob(pattern) {
			data, err := c.readFile(path)
			if err != nil {
				continue
			}
			var doc struct {
				Policies struct {
					PostQuantum *bool `json:"PostQuantumKeyAgreementEnabled"`
					CNSA2       *bool `json:"CNSA2KeyAgreementEnabled"`
				} `json:"policies"`
			}
			if json.Unmarshal(data, &doc) != nil {
				continue
			}
			if p := doc.Policies.PostQuantum; p != nil && !*p {
				assets = append(assets, &pb.CryptoAsset{
					Category: CategoryBrowser, Component: "firefox",
					Usage: UsageKeyEstablishment, Algorithm: "x25519", Parameter: "X25519", Source: path,
					Attrs: map[string]string{"policy": "PostQuantumKeyAgreementEnabled", "value": "false"},
				})
			}
			if p := doc.Policies.CNSA2; p != nil && *p {
				assets = append(assets, &pb.CryptoAsset{
					Category: CategoryBrowser, Component: "firefox",
					Usage: UsageKeyEstablishment, Algorithm: "mlkem", Parameter: "ML-KEM-1024", Source: path,
					Attrs: map[string]string{"policy": "CNSA2KeyAgreementEnabled", "value": "true"},
				})
			}
		}
	}
	return assets
}

// majorVersion returns the leading number of a package version, without
// a Debian epoch: "1:140.0.2-1" gives "140".
func majorVersion(version string) string {
	if _, rest, ok := strings.Cut(version, ":"); ok {
		version = rest
	}
	end := 0
	for end < len(version) && version[end] >= '0' && version[end] <= '9' {
		end++
	}
	return version[:end]
}
