// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const (
	cryptoPoliciesState   = "/etc/crypto-policies/state/current"
	cryptoPoliciesOpenSSL = "/etc/crypto-policies/back-ends/opensslcnf.config"
	debianOpenSSLConf     = "/etc/ssl/openssl.cnf"
)

var opensslIncludeDirs = []string{
	"/var/lib/crypto-config/profiles/current/openssl.conf.d",
	"/etc/ssl/openssl.conf.d",
}

// SystemPolicy reports the system-wide crypto policy: the
// crypto-policies profile (Fedora, RHEL, SUSE) and the TLS groups and
// minimum protocol OpenSSL is configured with.
func (c *Collector) SystemPolicy(_ context.Context) []*pb.CryptoAsset {
	var assets []*pb.CryptoAsset
	if data, err := c.readFile(cryptoPoliciesState); err == nil {
		if name := strings.TrimSpace(string(data)); name != "" {
			assets = append(assets, &pb.CryptoAsset{
				Category: CategorySystemPolicy, Component: "crypto-policies",
				Usage: UsagePolicy, Algorithm: "crypto-policy", Parameter: name,
				Source: cryptoPoliciesState,
			})
		}
	}
	sources := []string{cryptoPoliciesOpenSSL, debianOpenSSLConf}
	// Ubuntu's openssl.cnf includes these directories: the active
	// crypto-config profile and local additions.
	for _, dir := range opensslIncludeDirs {
		sources = append(sources, c.glob(dir+"/*")...)
	}
	for _, src := range sources {
		data, err := c.readFile(src)
		if err != nil {
			continue
		}
		assets = append(assets, parseOpenSSLConf(string(data), src)...)
	}
	return assets
}

// parseOpenSSLConf reads the Groups and MinProtocol settings of an
// OpenSSL configuration (or a crypto-policies OpenSSL back-end).
func parseOpenSSLConf(text, source string) []*pb.CryptoAsset {
	var assets []*pb.CryptoAsset
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		// crypto-policies writes the TLS limits as "TLS.MinProtocol", next
		// to the DTLS ones.
		switch strings.TrimPrefix(strings.ToLower(key), "tls.") {
		case "groups", "curves":
			// ":" separates groups and "/" tiers of equal preference.
			for _, g := range strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == '/' }) {
				// "?" marks an optional group, "*" a key share to send.
				g = strings.TrimLeft(strings.TrimSpace(g), "?*")
				if g == "" || seen[g] {
					continue
				}
				seen[g] = true
				alg, param := normalizeTLSGroup(g)
				assets = append(assets, &pb.CryptoAsset{
					Category: CategoryTLS, Component: "openssl",
					Usage: UsageKeyEstablishment, Algorithm: alg, Parameter: param,
					Source: source, Attrs: map[string]string{"name": g},
				})
			}
		case "minprotocol":
			assets = append(assets, &pb.CryptoAsset{
				Category: CategoryTLS, Component: "openssl",
				Usage: UsageProtocol, Algorithm: "tls-min-version", Parameter: value,
				Source: source,
			})
		}
	}
	return assets
}

// normalizeTLSGroup maps an OpenSSL / IANA TLS group name to an
// algorithm and parameter.
func normalizeTLSGroup(name string) (alg, param string) {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "mlkem"):
		return "mlkem", name
	case n == "x25519":
		return "x25519", "X25519"
	case n == "x448":
		return "x448", "X448"
	case n == "secp256r1" || n == "p-256" || n == "prime256v1":
		return "ecdh", "P-256"
	case n == "secp384r1" || n == "p-384":
		return "ecdh", "P-384"
	case n == "secp521r1" || n == "p-521":
		return "ecdh", "P-521"
	case strings.HasPrefix(n, "ffdhe"):
		return "dh", strings.TrimPrefix(n, "ffdhe")
	case strings.HasPrefix(n, "brainpool"):
		return "ecdh", name
	default:
		return "unknown", name
	}
}

// tlsLibraryPackages are the packages of the TLS libraries applications
// use, by package manager naming.
var tlsLibraryPackages = []struct{ component, pkg string }{
	{"openssl", "openssl-libs"},
	{"openssl", "libopenssl3"},
	{"openssl", "libssl3t64"},
	{"openssl", "libssl3"},
	{"gnutls", "gnutls"},
	{"gnutls", "libgnutls30"},
	{"gnutls", "libgnutls30t64"},
	{"nss", "nss"},
	{"nss", "mozilla-nss"},
	{"nss", "libnss3"},
	{"openssl", "openssl"}, // Arch; elsewhere the command-line tool
}

// TLSLibraries reports the installed TLS libraries with their versions,
// and whether OpenSSL offers ML-KEM.
func (c *Collector) TLSLibraries(ctx context.Context) []*pb.CryptoAsset {
	versions := c.packageVersions(ctx, tlsLibraryPackages)
	var assets []*pb.CryptoAsset
	opensslMLKEM := ""
	if out := c.run(ctx, "openssl", "list", "-kem-algorithms"); out != "" {
		opensslMLKEM = "classical"
		if strings.Contains(strings.ToUpper(out), "ML-KEM") || strings.Contains(strings.ToUpper(out), "MLKEM") {
			opensslMLKEM = "mlkem"
		}
	}
	reported := map[string]bool{}
	for _, v := range versions {
		if reported[v.component] { // one package per library
			continue
		}
		reported[v.component] = true
		a := &pb.CryptoAsset{
			Category: CategoryTLS, Component: v.component, Product: v.pkg, Version: v.version,
			Usage: UsageLibrary, Algorithm: "tls-library", Source: "package " + v.pkg,
		}
		if v.component == "openssl" && opensslMLKEM != "" {
			a.Parameter = opensslMLKEM
			a.Source = "openssl list -kem-algorithms"
		}
		assets = append(assets, a)
	}
	return assets
}

type pkgVersion struct{ component, pkg, version string }

// packageVersions returns the installed packages among wanted, from rpm
// or dpkg.
func (c *Collector) packageVersions(ctx context.Context, wanted []struct{ component, pkg string }) []pkgVersion {
	names := make([]string, 0, len(wanted))
	component := map[string]string{}
	for _, w := range wanted {
		names = append(names, w.pkg)
		component[w.pkg] = w.component
	}
	out := c.run(ctx, "rpm", append([]string{"-q", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"}, names...)...) +
		c.run(ctx, "dpkg-query", append([]string{"-W", "-f", "${Package}\t${Version}\t${db:Status-Status}\n"}, names...)...) +
		pacmanTabs(c.run(ctx, "pacman", append([]string{"-Q"}, names...)...))
	var res []pkgVersion
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 2 || component[f[0]] == "" || f[1] == "" {
			continue
		}
		if len(f) >= 3 && f[2] != "installed" {
			continue
		}
		if seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		res = append(res, pkgVersion{component[f[0]], f[0], f[1]})
	}
	return res
}

// pacmanTabs turns `pacman -Q` output ("name version") into the
// tab-separated form of the rpm query.
func pacmanTabs(out string) string {
	var b strings.Builder
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			b.WriteString(f[0] + "\t" + f[1] + "\n")
		}
	}
	return b.String()
}
