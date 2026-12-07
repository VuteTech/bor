// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const nmConnections = "/etc/NetworkManager/system-connections"

// AlgorithmWifiKeyMgmt is the algorithm of a Wi-Fi security mode asset;
// its parameter is the mode.
const AlgorithmWifiKeyMgmt = "wifi-key-mgmt"

// Network reports the cryptography of VPN and Wi-Fi connections: the
// NetworkManager profiles, WireGuard interfaces, and the IKE proposals
// of Libreswan and strongSwan. Secrets are never read out. Personal
// Wi-Fi networks are only counted by security mode, without their names.
func (c *Collector) Network(_ context.Context) []*pb.CryptoAsset {
	var assets []*pb.CryptoAsset
	personalWifi := map[string]int{}
	for _, path := range c.glob(nmConnections + "/*") {
		data, err := c.readFile(path)
		if err != nil {
			continue
		}
		ini := parseKeyfile(string(data))
		id := ini["connection"]["id"]
		switch ini["connection"]["type"] {
		case "wireguard":
			psk := false
			for name, section := range ini {
				if _, ok := section["preshared-key"]; ok && strings.HasPrefix(name, "wireguard-peer.") {
					psk = true
				}
			}
			assets = append(assets, wireguardAsset(path, id, psk))
		case "vpn":
			assets = append(assets, nmVPNAssets(path, id, ini["vpn"])...)
		case "wifi", "802-11-wireless":
			mode := wifiMode(ini)
			if !strings.HasPrefix(mode, "wpa-eap") && mode != "ieee8021x" {
				personalWifi[mode]++
				continue
			}
			attrs := map[string]string{"connection": id}
			if eap := strings.Trim(strings.ReplaceAll(ini["802-1x"]["eap"], ";", ","), ","); eap != "" {
				attrs["eap"] = eap
			}
			assets = append(assets, &pb.CryptoAsset{
				Category: CategoryWifi, Component: "networkmanager",
				Usage: UsageProtocol, Algorithm: AlgorithmWifiKeyMgmt, Parameter: mode,
				Source: path, Attrs: attrs,
			})
			if ca := strings.TrimPrefix(ini["802-1x"]["ca-cert"], "file://"); strings.HasPrefix(ca, "/") {
				if a := c.certAsset(CategoryWifi, "networkmanager", ca,
					map[string]string{"connection": id, "role": "ca_certificate"}); a != nil {
					assets = append(assets, a)
				}
			}
		}
	}
	modes := make([]string, 0, len(personalWifi))
	for m := range personalWifi {
		modes = append(modes, m)
	}
	sort.Strings(modes)
	for _, m := range modes {
		assets = append(assets, &pb.CryptoAsset{
			Category: CategoryWifi, Component: "networkmanager",
			Usage: UsageProtocol, Algorithm: AlgorithmWifiKeyMgmt, Parameter: m,
			Source: nmConnections, Attrs: map[string]string{"count": strconv.Itoa(personalWifi[m])},
		})
	}

	for _, path := range c.glob("/etc/wireguard/*.conf") {
		data, err := c.readFile(path)
		if err != nil {
			continue
		}
		name := strings.TrimSuffix(filepath.Base(path), ".conf")
		assets = append(assets, wireguardAsset(path, name, wgQuickPSK.Match(data)))
	}

	for _, path := range append([]string{"/etc/ipsec.conf"}, c.glob("/etc/ipsec.d/*.conf")...) {
		data, err := c.readFile(path)
		if err != nil {
			continue
		}
		for _, conn := range parseIPsecConf(string(data)) {
			assets = append(assets, ikeAssets("ipsec", path, conn.name, conn.ike)...)
		}
	}
	for _, path := range append([]string{"/etc/swanctl/swanctl.conf"}, c.glob("/etc/swanctl/conf.d/*.conf")...) {
		data, err := c.readFile(path)
		if err != nil {
			continue
		}
		for _, m := range swanctlProposals.FindAllStringSubmatch(string(data), -1) {
			assets = append(assets, ikeAssets("strongswan", path, "", m[1])...)
		}
	}
	return assets
}

var (
	wgQuickPSK       = regexp.MustCompile(`(?im)^\s*PresharedKey\s*=`)
	swanctlProposals = regexp.MustCompile(`(?m)^\s*proposals\s*=\s*([^#\n]+)`)
)

// wireguardAsset describes a WireGuard tunnel. Its key exchange is
// always X25519; a pre-shared key adds a symmetric secret to it.
func wireguardAsset(source, connection string, presharedKey bool) *pb.CryptoAsset {
	return &pb.CryptoAsset{
		Category: CategoryVPN, Component: "wireguard",
		Usage: UsageKeyEstablishment, Algorithm: "x25519", Parameter: "X25519",
		Source: source,
		Attrs:  map[string]string{"connection": connection, "preshared_key": strconv.FormatBool(presharedKey)},
	}
}

// nmVPNAssets describes a NetworkManager VPN profile. IPsec plugins name
// their IKE proposals; the other plugins run over TLS and use the TLS
// library's settings.
func nmVPNAssets(source, id string, vpn map[string]string) []*pb.CryptoAsset {
	service := vpn["service-type"]
	if i := strings.LastIndex(service, "."); i >= 0 {
		service = service[i+1:]
	}
	if service == "" {
		service = "vpn"
	}
	switch service {
	case "libreswan", "strongswan", "openswan", "l2tp":
		return ikeAssets(service, source, id, vpn["ike"])
	}
	return []*pb.CryptoAsset{{
		Category: CategoryVPN, Component: service,
		Usage: UsageKeyEstablishment, Algorithm: "tls",
		Source: source, Attrs: map[string]string{"connection": id},
	}}
}

// wifiMode returns the security mode of a Wi-Fi profile: open, wep, or
// NetworkManager's key-mgmt value (wpa-psk, sae, owe, wpa-eap,
// wpa-eap-suite-b-192, ieee8021x).
func wifiMode(ini map[string]map[string]string) string {
	sec, ok := ini["wifi-security"]
	if !ok {
		sec, ok = ini["802-11-wireless-security"]
	}
	if !ok {
		return "open"
	}
	switch mode := sec["key-mgmt"]; mode {
	case "":
		return "open"
	case "none": // static WEP keys
		return "wep"
	default:
		return mode
	}
}

// parseKeyfile reads a NetworkManager keyfile: sections of key=value
// lines.
func parseKeyfile(text string) map[string]map[string]string {
	ini := map[string]map[string]string{}
	section := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			section = line[1 : len(line)-1]
			if ini[section] == nil {
				ini[section] = map[string]string{}
			}
		default:
			if key, value, ok := strings.Cut(line, "="); ok && section != "" {
				ini[section][strings.TrimSpace(key)] = strings.TrimSpace(value)
			}
		}
	}
	return ini
}

type ipsecConn struct{ name, ike string }

// parseIPsecConf returns the connections of an ipsec.conf with their
// ike= proposals (empty when the connection uses the defaults). The
// %default section is returned only when it sets ike=, and connections
// without their own ike= inherit it.
func parseIPsecConf(text string) []ipsecConn {
	var conns []ipsecConn
	current := -1
	defaultIKE := ""
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		switch {
		case len(f) == 0:
		case f[0] == "conn" && len(f) >= 2:
			conns = append(conns, ipsecConn{name: f[1]})
			current = len(conns) - 1
		case f[0] == "config" || f[0] == "ca" || f[0] == "include":
			current = -1
		case current >= 0:
			key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
			if ok && strings.TrimSpace(key) == "ike" {
				conns[current].ike = strings.Trim(strings.TrimSpace(value), `"`)
				if conns[current].name == "%default" {
					defaultIKE = conns[current].ike
				}
			}
		}
	}
	out := conns[:0]
	for _, conn := range conns {
		if conn.name == "%default" {
			continue
		}
		if conn.ike == "" {
			conn.ike = defaultIKE
		}
		out = append(out, conn)
	}
	return out
}

// ikeAssets describes the key exchange of an IKE connection, one asset
// per group its proposals offer. A connection without proposals uses the
// defaults of the IKE daemon, which this collector does not know.
func ikeAssets(component, source, connection, proposals string) []*pb.CryptoAsset {
	attrs := func(name string) map[string]string {
		a := map[string]string{}
		if connection != "" {
			a["connection"] = connection
		}
		if name != "" {
			a["name"] = name
		}
		return a
	}
	groups := ikeGroups(proposals)
	if len(groups) == 0 {
		return []*pb.CryptoAsset{{
			Category: CategoryVPN, Component: component,
			Usage: UsageKeyEstablishment, Algorithm: "unknown", Parameter: "default proposals",
			Source: source, Attrs: attrs(""),
		}}
	}
	assets := make([]*pb.CryptoAsset, 0, len(groups))
	for _, g := range groups {
		assets = append(assets, &pb.CryptoAsset{
			Category: CategoryVPN, Component: component,
			Usage: UsageKeyEstablishment, Algorithm: g.alg, Parameter: g.param,
			Source: source, Attrs: attrs(g.name),
		})
	}
	return assets
}

type ikeGroup struct{ alg, param, name string }

// Libreswan "dhN" names by IKE group number.
var ikeDHNumbers = map[string][2]string{
	"dh2": {"dh", "1024"}, "dh5": {"dh", "1536"}, "dh14": {"dh", "2048"},
	"dh15": {"dh", "3072"}, "dh16": {"dh", "4096"}, "dh17": {"dh", "6144"}, "dh18": {"dh", "8192"},
	"dh19": {"ecdh", "P-256"}, "dh20": {"ecdh", "P-384"}, "dh21": {"ecdh", "P-521"},
	"dh31": {"x25519", "X25519"}, "dh32": {"x448", "X448"},
}

var ikeDigits = regexp.MustCompile(`^\d+`)

// ikeGroups returns the distinct key exchange groups of IKE proposals in
// Libreswan ("aes256-sha2;dh20") or strongSwan
// ("aes256-sha384-ecp384, aes256-sha384-x25519-ke1_mlkem768") syntax. A
// proposal that adds ML-KEM to a classical group is one hybrid group.
func ikeGroups(proposals string) []ikeGroup {
	var groups []ikeGroup
	seen := map[ikeGroup]bool{}
	add := func(g ikeGroup) {
		if !seen[g] {
			seen[g] = true
			groups = append(groups, g)
		}
	}
	for _, proposal := range strings.Split(proposals, ",") {
		var found []ikeGroup
		hybrid := false
		for _, tok := range strings.FieldsFunc(strings.ToLower(proposal), func(r rune) bool {
			return strings.ContainsRune("-;+! \t", r)
		}) {
			g, ok := ikeGroupToken(tok)
			if !ok {
				continue
			}
			found = append(found, g)
			hybrid = hybrid || g.alg == "mlkem"
		}
		if hybrid {
			names := make([]string, 0, len(found))
			for _, g := range found {
				names = append(names, g.name)
			}
			add(ikeGroup{"mlkem", strings.Join(names, "-"), ""})
			continue
		}
		for _, g := range found {
			add(g)
		}
	}
	return groups
}

func ikeGroupToken(tok string) (ikeGroup, bool) {
	if g, ok := ikeDHNumbers[tok]; ok {
		return ikeGroup{g[0], g[1], tok}, true
	}
	switch {
	case strings.Contains(tok, "mlkem"):
		return ikeGroup{"mlkem", tok, tok}, true
	case strings.HasPrefix(tok, "modp"):
		if bits := ikeDigits.FindString(strings.TrimPrefix(tok, "modp")); bits != "" {
			return ikeGroup{"dh", bits, tok}, true
		}
	case strings.HasPrefix(tok, "ecp"):
		bits := ikeDigits.FindString(strings.TrimPrefix(tok, "ecp"))
		if strings.HasSuffix(tok, "bp") {
			return ikeGroup{"ecdh", "brainpoolP" + bits + "r1", tok}, true
		}
		if bits != "" {
			return ikeGroup{"ecdh", "P-" + bits, tok}, true
		}
	case tok == "curve25519" || tok == "x25519":
		return ikeGroup{"x25519", "X25519", tok}, true
	case tok == "curve448" || tok == "x448":
		return ikeGroup{"x448", "X448", tok}, true
	}
	return ikeGroup{}, false
}
