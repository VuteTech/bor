// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// NetworkImportMaxBytes bounds an uploaded NetworkManager profile file.
const NetworkImportMaxBytes = 256 * 1024

// NetworkImportCertificate is a certificate or key file the imported
// profile points to on the machine it came from.
type NetworkImportCertificate struct {
	// Role is ca-cert, client-cert or private-key.
	Role string `json:"role"`
	// Path is the reference as written in the file.
	Path string `json:"path"`
}

// NetworkImportResult is a NetworkManager profile file turned into a
// connection of a network policy.
type NetworkImportResult struct {
	// Connection is the protojson form of pb.NetworkConnection, with
	// secrets in plain text; they are sealed when the policy is saved.
	Connection json.RawMessage `json:"connection"`
	// Notes tell the administrator what was changed or left out.
	Notes []string `json:"notes"`
	// Certificates lists the files the profile refers to.
	Certificates []NetworkImportCertificate `json:"certificates"`
	// TrustAnchors are CA certificates found inside the file.
	TrustAnchors []NetworkImportAnchor `json:"trust_anchors,omitempty"`
}

// keyfile is a parsed NetworkManager keyfile: section -> key -> value.
type keyfile map[string]map[string]string

// parseNetworkKeyfile reads the ini-style format of nm-settings-keyfile:
// "[section]" headers, "key=value" lines, "#" and ";" comments. Section
// aliases are folded to the short names.
func parseNetworkKeyfile(text string) (keyfile, error) {
	kf := keyfile{}
	section := ""
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			switch section {
			case "802-11-wireless":
				section = "wifi"
			case "802-11-wireless-security":
				section = "wifi-security"
			case "802-3-ethernet":
				section = "ethernet"
			}
			if kf[section] == nil {
				kf[section] = map[string]string{}
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return nil, fmt.Errorf("line %d is not part of a NetworkManager profile", n+1)
		}
		kf[section][strings.TrimSpace(key)] = unescapeKeyfileValue(strings.TrimSpace(value))
	}
	if len(kf["connection"]) == 0 {
		return nil, fmt.Errorf("the file has no [connection] section: it is not a NetworkManager profile")
	}
	return kf, nil
}

// unescapeKeyfileValue undoes the GKeyFile escapes of a plain value.
func unescapeKeyfileValue(v string) string {
	if !strings.Contains(v, `\`) {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] != '\\' || i+1 == len(v) {
			b.WriteByte(v[i])
			continue
		}
		i++
		switch v[i] {
		case 's':
			b.WriteByte(' ')
		case 't':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		default:
			b.WriteByte(v[i])
		}
	}
	return b.String()
}

func keyfileList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ";") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func keyfileBool(v string) bool { return v == "true" || v == "1" || v == "yes" }

// keyfileSSID decodes the legacy "83;97;" byte list form of an SSID.
func keyfileSSID(v string) string {
	if !strings.HasSuffix(v, ";") {
		return v
	}
	parts := keyfileList(v)
	b := make([]byte, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return v
		}
		b = append(b, byte(n))
	}
	return string(b)
}

// secretSourceFromFlags maps NetworkManager secret flags to a source.
func secretSourceFromFlags(flags string, hasValue bool) pb.NetworkSecretSource {
	n, _ := strconv.Atoi(flags)
	switch {
	case n&4 != 0:
		return pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_NONE
	case n&2 != 0:
		return pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_ASK
	case n&1 != 0:
		return pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED
	case hasValue:
		return pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY
	}
	return pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED
}

// ImportNetworkKeyfile converts a NetworkManager profile file into a
// connection. Values that belong to the machine the file came from are
// dropped, and everything dropped or changed is listed in the notes, so
// nothing is lost without the administrator seeing it. The result is
// not validated here: the editor shows it and the normal validation
// applies when the policy is released.
func ImportNetworkKeyfile(text string) (*NetworkImportResult, error) {
	if len(text) > NetworkImportMaxBytes {
		return nil, fmt.Errorf("the file is too large")
	}
	kf, err := parseNetworkKeyfile(text)
	if err != nil {
		return nil, err
	}
	res := &NetworkImportResult{Notes: []string{}, Certificates: []NetworkImportCertificate{}}
	note := func(format string, a ...any) { res.Notes = append(res.Notes, fmt.Sprintf(format, a...)) }
	used := map[string]bool{}
	get := func(section, key string) string {
		used[section+"."+key] = true
		return kf[section][key]
	}

	conn := &pb.NetworkConnection{Name: get("connection", "id")}
	switch t := get("connection", "type"); t {
	case "wifi", "802-11-wireless":
		conn.Kind = pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI
	case "ethernet", "802-3-ethernet":
		conn.Kind = pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_ETHERNET
	case "wireguard":
		conn.Kind = pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD
	case "vpn":
		conn.Kind = pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN
	case "macsec":
		conn.Kind = pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_MACSEC
	default:
		return nil, fmt.Errorf("profiles of type %q cannot be imported: Wi-Fi, wired, VPN, WireGuard and MACsec profiles can", t)
	}
	get("connection", "secondaries")

	// Machine-specific values are read so they do not show up as
	// ignored, and are left out.
	for _, k := range []string{"uuid", "timestamp", "read-only", "stable-id"} {
		get("connection", k)
	}
	if v := get("connection", "autoconnect"); v != "" {
		b := keyfileBool(v)
		conn.Autoconnect = &b
	}
	if v := get("connection", "autoconnect-priority"); v != "" {
		if n, perr := strconv.ParseInt(v, 10, 32); perr == nil {
			conn.AutoconnectPriority = int32(n)
		}
	}
	if v := get("connection", "permissions"); v != "" {
		note("The profile was limited to certain users (%s). The limit was not imported; add the users in the editor if it is still wanted.", v)
	}
	switch get("connection", "metered") {
	case "1":
		conn.Metered = pb.NetworkMetered_NETWORK_METERED_YES
	case "2":
		conn.Metered = pb.NetworkMetered_NETWORK_METERED_NO
	}
	conn.Zone = get("connection", "zone")
	if v := get("connection", "interface-name"); v != "" {
		note("The profile was bound to the interface %s. The binding was not imported, because interface names differ between machines.", v)
	}

	conn.Ipv4 = importNetworkIP(kf, "ipv4", get, note)
	conn.Ipv6 = importNetworkIP(kf, "ipv6", get, note)
	conn.ProxyPacUrl = get("proxy", "pac-url")
	get("proxy", "method")

	devSection := "ethernet"
	if conn.Kind == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI {
		devSection = "wifi"
	}
	switch v := get(devSection, "cloned-mac-address"); v {
	case "":
	case "permanent":
		conn.MacAddress = pb.NetworkMacAddressMode_NETWORK_MAC_ADDRESS_MODE_PERMANENT
	case "random":
		conn.MacAddress = pb.NetworkMacAddressMode_NETWORK_MAC_ADDRESS_MODE_RANDOM
	case "stable":
		conn.MacAddress = pb.NetworkMacAddressMode_NETWORK_MAC_ADDRESS_MODE_STABLE
	default:
		note("The MAC address setting %q was not imported.", v)
	}
	if v := get(devSection, "mac-address"); v != "" {
		note("The profile was bound to the device with the address %s. The binding was not imported.", v)
	}
	get(devSection, "mac-address-blacklist")
	get(devSection, "seen-bssids")

	enterprise := false
	if conn.Kind == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI {
		w := &pb.NetworkWifi{Ssid: keyfileSSID(get("wifi", "ssid")), Hidden: keyfileBool(get("wifi", "hidden"))}
		if mode := get("wifi", "mode"); mode != "" && mode != "infrastructure" {
			return nil, fmt.Errorf("the profile is a Wi-Fi %s, not a connection to a network", mode)
		}
		keyMgmt := get("wifi-security", "key-mgmt")
		switch keyMgmt {
		case "":
			w.Security = pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_OPEN
		case "owe":
			w.Security = pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_OWE
		case "wpa-psk":
			w.Security = pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_PSK
		case "sae":
			w.Security = pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_SAE
		case "wpa-eap":
			w.Security = pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_EAP
			enterprise = true
		case "wpa-eap-suite-b-192":
			w.Security = pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_EAP_SUITE_B_192
			enterprise = true
		default:
			note("The security mode %q is not supported; choose one in the editor.", keyMgmt)
		}
		psk := get("wifi-security", "psk")
		pskFlags := get("wifi-security", "psk-flags")
		if w.Security == pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_PSK ||
			w.Security == pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_SAE {
			switch {
			case psk != "":
				w.Psk = psk
				note("The Wi-Fi passphrase was taken from the file. It is stored encrypted once the policy is saved.")
			case pskFlags != "" && pskFlags != "0":
				note("The passphrase was kept in a user's keyring and is not in the file. Enter it in the editor.")
			default:
				note("The file holds no passphrase. Enter it in the editor.")
			}
		}
		switch get("wifi-security", "pmf") {
		case "1":
			w.Pmf = pb.NetworkPmf_NETWORK_PMF_DISABLED
		case "2":
			w.Pmf = pb.NetworkPmf_NETWORK_PMF_OPTIONAL
		case "3":
			w.Pmf = pb.NetworkPmf_NETWORK_PMF_REQUIRED
		}
		get("wifi-security", "auth-alg")
		conn.Wifi = w
	}

	switch conn.Kind {
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD:
		conn.Wireguard = importNetworkKeyfileWireguard(kf, get, used, note)
		if a := get("ipv4", "address1") + get("ipv6", "address1"); a != "" {
			note("The address of the profile belongs to one machine and was not imported. Enter an address pool: the server gives every node its own address.")
		}
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN:
		vp, verr := importNetworkKeyfileVPN(kf, used, note, res)
		if verr != nil {
			return nil, verr
		}
		conn.Vpn = vp
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_MACSEC:
		conn.Macsec = importNetworkKeyfileMacsec(get, note)
	}

	if len(kf["802-1x"]) > 0 {
		switch {
		case conn.Kind == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN || conn.Kind == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD:
			note("The 802.1X settings of the file were left out: this kind of connection has none.")
		case conn.Kind == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI && !enterprise:
			note("The file has 802.1X settings but no enterprise security mode; the 802.1X settings were left out.")
		default:
			conn.Ieee8021X = importNetwork8021x(get, note, res)
		}
	}

	// Everything that was not read is reported.
	var ignored []string
	for section, keys := range kf {
		for key := range keys {
			if !used[section+"."+key] {
				ignored = append(ignored, section+"."+key)
			}
		}
	}
	sort.Strings(ignored)
	if len(ignored) > 0 {
		note("Settings that were not imported: %s.", strings.Join(ignored, ", "))
	}

	raw, err := protojson.Marshal(conn)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the connection: %w", err)
	}
	res.Connection = raw
	return res, nil
}

func importNetworkIP(kf keyfile, section string, get func(string, string) string, note func(string, ...any)) *pb.NetworkIpSettings {
	if len(kf[section]) == 0 {
		return nil
	}
	ip := &pb.NetworkIpSettings{
		Dns:           keyfileList(get(section, "dns")),
		DnsSearch:     keyfileList(get(section, "dns-search")),
		IgnoreAutoDns: keyfileBool(get(section, "ignore-auto-dns")),
		NeverDefault:  keyfileBool(get(section, "never-default")),
	}
	switch m := get(section, "method"); m {
	case "", "auto":
	case "disabled", "ignore":
		ip.Method = pb.NetworkIpMethod_NETWORK_IP_METHOD_DISABLED
	case "link-local":
		ip.Method = pb.NetworkIpMethod_NETWORK_IP_METHOD_LINK_LOCAL
	default:
		note("The %s method %q (static addresses and similar) was not imported: one policy serves many nodes. Automatic configuration is used.", section, m)
	}
	// Defaults NetworkManager writes into every file.
	get(section, "addr-gen-mode")
	get(section, "may-fail")
	if ip.Method == pb.NetworkIpMethod_NETWORK_IP_METHOD_UNSPECIFIED && len(ip.Dns) == 0 &&
		len(ip.DnsSearch) == 0 && !ip.IgnoreAutoDns && !ip.NeverDefault {
		return nil
	}
	return ip
}

func importNetwork8021x(get func(string, string) string, note func(string, ...any), res *NetworkImportResult) *pb.Network8021X {
	x := &pb.Network8021X{
		Identity:          get("802-1x", "identity"),
		AnonymousIdentity: get("802-1x", "anonymous-identity"),
		SystemCaCerts:     keyfileBool(get("802-1x", "system-ca-certs")),
		DomainSuffixMatch: get("802-1x", "domain-suffix-match"),
		AltsubjectMatches: keyfileList(get("802-1x", "altsubject-matches")),
	}
	methods := keyfileList(get("802-1x", "eap"))
	if len(methods) > 1 {
		note("The profile allowed several EAP methods (%s); only the first one was imported.", strings.Join(methods, ", "))
	}
	if len(methods) > 0 {
		switch methods[0] {
		case "tls":
			x.Eap = pb.NetworkEapMethod_NETWORK_EAP_METHOD_TLS
		case "peap":
			x.Eap = pb.NetworkEapMethod_NETWORK_EAP_METHOD_PEAP
		case "ttls":
			x.Eap = pb.NetworkEapMethod_NETWORK_EAP_METHOD_TTLS
		case "pwd":
			x.Eap = pb.NetworkEapMethod_NETWORK_EAP_METHOD_PWD
		default:
			note("The EAP method %q is not supported; choose one in the editor.", methods[0])
		}
	}
	phase2 := get("802-1x", "phase2-auth")
	if phase2 == "" {
		phase2 = get("802-1x", "phase2-autheap")
	}
	switch phase2 {
	case "":
	case "mschapv2":
		x.Phase2Auth = pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_MSCHAPV2
	case "pap":
		x.Phase2Auth = pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_PAP
	case "gtc":
		x.Phase2Auth = pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_GTC
	default:
		note("The inner authentication %q is not supported; choose one in the editor.", phase2)
	}

	certRef := func(key, role string) string {
		v := get("802-1x", key)
		if v == "" {
			return ""
		}
		if strings.HasPrefix(v, "data:") {
			note("The %s was stored inside the file. It was not imported; provide it again in the editor.", role)
			return ""
		}
		v = strings.TrimPrefix(v, "file://")
		res.Certificates = append(res.Certificates, NetworkImportCertificate{Role: key, Path: v})
		return v
	}
	if ca := certRef("ca-cert", "CA certificate"); ca != "" {
		note("The CA certificate is the file %s on the machine the profile came from. Upload that certificate as a CA certificate of this policy and select it for the connection.", ca)
	}
	if x.Eap == pb.NetworkEapMethod_NETWORK_EAP_METHOD_TLS {
		x.ClientCert = certRef("client-cert", "client certificate")
		x.PrivateKey = certRef("private-key", "private key")
		if x.ClientCert != "" || x.PrivateKey != "" {
			note("The client certificate and private key are referenced by their path. The files must exist at the same path on every node the policy is applied to.")
		}
		pkPass := get("802-1x", "private-key-password")
		x.PrivateKeyPasswordSource = secretSourceFromFlags(get("802-1x", "private-key-password-flags"), pkPass != "")
		if pkPass != "" && x.PrivateKeyPasswordSource == pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY {
			x.PrivateKeyPassword = pkPass
			note("The private key password was taken from the file. It is stored encrypted once the policy is saved.")
		}
		get("802-1x", "password")
		get("802-1x", "password-flags")
	} else {
		pass := get("802-1x", "password")
		x.PasswordSource = secretSourceFromFlags(get("802-1x", "password-flags"), pass != "")
		if x.PasswordSource == pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_NONE {
			x.PasswordSource = pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED
		}
		if pass != "" && x.PasswordSource == pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY {
			x.Password = pass
			note("The password was taken from the file. Every node that gets this policy will sign in with it; consider letting users enter their own password instead.")
		}
		if x.PasswordSource != pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY && x.Identity != "" {
			note("The identity %q was taken from the file. Every node that gets this policy signs in with it; change it in the editor if that is not intended.", x.Identity)
		}
		for _, k := range []string{"client-cert", "private-key", "private-key-password", "private-key-password-flags"} {
			get("802-1x", k)
		}
	}
	if !x.SystemCaCerts && get("802-1x", "ca-cert") == "" && x.Eap != pb.NetworkEapMethod_NETWORK_EAP_METHOD_PWD {
		note("The profile did not validate the authentication server. A policy needs a CA certificate (or the system's certificate authorities with the server's domain) before it can be released.")
	}
	return x
}
