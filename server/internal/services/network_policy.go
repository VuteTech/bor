// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/VuteTech/Bor/server/internal/policysecret"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"google.golang.org/protobuf/proto"
)

// Limits of one network policy.
const (
	networkMaxConnections  = 50
	networkMaxTrustAnchors = 20
	networkMaxPEMBytes     = 64 * 1024
	networkMaxListEntries  = 16
)

var (
	// networkNameRE is the charset of connection names. The name becomes
	// the NetworkManager profile id and part of a file name on the node.
	networkNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	// networkAnchorNameRE is the charset of trust anchor names; the name
	// becomes part of a file name on the node.
	networkAnchorNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	networkUserRE       = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	networkZoneRE       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,17}$`)
	networkIfaceRE      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
	networkIfaceGlobRE  = regexp.MustCompile(`^[A-Za-z0-9_.*?-]{1,15}$`)
	networkDomainRE     = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	// networkIdentityRE is what an identity may contain after its
	// placeholders are taken out: no control characters, no keyfile
	// syntax.
	networkIdentityRE    = regexp.MustCompile(`^[A-Za-z0-9@._/\\$ +=,:-]*$`)
	networkPlaceholderRE = regexp.MustCompile(`\$\{[^}]*\}`)
	networkAltSubjectRE  = regexp.MustCompile(`^(DNS|EMAIL|URI):[A-Za-z0-9@._:/*-]{1,253}$`)
)

// NetworkPlaceholders are the placeholders an identity may use; the
// agent replaces them with values of the node.
var NetworkPlaceholders = map[string]bool{
	"${hostname}": true, "${fqdn}": true, "${node_id}": true, "${machine_id}": true,
}

// ValidateNetworkContent validates network policy JSON content.
func ValidateNetworkContent(content string) error {
	if strings.TrimSpace(content) == "" || strings.TrimSpace(content) == "{}" {
		return fmt.Errorf("network policy content is empty")
	}
	var pol pb.NetworkPolicy
	if err := protojson.Unmarshal([]byte(content), &pol); err != nil {
		return fmt.Errorf("invalid network policy: %w", err)
	}
	return ValidateNetworkPolicy(&pol)
}

// ValidateNetworkPolicy checks every value the agent will use.
func ValidateNetworkPolicy(pol *pb.NetworkPolicy) error {
	action := pol.GetUnmanagedProfiles().GetAction()
	hasUnmanaged := action == pb.NetworkUnmanagedAction_NETWORK_UNMANAGED_ACTION_REPORT ||
		action == pb.NetworkUnmanagedAction_NETWORK_UNMANAGED_ACTION_REMOVE
	if len(pol.GetConnections()) == 0 && !networkDaemonSet(pol.GetDaemon()) && !hasUnmanaged && len(pol.GetDeviceCertificates()) == 0 {
		return fmt.Errorf("network policy needs a connection, a NetworkManager setting or a rule for other profiles")
	}
	if _, ok := pb.NetworkUnmanagedAction_name[int32(action)]; !ok {
		return fmt.Errorf("unknown action for profiles Bor did not create")
	}
	if len(pol.GetConnections()) > networkMaxConnections {
		return fmt.Errorf("too many connections (at most %d)", networkMaxConnections)
	}
	if len(pol.GetTrustAnchors()) > networkMaxTrustAnchors {
		return fmt.Errorf("too many CA certificates (at most %d)", networkMaxTrustAnchors)
	}

	anchors := map[string]bool{}
	for _, a := range pol.GetTrustAnchors() {
		if !networkAnchorNameRE.MatchString(a.GetName()) {
			return fmt.Errorf("CA certificate name %q: use letters, digits and . _ - (at most 64 characters)", a.GetName())
		}
		key := strings.ToLower(a.GetName())
		if anchors[key] {
			return fmt.Errorf("CA certificate name %q is used twice", a.GetName())
		}
		anchors[key] = true
		if _, err := ParseNetworkCertificates(a.GetPem()); err != nil {
			return fmt.Errorf("CA certificate %q: %w", a.GetName(), err)
		}
	}

	refs := &networkRefs{anchors: anchors, certs: map[string]*pb.NetworkDeviceCertificate{}, kinds: map[string]pb.NetworkConnectionKind{}}
	if len(pol.GetDeviceCertificates()) > networkMaxTrustAnchors {
		return fmt.Errorf("too many device certificates (at most %d)", networkMaxTrustAnchors)
	}
	for _, d := range pol.GetDeviceCertificates() {
		if !networkAnchorNameRE.MatchString(d.GetName()) {
			return fmt.Errorf("device certificate name %q: use letters, digits and . _ - (at most 64 characters)", d.GetName())
		}
		key := strings.ToLower(d.GetName())
		if refs.certs[key] != nil {
			return fmt.Errorf("device certificate name %q is used twice", d.GetName())
		}
		refs.certs[key] = d
		if err := validateNetworkDeviceCert(d, refs); err != nil {
			return fmt.Errorf("device certificate %q: %w", d.GetName(), err)
		}
	}
	if err := validateNetworkRollout(pol.GetRollout()); err != nil {
		return err
	}
	if pol.GetHold() {
		return fmt.Errorf("the hold marker is set by the server and cannot be part of a policy")
	}
	for _, c := range pol.GetConnections() {
		refs.kinds[strings.ToLower(c.GetName())] = c.GetKind()
	}

	names := map[string]bool{}
	for _, c := range pol.GetConnections() {
		if !networkNameRE.MatchString(c.GetName()) || strings.HasSuffix(c.GetName(), " ") {
			return fmt.Errorf("connection name %q: use letters, digits, spaces and . _ - (at most 64 characters)", c.GetName())
		}
		key := strings.ToLower(c.GetName())
		if names[key] {
			return fmt.Errorf("connection name %q is used twice", c.GetName())
		}
		names[key] = true
		if err := validateNetworkConnection(c, refs); err != nil {
			return fmt.Errorf("connection %q: %w", c.GetName(), err)
		}
	}
	return validateNetworkDaemon(pol.GetDaemon())
}

func networkDaemonSet(d *pb.NetworkDaemonSettings) bool {
	return d != nil && (d.ConnectivityCheck != nil || d.GetConnectivityCheckUri() != "" ||
		d.WifiScanRandomMac != nil || d.NoAutoDefault != nil || len(d.GetUnmanagedDevices()) > 0)
}

func validateNetworkDaemon(d *pb.NetworkDaemonSettings) error {
	if d == nil {
		return nil
	}
	if uri := d.GetConnectivityCheckUri(); uri != "" {
		if err := validateNetworkHTTPURL(uri); err != nil {
			return fmt.Errorf("connectivity check URL: %w", err)
		}
		if d.ConnectivityCheck != nil && !d.GetConnectivityCheck() {
			return fmt.Errorf("a connectivity check URL is set while the connectivity check is turned off")
		}
	}
	if len(d.GetUnmanagedDevices()) > networkMaxListEntries {
		return fmt.Errorf("too many unmanaged devices (at most %d)", networkMaxListEntries)
	}
	for _, dev := range d.GetUnmanagedDevices() {
		if !networkIfaceGlobRE.MatchString(dev) {
			return fmt.Errorf("unmanaged device %q is not an interface name", dev)
		}
		if dev == "*" {
			return fmt.Errorf("unmanaged device \"*\" would take every device away from NetworkManager")
		}
	}
	return nil
}

// validateNetworkHTTPURL accepts http and https URLs without
// credentials, and nothing that could break out of a configuration
// file line.
func validateNetworkHTTPURL(raw string) error {
	if len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n\"'\\;#") {
		return fmt.Errorf("not a valid URL")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("use an http or https URL")
	}
	return nil
}

func validateNetworkConnection(c *pb.NetworkConnection, refs *networkRefs) error {
	anchors := refs.anchors
	if err := validateNetworkKindExtras(c); err != nil {
		return err
	}
	if p := c.GetAutoconnectPriority(); p < -999 || p > 999 {
		return fmt.Errorf("priority must be between -999 and 999")
	}
	if len(c.GetUsers()) > networkMaxListEntries {
		return fmt.Errorf("too many users (at most %d)", networkMaxListEntries)
	}
	for _, u := range c.GetUsers() {
		if !networkUserRE.MatchString(u) {
			return fmt.Errorf("user %q is not a local user name", u)
		}
	}
	if _, ok := pb.NetworkMetered_name[int32(c.GetMetered())]; !ok {
		return fmt.Errorf("unknown metered setting")
	}
	if _, ok := pb.NetworkMacAddressMode_name[int32(c.GetMacAddress())]; !ok {
		return fmt.Errorf("unknown MAC address mode")
	}
	if z := c.GetZone(); z != "" && !networkZoneRE.MatchString(z) {
		return fmt.Errorf("firewall zone %q is not a zone name", z)
	}
	if i := c.GetInterfaceName(); i != "" && !networkIfaceRE.MatchString(i) {
		return fmt.Errorf("interface %q is not an interface name", i)
	}
	if err := validateNetworkIP(c.GetIpv4(), false); err != nil {
		return fmt.Errorf("IPv4: %w", err)
	}
	if err := validateNetworkIP(c.GetIpv6(), true); err != nil {
		return fmt.Errorf("IPv6: %w", err)
	}
	if err := validateNetworkIPExtra(c.GetIpv4(), false); err != nil {
		return fmt.Errorf("IPv4: %w", err)
	}
	if err := validateNetworkIPExtra(c.GetIpv6(), true); err != nil {
		return fmt.Errorf("IPv6: %w", err)
	}
	if pac := c.GetProxyPacUrl(); pac != "" {
		if err := validateNetworkHTTPURL(pac); err != nil {
			return fmt.Errorf("proxy configuration URL: %w", err)
		}
	}

	x := c.GetIeee8021X()
	switch c.GetKind() {
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI:
		enterprise, err := validateNetworkWifi(c.GetWifi())
		if err != nil {
			return err
		}
		if enterprise && x == nil {
			return fmt.Errorf("enterprise Wi-Fi needs 802.1X authentication settings")
		}
		if !enterprise && x != nil {
			return fmt.Errorf("802.1X authentication is only used with enterprise Wi-Fi security")
		}
		if c.GetWifi().GetSecurity() == pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_EAP_SUITE_B_192 &&
			x.GetEap() != pb.NetworkEapMethod_NETWORK_EAP_METHOD_TLS {
			return fmt.Errorf("WPA3-Enterprise 192-bit needs EAP-TLS")
		}
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_ETHERNET:
		if c.GetWifi() != nil {
			return fmt.Errorf("a wired connection has no Wi-Fi settings")
		}
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD:
		if x != nil {
			return fmt.Errorf("a WireGuard connection has no 802.1X settings")
		}
		if err := validateNetworkWireguard(c); err != nil {
			return err
		}
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN:
		if x != nil {
			return fmt.Errorf("a VPN connection has no 802.1X settings")
		}
		if err := validateNetworkVPN(c, refs); err != nil {
			return err
		}
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_MACSEC:
		if err := validateNetworkMacsec(c, refs); err != nil {
			return err
		}
	default:
		return fmt.Errorf("choose the kind of connection")
	}
	if x != nil {
		if name := x.GetDeviceCertificate(); name != "" {
			if x.GetEap() != pb.NetworkEapMethod_NETWORK_EAP_METHOD_TLS {
				return fmt.Errorf("802.1X: a device certificate is used with EAP-TLS")
			}
			if x.GetClientCert() != "" || x.GetPrivateKey() != "" || x.GetPrivateKeyPassword() != "" {
				return fmt.Errorf("802.1X: use a device certificate or file paths, not both")
			}
			if err := refs.checkDeviceCert(name); err != nil {
				return fmt.Errorf("802.1X: %w", err)
			}
			// The rest is checked as for a certificate in a file.
			filled, _ := proto.Clone(x).(*pb.Network8021X)
			filled.ClientCert, filled.PrivateKey = "/device-certificate", "/device-certificate"
			filled.PrivateKeyPasswordSource = pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_NONE
			x = filled
		}
		if err := validateNetwork8021x(x, anchors); err != nil {
			return fmt.Errorf("802.1X: %w", err)
		}
	}
	return nil
}

func validateNetworkIP(ip *pb.NetworkIpSettings, v6 bool) error {
	if ip == nil {
		return nil
	}
	if _, ok := pb.NetworkIpMethod_name[int32(ip.GetMethod())]; !ok {
		return fmt.Errorf("unknown method")
	}
	static := len(ip.GetAddresses()) > 0
	if len(ip.GetDns()) > networkMaxListEntries || len(ip.GetDnsSearch()) > networkMaxListEntries {
		return fmt.Errorf("too many DNS entries (at most %d)", networkMaxListEntries)
	}
	for _, d := range ip.GetDns() {
		addr := net.ParseIP(d)
		if addr == nil || (addr.To4() == nil) != v6 {
			return fmt.Errorf("DNS server %q is not an address of this family", d)
		}
	}
	for _, d := range ip.GetDnsSearch() {
		if len(d) > 253 || !networkDomainRE.MatchString(d) {
			return fmt.Errorf("search domain %q is not a domain name", d)
		}
	}
	if ip.GetIgnoreAutoDns() && len(ip.GetDns()) == 0 && !static &&
		ip.GetMethod() != pb.NetworkIpMethod_NETWORK_IP_METHOD_DISABLED {
		return fmt.Errorf("ignoring the network's DNS servers needs at least one DNS server here")
	}
	return nil
}

// validateNetworkWifi returns whether the security mode uses 802.1X.
func validateNetworkWifi(w *pb.NetworkWifi) (enterprise bool, err error) {
	if w == nil {
		return false, fmt.Errorf("Wi-Fi settings are missing")
	}
	ssid := w.GetSsid()
	if ssid == "" || len(ssid) > 32 {
		return false, fmt.Errorf("the network name (SSID) must be 1 to 32 bytes long")
	}
	for _, r := range ssid {
		if r < 0x20 || r == 0x7f {
			return false, fmt.Errorf("the network name (SSID) contains a control character")
		}
	}
	if _, ok := pb.NetworkPmf_name[int32(w.GetPmf())]; !ok {
		return false, fmt.Errorf("unknown protected management frames setting")
	}
	psk := w.GetPsk()
	switch w.GetSecurity() {
	case pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_OPEN, pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_OWE:
		if psk != "" {
			return false, fmt.Errorf("this security mode has no passphrase")
		}
	case pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_PSK, pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_SAE:
		if psk == "" {
			return false, fmt.Errorf("enter the Wi-Fi passphrase")
		}
		if !policysecret.IsSealed(psk) {
			if len(psk) < 8 || len(psk) > 63 {
				return false, fmt.Errorf("the Wi-Fi passphrase must be 8 to 63 characters long")
			}
			for _, r := range psk {
				if r < 0x20 || r > 0x7e {
					return false, fmt.Errorf("the Wi-Fi passphrase may only contain printable ASCII characters")
				}
			}
		}
	case pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_EAP, pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_EAP_SUITE_B_192:
		if psk != "" {
			return false, fmt.Errorf("enterprise Wi-Fi has no passphrase")
		}
		return true, nil
	default:
		return false, fmt.Errorf("choose a Wi-Fi security mode")
	}
	return false, nil
}

func validateNetworkIdentity(id, what string) error {
	if len(id) > 255 {
		return fmt.Errorf("%s is too long", what)
	}
	for _, ph := range networkPlaceholderRE.FindAllString(id, -1) {
		if !NetworkPlaceholders[ph] {
			return fmt.Errorf("%s: unknown placeholder %s (use ${hostname}, ${fqdn}, ${node_id} or ${machine_id})", what, ph)
		}
	}
	rest := networkPlaceholderRE.ReplaceAllString(id, "")
	if strings.Contains(rest, "${") || !networkIdentityRE.MatchString(rest) {
		return fmt.Errorf("%s contains characters that are not allowed", what)
	}
	return nil
}

// validateNetworkSecretValue checks a secret that is stored in the
// policy: sealed, or plain text without control characters.
func validateNetworkSecretValue(v, what string) error {
	if v == "" {
		return fmt.Errorf("enter %s", what)
	}
	if policysecret.IsSealed(v) {
		return nil
	}
	if len(v) > 255 {
		return fmt.Errorf("%s is too long", what)
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains a control character", what)
		}
	}
	return nil
}

// validateNetworkCertRef accepts an absolute, clean path or a PKCS#11
// URI.
func validateNetworkCertRef(ref, what string) error {
	if ref == "" {
		return fmt.Errorf("enter %s (a file path on the node or a pkcs11: URI)", what)
	}
	if len(ref) > 1024 {
		return fmt.Errorf("%s is too long", what)
	}
	for _, r := range ref {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains a control character", what)
		}
	}
	if strings.HasPrefix(ref, "pkcs11:") {
		if strings.ContainsAny(ref, " \"'\\") {
			return fmt.Errorf("%s is not a valid pkcs11: URI", what)
		}
		return nil
	}
	if !strings.HasPrefix(ref, "/") || path.Clean(ref) != ref || strings.ContainsAny(ref, "\"'\\;") {
		return fmt.Errorf("%s must be an absolute file path or a pkcs11: URI", what)
	}
	return nil
}

func validateNetwork8021x(x *pb.Network8021X, anchors map[string]bool) error {
	if err := validateNetworkIdentity(x.GetIdentity(), "the identity"); err != nil {
		return err
	}
	if err := validateNetworkIdentity(x.GetAnonymousIdentity(), "the anonymous identity"); err != nil {
		return err
	}
	if len(x.GetCaNames()) > networkMaxListEntries || len(x.GetAltsubjectMatches()) > networkMaxListEntries {
		return fmt.Errorf("too many entries (at most %d)", networkMaxListEntries)
	}
	for _, n := range x.GetCaNames() {
		if !anchors[strings.ToLower(n)] {
			return fmt.Errorf("CA certificate %q is not defined in this policy", n)
		}
	}
	if d := x.GetDomainSuffixMatch(); d != "" && (len(d) > 253 || !networkDomainRE.MatchString(d)) {
		return fmt.Errorf("server domain %q is not a domain name", d)
	}
	for _, a := range x.GetAltsubjectMatches() {
		if !networkAltSubjectRE.MatchString(a) {
			return fmt.Errorf("subject alternative name %q: write it as DNS:name, EMAIL:address or URI:value", a)
		}
	}

	// NetworkManager refuses an 802.1X profile without an identity, and
	// it writes an identity a user types into the profile, which would
	// count as a change to a managed profile.
	if x.GetIdentity() == "" {
		return fmt.Errorf("enter the identity; for one profile per machine use a placeholder such as host/${fqdn}")
	}

	eap := x.GetEap()
	tunnelled := eap == pb.NetworkEapMethod_NETWORK_EAP_METHOD_PEAP || eap == pb.NetworkEapMethod_NETWORK_EAP_METHOD_TTLS
	switch eap {
	case pb.NetworkEapMethod_NETWORK_EAP_METHOD_TLS:
		if x.GetPhase2Auth() != pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_UNSPECIFIED {
			return fmt.Errorf("EAP-TLS has no inner authentication")
		}
		if err := validateNetworkCertRef(x.GetClientCert(), "the client certificate"); err != nil {
			return err
		}
		if err := validateNetworkCertRef(x.GetPrivateKey(), "the private key"); err != nil {
			return err
		}
		switch x.GetPrivateKeyPasswordSource() {
		case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY:
			if err := validateNetworkSecretValue(x.GetPrivateKeyPassword(), "the private key password"); err != nil {
				return err
			}
		case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED,
			pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_ASK,
			pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_NONE:
			if x.GetPrivateKeyPassword() != "" {
				return fmt.Errorf("a private key password is set although it does not come from the policy")
			}
		default:
			return fmt.Errorf("choose where the private key password comes from")
		}
		if x.GetPassword() != "" || x.GetPasswordSource() != pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_UNSPECIFIED {
			return fmt.Errorf("EAP-TLS does not use a password")
		}
	case pb.NetworkEapMethod_NETWORK_EAP_METHOD_PEAP, pb.NetworkEapMethod_NETWORK_EAP_METHOD_TTLS,
		pb.NetworkEapMethod_NETWORK_EAP_METHOD_PWD:
		if tunnelled {
			switch x.GetPhase2Auth() {
			case pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_MSCHAPV2, pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_GTC:
			case pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_PAP:
				if eap != pb.NetworkEapMethod_NETWORK_EAP_METHOD_TTLS {
					return fmt.Errorf("PAP is only available inside TTLS")
				}
			default:
				return fmt.Errorf("choose the inner authentication")
			}
		} else if x.GetPhase2Auth() != pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_UNSPECIFIED {
			return fmt.Errorf("EAP-PWD has no inner authentication")
		}
		if x.GetClientCert() != "" || x.GetPrivateKey() != "" || x.GetPrivateKeyPassword() != "" ||
			x.GetPrivateKeyPasswordSource() != pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_UNSPECIFIED {
			return fmt.Errorf("a client certificate is only used with EAP-TLS")
		}
		switch x.GetPasswordSource() {
		case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY:
			if err := validateNetworkSecretValue(x.GetPassword(), "the password"); err != nil {
				return err
			}
		case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED, pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_ASK:
			if x.GetPassword() != "" {
				return fmt.Errorf("a password is set although the user enters it")
			}
		default:
			return fmt.Errorf("choose where the password comes from")
		}
	default:
		return fmt.Errorf("choose an EAP method")
	}

	// Server validation. Without it the client gives its credentials to
	// any access point or switch that claims the network's name.
	if eap != pb.NetworkEapMethod_NETWORK_EAP_METHOD_PWD {
		if len(x.GetCaNames()) == 0 && !x.GetSystemCaCerts() {
			return fmt.Errorf("the authentication server must be validated: choose a CA certificate or the system's certificate authorities")
		}
		if x.GetSystemCaCerts() && x.GetDomainSuffixMatch() == "" && len(x.GetAltsubjectMatches()) == 0 {
			return fmt.Errorf("with the system's certificate authorities, the server's domain or subject alternative name must be given: any public certificate would pass otherwise")
		}
	}
	return nil
}

// NetworkCertificateInfo describes one parsed certificate.
type NetworkCertificateInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	IsCA      bool      `json:"is_ca"`
	Key       string    `json:"key"`
	SHA256    string    `json:"sha256"`
}

// ParseNetworkCertificates parses the certificates of a PEM bundle and
// refuses anything a trust anchor must not be: other PEM blocks,
// expired certificates, non-CA certificates and weak keys.
func ParseNetworkCertificates(bundle string) ([]NetworkCertificateInfo, error) {
	if len(bundle) > networkMaxPEMBytes {
		return nil, fmt.Errorf("the certificate file is too large")
	}
	rest := []byte(strings.TrimSpace(bundle))
	if len(rest) == 0 {
		return nil, fmt.Errorf("paste a certificate in PEM format")
	}
	var out []NetworkCertificateInfo
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if strings.TrimSpace(string(rest)) != "" {
				return nil, fmt.Errorf("the text is not in PEM format")
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("found a %q block: only certificates belong here, never a private key", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("cannot read the certificate: %w", err)
		}
		if timeNow().After(cert.NotAfter) {
			return nil, fmt.Errorf("the certificate of %q expired on %s", cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02"))
		}
		if !cert.IsCA {
			return nil, fmt.Errorf("the certificate of %q is not a CA certificate", cert.Subject.CommonName)
		}
		key, err := networkKeyDescription(cert)
		if err != nil {
			return nil, fmt.Errorf("the certificate of %q: %w", cert.Subject.CommonName, err)
		}
		out = append(out, NetworkCertificateInfo{
			Subject: cert.Subject.String(), Issuer: cert.Issuer.String(),
			NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, IsCA: cert.IsCA,
			Key: key, SHA256: sha256Hex(block.Bytes),
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no certificate found")
	}
	if len(out) > networkMaxListEntries {
		return nil, fmt.Errorf("too many certificates in one entry (at most %d)", networkMaxListEntries)
	}
	return out, nil
}

// networkKeyDescription names the key of a certificate and refuses
// keys below the sizes Bor accepts for signatures.
func networkKeyDescription(cert *x509.Certificate) (string, error) {
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 3072 {
			return "", fmt.Errorf("RSA key of %d bits; at least 3072 bits are required", k.N.BitLen())
		}
		return fmt.Sprintf("RSA %d", k.N.BitLen()), nil
	case *ecdsa.PublicKey:
		bits := k.Curve.Params().BitSize
		if bits < 256 {
			return "", fmt.Errorf("ECDSA key on a %d-bit curve; at least P-256 is required", bits)
		}
		return fmt.Sprintf("ECDSA P-%d", bits), nil
	case ed25519.PublicKey:
		return "Ed25519", nil
	}
	return "", fmt.Errorf("unsupported key type")
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
