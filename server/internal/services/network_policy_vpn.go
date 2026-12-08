// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/VuteTech/Bor/server/internal/policysecret"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/netvpn"
)

var (
	networkHostRE     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.:_-]{0,252}[A-Za-z0-9])?$`)
	networkEndpointRE = regexp.MustCompile(`^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9]([A-Za-z0-9._-]{0,252}[A-Za-z0-9])?):[0-9]{1,5}$`)
	networkFilePathRE = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]{1,254}$`)
	networkTokenRE    = regexp.MustCompile(`^[A-Za-z0-9._@:=,+/ ${}-]{1,255}$`)
	networkHexRE      = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
	networkCipherRE   = regexp.MustCompile(`^[A-Za-z0-9:_-]{1,255}$`)

	// networkWeakProposal matches algorithms below the minimum of
	// BSI TR-02102-3 in an IKE or ESP proposal.
	networkWeakProposal = regexp.MustCompile(`(?i)(^|[^a-z0-9])(3des|des|md5|sha1|sha|blowfish|cast|rc4|null|modp768|modp1024|modp1536|dh1|dh2|dh5|aes128-sha1|aes256-sha1)($|[^a-z0-9_])`)
)

// networkRefs is what a connection can refer to in its policy.
type networkRefs struct {
	anchors map[string]bool
	certs   map[string]*pb.NetworkDeviceCertificate
	// kinds maps the lower-case connection names to their kinds.
	kinds map[string]pb.NetworkConnectionKind
}

func (r *networkRefs) checkAnchors(names []string) error {
	for _, n := range names {
		if !r.anchors[strings.ToLower(n)] {
			return fmt.Errorf("CA certificate %q is not part of this policy", n)
		}
	}
	return nil
}

func (r *networkRefs) checkDeviceCert(name string) error {
	if r.certs[strings.ToLower(name)] == nil {
		return fmt.Errorf("device certificate %q is not part of this policy", name)
	}
	return nil
}

// networkWireguardKey accepts a sealed value or a base64 key of 32 bytes.
func networkWireguardKey(v, what string) error {
	if policysecret.IsSealed(v) {
		return nil
	}
	if b, err := base64.StdEncoding.DecodeString(v); err != nil || len(b) != 32 {
		return fmt.Errorf("%s is not a WireGuard key (44 characters of base64)", what)
	}
	return nil
}

func validateNetworkPool(pool string, v6 bool) error {
	if pool == "" {
		return nil
	}
	ip, ipnet, err := net.ParseCIDR(pool)
	if err != nil || (ip.To4() == nil) != v6 {
		return fmt.Errorf("address pool %q is not a network of this family", pool)
	}
	ones, bits := ipnet.Mask.Size()
	if !ip.Equal(ipnet.IP) {
		return fmt.Errorf("address pool %q: give the network address (%s)", pool, ipnet.String())
	}
	if (!v6 && (ones < 16 || ones > 30)) || (v6 && (ones < 64 || ones > 124)) || bits-ones < 2 {
		return fmt.Errorf("address pool %q: the prefix length must be 16 to 30 for IPv4 and 64 to 124 for IPv6", pool)
	}
	return nil
}

func validateNetworkWireguard(c *pb.NetworkConnection) error {
	w := c.GetWireguard()
	if w == nil {
		return fmt.Errorf("the WireGuard settings are missing")
	}
	switch w.GetKeySource() {
	case pb.NetworkWireguardKeySource_NETWORK_WIREGUARD_KEY_SOURCE_UNSPECIFIED,
		pb.NetworkWireguardKeySource_NETWORK_WIREGUARD_KEY_SOURCE_NODE:
		if w.GetPrivateKey() != "" {
			return fmt.Errorf("a private key is set although every node makes its own")
		}
	case pb.NetworkWireguardKeySource_NETWORK_WIREGUARD_KEY_SOURCE_POLICY:
		if w.GetPrivateKey() == "" {
			return fmt.Errorf("enter the private key")
		}
		if err := networkWireguardKey(w.GetPrivateKey(), "the private key"); err != nil {
			return err
		}
		if w.GetAddressPoolV4() != "" || w.GetAddressPoolV6() != "" {
			return fmt.Errorf("an address pool needs a key per node: nodes that share a key share an address")
		}
	default:
		return fmt.Errorf("unknown key source")
	}
	if p := w.GetListenPort(); p < 0 || p > 65535 {
		return fmt.Errorf("the listen port must be between 1 and 65535")
	}
	if m := w.GetMtu(); m != 0 && (m < 576 || m > 9000) {
		return fmt.Errorf("the MTU must be between 576 and 9000")
	}
	if err := validateNetworkPool(w.GetAddressPoolV4(), false); err != nil {
		return err
	}
	if err := validateNetworkPool(w.GetAddressPoolV6(), true); err != nil {
		return err
	}
	pooled := w.GetAddressPoolV4() != "" || w.GetAddressPoolV6() != ""
	static := len(c.GetIpv4().GetAddresses()) > 0 || len(c.GetIpv6().GetAddresses()) > 0
	switch {
	case pooled && static:
		return fmt.Errorf("use an address pool or fixed addresses, not both")
	case !pooled && !static:
		return fmt.Errorf("a WireGuard connection needs an address pool or an address")
	}
	if len(w.GetPeers()) == 0 || len(w.GetPeers()) > networkMaxListEntries {
		return fmt.Errorf("a WireGuard connection needs 1 to %d peers", networkMaxListEntries)
	}
	seen := map[string]bool{}
	for i, p := range w.GetPeers() {
		what := fmt.Sprintf("peer %d", i+1)
		if err := networkWireguardKey(p.GetPublicKey(), "the public key of "+what); err != nil || policysecret.IsSealed(p.GetPublicKey()) {
			return fmt.Errorf("%s: enter the public key (44 characters of base64)", what)
		}
		if seen[p.GetPublicKey()] {
			return fmt.Errorf("%s: the public key is used twice", what)
		}
		seen[p.GetPublicKey()] = true
		if k := p.GetPresharedKey(); k != "" {
			if err := networkWireguardKey(k, "the preshared key of "+what); err != nil {
				return err
			}
		}
		if e := p.GetEndpoint(); e != "" && !networkEndpointRE.MatchString(e) {
			return fmt.Errorf("%s: the endpoint must be host:port", what)
		}
		if k := p.GetPersistentKeepalive(); k < 0 || k > 65535 {
			return fmt.Errorf("%s: the keepalive must be between 0 and 65535 seconds", what)
		}
		if len(p.GetAllowedIps()) == 0 || len(p.GetAllowedIps()) > 64 {
			return fmt.Errorf("%s: enter 1 to 64 allowed networks", what)
		}
		for _, a := range p.GetAllowedIps() {
			if _, _, err := net.ParseCIDR(a); err != nil {
				return fmt.Errorf("%s: %q is not a network (for example 10.0.0.0/8)", what, a)
			}
		}
	}
	return nil
}

func validateNetworkProposal(v, what string) error {
	if v == "" {
		return nil
	}
	if !networkTokenRE.MatchString(v) || strings.ContainsAny(v, "${}") {
		return fmt.Errorf("%s contains characters a proposal cannot have", what)
	}
	if m := networkWeakProposal.FindStringSubmatch(v); m != nil {
		return fmt.Errorf("%s names %s, which is below the accepted minimum (AES, SHA-2, groups of 3072 bits or elliptic curves)", what, m[2])
	}
	return nil
}

// validateNetworkVPNCert checks the client certificate of a VPN.
func validateNetworkVPNCert(vp *pb.NetworkVpn, refs *networkRefs) error {
	if name := vp.GetDeviceCertificate(); name != "" {
		if vp.GetClientCert() != "" || vp.GetPrivateKey() != "" {
			return fmt.Errorf("use a device certificate or file paths, not both")
		}
		return refs.checkDeviceCert(name)
	}
	if !networkFilePathRE.MatchString(vp.GetClientCert()) || !networkFilePathRE.MatchString(vp.GetPrivateKey()) {
		return fmt.Errorf("choose a device certificate, or enter the paths of the client certificate and the private key on the node")
	}
	return nil
}

func validateNetworkVPNPassword(vp *pb.NetworkVpn) error {
	if u := vp.GetUsername(); u != "" {
		if err := validateNetworkIdentity(u, "the user name"); err != nil {
			return err
		}
	}
	switch vp.GetPasswordSource() {
	case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY:
		if vp.GetUsername() == "" {
			return fmt.Errorf("a password stored in the policy needs the user name")
		}
		return validateNetworkSecretValue(vp.GetPassword(), "the password")
	case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_UNSPECIFIED,
		pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED,
		pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_ASK:
		if vp.GetPassword() != "" {
			return fmt.Errorf("a password is set although it does not come from the policy")
		}
	default:
		return fmt.Errorf("choose where the password comes from")
	}
	return nil
}

func validateNetworkVPN(c *pb.NetworkConnection, refs *networkRefs) error {
	vp := c.GetVpn()
	plugin := netvpn.ByType(vp.GetType())
	if vp == nil || plugin == nil {
		return fmt.Errorf("choose the kind of VPN")
	}
	if !networkHostRE.MatchString(vp.GetGateway()) {
		return fmt.Errorf("enter the host name or address of the gateway")
	}
	if err := refs.checkAnchors(vp.GetCaNames()); err != nil {
		return err
	}
	if err := netvpn.CheckExtra(vp.GetType(), vp.GetExtra()); err != nil {
		return err
	}
	for what, id := range map[string]string{"the identity of the gateway": vp.GetRemoteIdentity(), "the identity of the node": vp.GetLocalIdentity()} {
		if id != "" {
			if err := validateNetworkIdentity(id, what); err != nil {
				return err
			}
		}
	}
	if err := validateNetworkProposal(vp.GetIke(), "the IKE proposal"); err != nil {
		return err
	}
	if err := validateNetworkProposal(vp.GetEsp(), "the ESP proposal"); err != nil {
		return err
	}
	needPSK := func() error {
		if vp.GetPsk() == "" {
			return fmt.Errorf("enter the pre-shared key")
		}
		return validateNetworkSecretValue(vp.GetPsk(), "the pre-shared key")
	}
	auth := vp.GetAuth()
	switch vp.GetType() {
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENVPN:
		return validateNetworkOpenVPN(vp, refs)
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_STRONGSWAN:
		switch auth {
		case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE:
			return validateNetworkVPNCert(vp, refs)
		case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_EAP, pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PASSWORD:
			return validateNetworkVPNPassword(vp)
		case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PSK:
			return needPSK()
		}
		return fmt.Errorf("choose how the node signs in: certificate, user name and password, or pre-shared key")
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_LIBRESWAN:
		switch auth {
		case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE:
			if vp.GetDeviceCertificate() != "" {
				return fmt.Errorf("a device certificate of the policy cannot be used: Libreswan keeps certificates in its own database")
			}
			if n := vp.GetClientCert(); n == "" || strings.HasPrefix(n, "/") || !networkTokenRE.MatchString(n) || strings.ContainsAny(n, "${}") {
				return fmt.Errorf("enter the nickname of the certificate in the Libreswan database of the node")
			}
			return nil
		case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PSK:
			return needPSK()
		}
		return fmt.Errorf("choose how the node signs in: certificate or pre-shared key")
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENCONNECT:
		if _, ok := pb.NetworkOpenconnectProtocol_name[int32(vp.GetProtocol())]; !ok {
			return fmt.Errorf("unknown protocol")
		}
		switch auth {
		case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE, pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE_AND_PASSWORD:
			return validateNetworkVPNCert(vp, refs)
		case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PASSWORD, pb.NetworkVpnAuth_NETWORK_VPN_AUTH_UNSPECIFIED:
			if vp.GetPassword() != "" || vp.GetPasswordSource() == pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY {
				return fmt.Errorf("OpenConnect asks the user to sign in; a password cannot be stored in the policy")
			}
			return nil
		}
		return fmt.Errorf("choose how the node signs in: certificate, or the user's sign-in")
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_L2TP:
		if err := validateNetworkVPNPassword(vp); err != nil {
			return err
		}
		if auth == pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE {
			if len(vp.GetCaNames()) == 0 {
				return fmt.Errorf("choose the CA certificate of the gateway")
			}
			return validateNetworkVPNCert(vp, refs)
		}
		return needPSK()
	}
	return fmt.Errorf("choose the kind of VPN")
}

func validateNetworkOpenVPN(vp *pb.NetworkVpn, refs *networkRefs) error {
	if len(vp.GetCaNames()) == 0 {
		return fmt.Errorf("choose the CA certificate of the gateway: without it the node would accept any server")
	}
	if p := vp.GetPort(); p < 0 || p > 65535 {
		return fmt.Errorf("the port must be between 1 and 65535")
	}
	switch vp.GetAuth() {
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE:
		if err := validateNetworkVPNCert(vp, refs); err != nil {
			return err
		}
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PASSWORD:
		if err := validateNetworkVPNPassword(vp); err != nil {
			return err
		}
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE_AND_PASSWORD:
		if err := validateNetworkVPNCert(vp, refs); err != nil {
			return err
		}
		if err := validateNetworkVPNPassword(vp); err != nil {
			return err
		}
	default:
		return fmt.Errorf("choose how the node signs in: certificate, password or both")
	}
	if vp.GetPrivateKeyPasswordSource() == pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY {
		if err := validateNetworkSecretValue(vp.GetPrivateKeyPassword(), "the private key password"); err != nil {
			return err
		}
	}
	if vp.GetTlsAuthKey() != "" && vp.GetTlsCryptKey() != "" {
		return fmt.Errorf("use tls-auth or tls-crypt, not both")
	}
	for what, k := range map[string]string{"the tls-auth key": vp.GetTlsAuthKey(), "the tls-crypt key": vp.GetTlsCryptKey()} {
		if k == "" || policysecret.IsSealed(k) {
			continue
		}
		if len(k) > 8192 || !strings.Contains(k, "-----BEGIN OpenVPN") {
			return fmt.Errorf("%s is not an OpenVPN static key (it starts with -----BEGIN OpenVPN Static key V1-----)", what)
		}
	}
	if d := vp.GetTlsAuthDirection(); d < -1 || d > 1 {
		return fmt.Errorf("the tls-auth direction is 0, 1 or none")
	}
	if n := vp.GetVerifyX509Name(); n != "" && (!networkTokenRE.MatchString(n) || strings.ContainsAny(n, "${}")) {
		return fmt.Errorf("the certificate name of the gateway contains characters it cannot have")
	}
	if c := vp.GetDataCiphers(); c != "" {
		if !networkCipherRE.MatchString(c) {
			return fmt.Errorf("the ciphers are a list separated by colons")
		}
		for _, one := range strings.Split(c, ":") {
			up := strings.ToUpper(one)
			if !strings.HasSuffix(up, "-GCM") && up != "CHACHA20-POLY1305" {
				return fmt.Errorf("cipher %s is not accepted: use AES-256-GCM, AES-128-GCM or CHACHA20-POLY1305", one)
			}
		}
	}
	if a := strings.ToUpper(vp.GetAuthDigest()); a != "" && a != "SHA256" && a != "SHA384" && a != "SHA512" {
		return fmt.Errorf("the digest must be SHA256, SHA384 or SHA512")
	}
	if v := vp.GetTlsVersionMin(); v != "" && v != "1.2" && v != "1.3" {
		return fmt.Errorf("the lowest TLS version must be 1.2 or 1.3")
	}
	return nil
}

func validateNetworkMacsec(c *pb.NetworkConnection, refs *networkRefs) error {
	m := c.GetMacsec()
	if m == nil {
		return fmt.Errorf("the MACsec settings are missing")
	}
	iface, parent := m.GetParentInterface(), m.GetParentConnection()
	switch {
	case iface != "" && parent != "":
		return fmt.Errorf("name the wired interface or the wired connection, not both")
	case iface != "":
		if !networkIfaceRE.MatchString(iface) {
			return fmt.Errorf("interface %q is not an interface name", iface)
		}
	case parent != "":
		if refs.kinds[strings.ToLower(parent)] != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_ETHERNET {
			return fmt.Errorf("%q is not a wired connection of this policy", parent)
		}
	default:
		return fmt.Errorf("name the wired interface or the wired connection MACsec runs on")
	}
	if _, ok := pb.NetworkMacsecValidation_name[int32(m.GetValidation())]; !ok {
		return fmt.Errorf("unknown validation mode")
	}
	if p := m.GetPort(); p < 0 || p > 65534 {
		return fmt.Errorf("the port must be between 1 and 65534")
	}
	switch m.GetMode() {
	case pb.NetworkMacsecMode_NETWORK_MACSEC_MODE_PSK:
		if c.GetIeee8021X() != nil {
			return fmt.Errorf("MACsec with a shared key has no 802.1X settings")
		}
		cak, ckn := m.GetCak(), m.GetCkn()
		if cak == "" {
			return fmt.Errorf("enter the key (CAK)")
		}
		if !policysecret.IsSealed(cak) && ((len(cak) != 32 && len(cak) != 64) || !networkHexRE.MatchString(cak)) {
			return fmt.Errorf("the key (CAK) must be 32 or 64 hexadecimal digits")
		}
		if len(ckn) < 2 || len(ckn) > 64 || len(ckn)%2 != 0 || !networkHexRE.MatchString(ckn) {
			return fmt.Errorf("the key name (CKN) must be 2 to 64 hexadecimal digits, an even number")
		}
	case pb.NetworkMacsecMode_NETWORK_MACSEC_MODE_EAP:
		if c.GetIeee8021X() == nil {
			return fmt.Errorf("MACsec with 802.1X needs the 802.1X settings")
		}
		if m.GetCak() != "" || m.GetCkn() != "" {
			return fmt.Errorf("MACsec with 802.1X has no shared key")
		}
	default:
		return fmt.Errorf("choose a shared key or 802.1X")
	}
	return nil
}

// validateNetworkHTTPSURL accepts an https URL without credentials.
func validateNetworkHTTPSURL(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || len(raw) > 2048 {
		return fmt.Errorf("%q is not an address", raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !allowHTTP) {
		if allowHTTP {
			return fmt.Errorf("the address must start with http:// or https://")
		}
		return fmt.Errorf("the address must start with https://")
	}
	return nil
}

func validateNetworkDeviceCert(d *pb.NetworkDeviceCertificate, refs *networkRefs) error {
	if _, ok := pb.NetworkKeyAlgorithm_name[int32(d.GetKeyAlgorithm())]; !ok {
		return fmt.Errorf("unknown key algorithm")
	}
	if cn := d.GetCommonName(); cn != "" {
		if err := validateNetworkIdentity(cn, "the common name"); err != nil {
			return err
		}
	}
	if len(d.GetDnsNames()) > networkMaxListEntries {
		return fmt.Errorf("too many DNS names (at most %d)", networkMaxListEntries)
	}
	for _, n := range d.GetDnsNames() {
		if err := validateNetworkIdentity(n, "a DNS name"); err != nil {
			return err
		}
	}
	if err := refs.checkAnchors(d.GetServerCaNames()); err != nil {
		return err
	}
	rsa := d.GetKeyAlgorithm() == pb.NetworkKeyAlgorithm_NETWORK_KEY_ALGORITHM_RSA_3072 ||
		d.GetKeyAlgorithm() == pb.NetworkKeyAlgorithm_NETWORK_KEY_ALGORITHM_RSA_4096
	switch d.GetIssuer() {
	case pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_BOR:
		if v := d.GetValidityDays(); v < 0 || v > 397 {
			return fmt.Errorf("the lifetime must be between 1 and 397 days")
		}
		if d.GetEstUrl() != "" || d.GetScepUrl() != "" {
			return fmt.Errorf("an address is set although the Bor server issues the certificate")
		}
	case pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_EST:
		if err := validateNetworkHTTPSURL(d.GetEstUrl(), false); err != nil {
			return fmt.Errorf("EST address: %w", err)
		}
		if (d.GetEstUsername() == "") != (d.GetEstPassword() == "") {
			return fmt.Errorf("enter both the user name and the password of the EST service, or neither")
		}
		if d.GetEstPassword() != "" {
			if err := validateNetworkSecretValue(d.GetEstPassword(), "the EST password"); err != nil {
				return err
			}
		}
	case pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_SCEP:
		if err := validateNetworkHTTPSURL(d.GetScepUrl(), true); err != nil {
			return fmt.Errorf("SCEP address: %w", err)
		}
		if d.GetKeyAlgorithm() != pb.NetworkKeyAlgorithm_NETWORK_KEY_ALGORITHM_UNSPECIFIED && !rsa {
			return fmt.Errorf("SCEP needs an RSA key")
		}
		if d.GetScepChallenge() != "" {
			if err := validateNetworkSecretValue(d.GetScepChallenge(), "the SCEP enrolment password"); err != nil {
				return err
			}
		}
		if f := strings.ReplaceAll(d.GetScepCaFingerprint(), ":", ""); f != "" && (len(f) != 64 || !networkHexRE.MatchString(f)) {
			return fmt.Errorf("the fingerprint of the SCEP CA certificate is its SHA-256, 64 hexadecimal digits")
		}
	default:
		return fmt.Errorf("choose who issues the certificate")
	}
	return nil
}

func validateNetworkRollout(r *pb.NetworkRollout) error {
	if r == nil || r.GetCanaryPercent() == 0 {
		return nil
	}
	if p := r.GetCanaryPercent(); p < 1 || p > 99 {
		return fmt.Errorf("staged rollout: the first group is 1 to 99 percent of the nodes")
	}
	if w := r.GetWaitMinutes(); w < 5 || w > 1440 {
		return fmt.Errorf("staged rollout: the waiting time is 5 to 1440 minutes")
	}
	if f := r.GetMaxFailurePercent(); f < 0 || f > 99 {
		return fmt.Errorf("staged rollout: the accepted share of failures is 0 to 99 percent")
	}
	return nil
}

// validateNetworkIPExtra checks the addresses, gateway and routes of
// the IP settings.
func validateNetworkIPExtra(ip *pb.NetworkIpSettings, v6 bool) error {
	if ip == nil {
		return nil
	}
	if len(ip.GetAddresses()) > networkMaxListEntries || len(ip.GetRoutes()) > 64 {
		return fmt.Errorf("too many addresses or routes")
	}
	cidr := func(s string) bool {
		addr, _, err := net.ParseCIDR(s)
		return err == nil && (addr.To4() == nil) == v6
	}
	for _, a := range ip.GetAddresses() {
		if !cidr(a) {
			return fmt.Errorf("address %q: give the address with its prefix length, for example 10.8.0.2/24", a)
		}
	}
	if ip.GetMethod() == pb.NetworkIpMethod_NETWORK_IP_METHOD_MANUAL && len(ip.GetAddresses()) == 0 {
		return fmt.Errorf("the manual method needs an address")
	}
	if g := ip.GetGateway(); g != "" {
		gw := net.ParseIP(g)
		if gw == nil || (gw.To4() == nil) != v6 {
			return fmt.Errorf("gateway %q is not an address of this family", g)
		}
		if len(ip.GetAddresses()) == 0 {
			return fmt.Errorf("a gateway needs an address")
		}
	}
	for _, r := range ip.GetRoutes() {
		dest, via, hasVia := strings.Cut(r, " via ")
		hop := net.ParseIP(strings.TrimSpace(via))
		if !cidr(strings.TrimSpace(dest)) || (hasVia && (hop == nil || (hop.To4() == nil) != v6)) {
			return fmt.Errorf("route %q: write it as 10.0.0.0/8 or 10.0.0.0/8 via 10.8.0.1", r)
		}
	}
	if p := ip.GetDnsPriority(); p < -1000 || p > 1000 {
		return fmt.Errorf("the DNS priority must be between -1000 and 1000")
	}
	return nil
}

// validateNetworkKindExtras checks the settings that only some kinds
// of connection have.
func validateNetworkKindExtras(c *pb.NetworkConnection) error {
	kind := c.GetKind()
	if _, ok := pb.NetworkConnectionKind_name[int32(kind)]; !ok || kind == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_UNSPECIFIED {
		return fmt.Errorf("choose the kind of connection")
	}
	vpn := kind == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN ||
		kind == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD
	plain := kind == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI ||
		kind == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_ETHERNET
	if _, ok := pb.NetworkServerReach_name[int32(c.GetServerReach())]; !ok || (!vpn && c.GetServerReach() != 0) {
		return fmt.Errorf("how the Bor server is reached is a setting of VPN connections")
	}
	if len(c.GetAlwaysOnWith()) > 0 {
		if kind != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN {
			return fmt.Errorf("only a plugin VPN is started together with other connections; a WireGuard connection that connects automatically is always on")
		}
		if len(c.GetAlwaysOnWith()) > networkMaxListEntries {
			return fmt.Errorf("too many connections to start with")
		}
		for _, n := range c.GetAlwaysOnWith() {
			if n != "*" && !networkNameRE.MatchString(n) {
				return fmt.Errorf("%q is not a connection name", n)
			}
		}
	}
	if c.GetFallback() && !plain {
		return fmt.Errorf("only a Wi-Fi or wired connection can be the fallback")
	}
	if m := c.GetFallbackAfterMinutes(); m < 0 || m > 1440 || (m != 0 && !c.GetFallback()) {
		return fmt.Errorf("the fallback delay is 1 to 1440 minutes, for a fallback connection")
	}
	if c.GetFallback() && c.GetMustBeConnected() {
		return fmt.Errorf("a fallback connection cannot be required to be connected")
	}
	if d := c.GetKeepAfterRemovalDays(); d < 0 || d > 365 {
		return fmt.Errorf("a profile can stay 0 to 365 days after it left the policy")
	}
	if kind != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI && c.GetWifi() != nil {
		return fmt.Errorf("only a Wi-Fi connection has Wi-Fi settings")
	}
	if kind != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD && c.GetWireguard() != nil ||
		kind != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN && c.GetVpn() != nil ||
		kind != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_MACSEC && c.GetMacsec() != nil {
		return fmt.Errorf("the connection carries settings of another kind of connection")
	}
	return nil
}
