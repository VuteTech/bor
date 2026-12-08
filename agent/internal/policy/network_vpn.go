// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/godbus/dbus/v5"

	"github.com/VuteTech/Bor/agent/internal/nm"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/netvpn"
)

const (
	nmTypeWireguard = "wireguard"
	nmTypeVPN       = "vpn"
	nmTypeMacsec    = "macsec"

	// networkServerRulePriority is the priority of the routing rule that
	// keeps the way to the Bor server outside a full tunnel. It is below
	// the rules NetworkManager adds for a WireGuard default route.
	networkServerRulePriority = 90
)

var (
	networkHostRE     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.:_-]{0,252}[A-Za-z0-9])?$`)
	networkEndpointRE = regexp.MustCompile(`^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9]([A-Za-z0-9._-]{0,252}[A-Za-z0-9])?):[0-9]{1,5}$`)
	networkFilePathRE = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]{1,254}$`)
	networkTokenRE    = regexp.MustCompile(`^[A-Za-z0-9._@:=,+/ -]{1,255}$`)
	networkHexRE      = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
)

// networkExtra carries what a profile needs besides the text of the
// policy: files the agent wrote for it and values only the node has.
type networkExtra struct {
	CAFile string
	// CertFile and KeyFile belong to the device certificate the
	// connection names.
	CertFile string
	KeyFile  string
	// WGPrivateKey is the WireGuard key of the node, WGAddresses the
	// addresses the server reserved for it.
	WGPrivateKey string
	WGAddresses  []string
	TLSAuthFile  string
	TLSCryptFile string
	// ParentUUID is the profile a MACsec connection sits on.
	ParentUUID string
	// Secondaries are the VPN profiles brought up with this one.
	Secondaries []string
	// ServerIPs are the addresses of the Bor server.
	ServerIPs []string
}

// networkWireguardKeyValid reports whether s is a base64 WireGuard key.
func networkWireguardKeyValid(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

// networkFullTunnel reports whether a WireGuard connection routes
// everything of one address family into the tunnel.
func networkFullTunnel(w *pb.NetworkWireguard) (v4, v6 bool) {
	for _, p := range w.GetPeers() {
		for _, a := range p.GetAllowedIps() {
			if strings.HasSuffix(a, "/0") {
				if strings.Contains(a, ":") {
					v6 = true
				} else {
					v4 = true
				}
			}
		}
	}
	return v4, v6
}

// buildNetworkKind fills in the settings of the connection kinds that
// are neither Wi-Fi nor wired.
func buildNetworkKind(c *pb.NetworkConnection, s nm.Settings, ex *networkExtra, vars map[string]string) error {
	v := dbus.MakeVariant
	conn := s["connection"]
	uuid, _ := conn["uuid"].Value().(string)
	short := strings.ReplaceAll(uuid, "-", "")
	if len(short) > 8 {
		short = short[:8]
	}
	switch c.GetKind() {
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD:
		if c.GetIeee8021X() != nil {
			return fmt.Errorf("a WireGuard connection has no 802.1X settings")
		}
		conn["type"] = v(nmTypeWireguard)
		if _, ok := conn["interface-name"]; !ok {
			conn["interface-name"] = v("wg" + short)
		}
		wg, err := buildNetworkWireguard(c.GetWireguard(), ex)
		if err != nil {
			return err
		}
		s[nmTypeWireguard] = wg
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN:
		if c.GetIeee8021X() != nil {
			return fmt.Errorf("a VPN connection has no 802.1X settings")
		}
		conn["type"] = v(nmTypeVPN)
		vpn, err := buildNetworkVPN(c.GetVpn(), ex, vars)
		if err != nil {
			return err
		}
		s[nmTypeVPN] = vpn
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_MACSEC:
		conn["type"] = v(nmTypeMacsec)
		if _, ok := conn["interface-name"]; !ok {
			conn["interface-name"] = v("ms" + short)
		}
		ms, err := buildNetworkMacsec(c, ex)
		if err != nil {
			return err
		}
		s[nmTypeMacsec] = ms
	default:
		return fmt.Errorf("unknown connection kind")
	}
	return nil
}

func buildNetworkWireguard(w *pb.NetworkWireguard, ex *networkExtra) (map[string]dbus.Variant, error) {
	v := dbus.MakeVariant
	if w == nil {
		return nil, fmt.Errorf("the WireGuard settings are missing")
	}
	if !networkWireguardKeyValid(ex.WGPrivateKey) {
		return nil, fmt.Errorf("the WireGuard private key is missing or invalid")
	}
	wg := map[string]dbus.Variant{
		"private-key":       v(ex.WGPrivateKey),
		"private-key-flags": v(uint32(0)),
	}
	if p := w.GetListenPort(); p != 0 {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid WireGuard listen port")
		}
		wg["listen-port"] = v(uint32(p))
	}
	if m := w.GetMtu(); m != 0 {
		if m < 576 || m > 9000 {
			return nil, fmt.Errorf("invalid WireGuard MTU")
		}
		wg["mtu"] = v(uint32(m))
	}
	if len(w.GetPeers()) == 0 {
		return nil, fmt.Errorf("a WireGuard connection needs a peer")
	}
	peers := make([]map[string]dbus.Variant, 0, len(w.GetPeers()))
	for _, p := range w.GetPeers() {
		if !networkWireguardKeyValid(p.GetPublicKey()) {
			return nil, fmt.Errorf("invalid public key of a WireGuard peer")
		}
		peer := map[string]dbus.Variant{"public-key": v(p.GetPublicKey())}
		if k := p.GetPresharedKey(); k != "" {
			if !networkWireguardKeyValid(k) {
				return nil, fmt.Errorf("invalid preshared key of a WireGuard peer")
			}
			peer["preshared-key"] = v(k)
			peer["preshared-key-flags"] = v(uint32(0))
		}
		if e := p.GetEndpoint(); e != "" {
			if !networkEndpointRE.MatchString(e) {
				return nil, fmt.Errorf("invalid endpoint of a WireGuard peer")
			}
			peer["endpoint"] = v(e)
		}
		if k := p.GetPersistentKeepalive(); k != 0 {
			if k < 0 || k > 65535 {
				return nil, fmt.Errorf("invalid keepalive of a WireGuard peer")
			}
			peer["persistent-keepalive"] = v(uint32(k))
		}
		for _, a := range p.GetAllowedIps() {
			if _, _, err := net.ParseCIDR(a); err != nil {
				return nil, fmt.Errorf("invalid allowed address %q of a WireGuard peer", a)
			}
		}
		if len(p.GetAllowedIps()) > 0 {
			peer["allowed-ips"] = v(p.GetAllowedIps())
		}
		peers = append(peers, peer)
	}
	wg["peers"] = v(peers)
	return wg, nil
}

// networkVPNFlags is the secret flag of a plugin setting as the plugins
// store it, a decimal string.
func networkVPNFlags(src pb.NetworkSecretSource) string {
	return strconv.FormatUint(uint64(networkSecretFlags(src)), 10)
}

// networkVPNBuilder collects the data and secrets of a plugin VPN.
type networkVPNBuilder struct {
	vp      *pb.NetworkVpn
	ex      *networkExtra
	vars    map[string]string
	data    map[string]string
	secrets map[string]string
}

func (b *networkVPNBuilder) certFiles() (cert, key string, err error) {
	if b.vp.GetDeviceCertificate() != "" {
		if b.ex.CertFile == "" || b.ex.KeyFile == "" {
			return "", "", fmt.Errorf("the device certificate %q is not available", b.vp.GetDeviceCertificate())
		}
		return b.ex.CertFile, b.ex.KeyFile, nil
	}
	cert, key = b.vp.GetClientCert(), b.vp.GetPrivateKey()
	if !networkFilePathRE.MatchString(cert) || !networkFilePathRE.MatchString(key) {
		return "", "", fmt.Errorf("the client certificate and the private key must be paths of files on the node")
	}
	return cert, key, nil
}

// password stores the user name and where the password comes from.
func (b *networkVPNBuilder) password(userKey string) error {
	const secretKey = "password"
	user, err := expandNetworkVars(b.vp.GetUsername(), b.vars)
	if err != nil {
		return err
	}
	if user != "" {
		if !networkPrintable(user, 255) {
			return fmt.Errorf("invalid user name")
		}
		b.data[userKey] = user
	}
	src := b.vp.GetPasswordSource()
	if src == pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_UNSPECIFIED {
		src = pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED
	}
	if src == pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY {
		if b.vp.GetPassword() == "" || !networkPrintable(b.vp.GetPassword(), 255) {
			return fmt.Errorf("the password is missing or invalid")
		}
		b.secrets[secretKey] = b.vp.GetPassword()
	}
	b.data[secretKey+"-flags"] = networkVPNFlags(src)
	return nil
}

func (b *networkVPNBuilder) psk() (string, error) {
	k := b.vp.GetPsk()
	if k == "" || !networkPrintable(k, 255) {
		return "", fmt.Errorf("the pre-shared key is missing or invalid")
	}
	return k, nil
}

func (b *networkVPNBuilder) proposals(ikeKey, espKey string) error {
	for key, val := range map[string]string{ikeKey: b.vp.GetIke(), espKey: b.vp.GetEsp()} {
		if val == "" {
			continue
		}
		if !networkTokenRE.MatchString(val) {
			return fmt.Errorf("invalid proposal")
		}
		b.data[key] = val
	}
	return nil
}

func (b *networkVPNBuilder) identity(key, val string) error {
	val, err := expandNetworkVars(val, b.vars)
	if err != nil {
		return err
	}
	if val == "" {
		return nil
	}
	if !networkTokenRE.MatchString(val) {
		return fmt.Errorf("invalid identity")
	}
	b.data[key] = val
	return nil
}

func buildNetworkVPN(vp *pb.NetworkVpn, ex *networkExtra, vars map[string]string) (map[string]dbus.Variant, error) {
	v := dbus.MakeVariant
	plugin := netvpn.ByType(vp.GetType())
	if vp == nil || plugin == nil {
		return nil, fmt.Errorf("unknown VPN type")
	}
	if !networkHostRE.MatchString(vp.GetGateway()) {
		return nil, fmt.Errorf("the gateway is missing or invalid")
	}
	b := &networkVPNBuilder{vp: vp, ex: ex, vars: vars, data: map[string]string{}, secrets: map[string]string{}}
	var err error
	switch vp.GetType() {
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENVPN:
		err = b.openvpn()
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_STRONGSWAN:
		err = b.strongswan()
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_LIBRESWAN:
		err = b.libreswan()
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENCONNECT:
		err = b.openconnect()
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_L2TP:
		err = b.l2tp()
	}
	if err != nil {
		return nil, err
	}
	if err := netvpn.CheckExtra(vp.GetType(), vp.GetExtra()); err != nil {
		return nil, err
	}
	for k, val := range vp.GetExtra() {
		if _, taken := b.data[k]; taken {
			return nil, fmt.Errorf("the setting %q is set twice", k)
		}
		b.data[k] = val
	}
	out := map[string]dbus.Variant{
		"service-type": v(plugin.Service),
		"data":         v(b.data),
	}
	if len(b.secrets) > 0 {
		out["secrets"] = v(b.secrets)
	}
	return out, nil
}

func (b *networkVPNBuilder) openvpn() error {
	vp := b.vp
	b.data["remote"] = vp.GetGateway()
	if p := vp.GetPort(); p != 0 {
		if p < 1 || p > 65535 {
			return fmt.Errorf("invalid port")
		}
		b.data["port"] = strconv.Itoa(int(p))
	}
	if vp.GetTcp() {
		b.data["proto-tcp"] = "yes"
	}
	// Without these two a client accepts any certificate the CA issued,
	// or any certificate at all.
	if b.ex.CAFile == "" {
		return fmt.Errorf("an OpenVPN connection needs the CA certificate of the gateway")
	}
	b.data["ca"] = b.ex.CAFile
	b.data["remote-cert-tls"] = "server"

	withCert := func() error {
		cert, key, err := b.certFiles()
		if err != nil {
			return err
		}
		b.data["cert"], b.data["key"] = cert, key
		switch src := vp.GetPrivateKeyPasswordSource(); src {
		case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY:
			if vp.GetPrivateKeyPassword() == "" || !networkPrintable(vp.GetPrivateKeyPassword(), 255) {
				return fmt.Errorf("the private key password is missing or invalid")
			}
			b.secrets["cert-pass"] = vp.GetPrivateKeyPassword()
			b.data["cert-pass-flags"] = "0"
		case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_UNSPECIFIED, pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_NONE:
			b.data["cert-pass-flags"] = "4"
		default:
			b.data["cert-pass-flags"] = networkVPNFlags(src)
		}
		return nil
	}
	switch vp.GetAuth() {
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE:
		b.data["connection-type"] = "tls"
		if err := withCert(); err != nil {
			return err
		}
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PASSWORD:
		b.data["connection-type"] = "password"
		if err := b.password("username"); err != nil {
			return err
		}
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE_AND_PASSWORD:
		b.data["connection-type"] = "password-tls"
		if err := withCert(); err != nil {
			return err
		}
		if err := b.password("username"); err != nil {
			return err
		}
	default:
		return fmt.Errorf("OpenVPN signs in with a certificate, a password or both")
	}
	if vp.GetTlsAuthKey() != "" && vp.GetTlsCryptKey() != "" {
		return fmt.Errorf("tls-auth and tls-crypt cannot be used together")
	}
	if vp.GetTlsAuthKey() != "" {
		if b.ex.TLSAuthFile == "" {
			return fmt.Errorf("the tls-auth key was not written")
		}
		b.data["ta"] = b.ex.TLSAuthFile
		switch vp.GetTlsAuthDirection() {
		case 0:
			b.data["ta-dir"] = "0"
		case 1:
			b.data["ta-dir"] = "1"
		case -1:
		default:
			return fmt.Errorf("invalid tls-auth direction")
		}
	}
	if vp.GetTlsCryptKey() != "" {
		if b.ex.TLSCryptFile == "" {
			return fmt.Errorf("the tls-crypt key was not written")
		}
		b.data["tls-crypt"] = b.ex.TLSCryptFile
	}
	if n := vp.GetVerifyX509Name(); n != "" {
		if !networkTokenRE.MatchString(n) {
			return fmt.Errorf("invalid certificate name of the gateway")
		}
		if !strings.Contains(n, ":") {
			n = "name:" + n
		}
		b.data["verify-x509-name"] = n
	}
	for key, val := range map[string]string{
		"data-ciphers": vp.GetDataCiphers(), "auth": vp.GetAuthDigest(), "tls-version-min": vp.GetTlsVersionMin(),
	} {
		if val == "" {
			continue
		}
		if !networkTokenRE.MatchString(val) {
			return fmt.Errorf("invalid value of %s", key)
		}
		b.data[key] = val
	}
	return nil
}

func (b *networkVPNBuilder) strongswan() error {
	vp := b.vp
	b.data["address"] = vp.GetGateway()
	if b.ex.CAFile != "" {
		b.data["certificate"] = b.ex.CAFile
	}
	b.data["virtual"] = "yes"
	switch vp.GetAuth() {
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE:
		cert, key, err := b.certFiles()
		if err != nil {
			return err
		}
		b.data["method"], b.data["cert-source"] = "cert", "file"
		b.data["usercert"], b.data["userkey"] = cert, key
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_EAP, pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PASSWORD:
		b.data["method"] = "eap"
		if err := b.password("user"); err != nil {
			return err
		}
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PSK:
		k, err := b.psk()
		if err != nil {
			return err
		}
		b.data["method"] = "psk"
		b.secrets["password"] = k
		b.data["password-flags"] = "0"
	default:
		return fmt.Errorf("IKEv2 signs in with a certificate, a user name and password, or a pre-shared key")
	}
	if vp.GetIke() != "" || vp.GetEsp() != "" {
		b.data["proposal"] = "yes"
	}
	if err := b.proposals("ike", "esp"); err != nil {
		return err
	}
	if err := b.identity("remote-identity", vp.GetRemoteIdentity()); err != nil {
		return err
	}
	return b.identity("local-identity", vp.GetLocalIdentity())
}

func (b *networkVPNBuilder) libreswan() error {
	vp := b.vp
	b.data["right"] = vp.GetGateway()
	b.data["ikev2"] = "insist"
	switch vp.GetAuth() {
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE:
		// Libreswan keeps certificates in its own database and refers to
		// them by nickname.
		if !networkTokenRE.MatchString(vp.GetClientCert()) || strings.HasPrefix(vp.GetClientCert(), "/") {
			return fmt.Errorf("the Libreswan plugin needs the nickname of a certificate in its database, not a file")
		}
		b.data["leftcert"] = vp.GetClientCert()
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PSK:
		k, err := b.psk()
		if err != nil {
			return err
		}
		b.secrets["pskvalue"] = k
		b.data["pskvalue-flags"] = "0"
	default:
		return fmt.Errorf("a Libreswan connection signs in with a certificate or a pre-shared key")
	}
	if err := b.proposals("ike", "esp"); err != nil {
		return err
	}
	if err := b.identity("rightid", vp.GetRemoteIdentity()); err != nil {
		return err
	}
	return b.identity("leftid", vp.GetLocalIdentity())
}

var networkOpenconnectProtocols = map[pb.NetworkOpenconnectProtocol]string{
	pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_UNSPECIFIED:   "anyconnect",
	pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_ANYCONNECT:    "anyconnect",
	pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_GLOBALPROTECT: "gp",
	pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_PULSE:         "pulse",
	pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_NC:            "nc",
	pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_F5:            "f5",
	pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_FORTINET:      "fortinet",
	pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_ARRAY:         "array",
}

func (b *networkVPNBuilder) openconnect() error {
	vp := b.vp
	proto, ok := networkOpenconnectProtocols[vp.GetProtocol()]
	if !ok {
		return fmt.Errorf("unknown OpenConnect protocol")
	}
	b.data["gateway"] = vp.GetGateway()
	b.data["protocol"] = proto
	if b.ex.CAFile != "" {
		b.data["cacert"] = b.ex.CAFile
	}
	switch vp.GetAuth() {
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE, pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE_AND_PASSWORD:
		cert, key, err := b.certFiles()
		if err != nil {
			return err
		}
		b.data["authtype"] = "cert"
		b.data["usercert"], b.data["userkey"] = cert, key
	case pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PASSWORD, pb.NetworkVpnAuth_NETWORK_VPN_AUTH_UNSPECIFIED:
		b.data["authtype"] = "password"
	default:
		return fmt.Errorf("OpenConnect signs in with a certificate or in the user's session")
	}
	// The session cookie comes out of the sign-in the user does; it is
	// never stored.
	b.data["cookie-flags"], b.data["gateway-flags"], b.data["gwcert-flags"] = "2", "2", "2"
	return nil
}

func (b *networkVPNBuilder) l2tp() error {
	vp := b.vp
	b.data["gateway"] = vp.GetGateway()
	b.data["ipsec-enabled"] = "yes"
	if err := b.password("user"); err != nil {
		return err
	}
	if vp.GetAuth() == pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE {
		cert, key, err := b.certFiles()
		if err != nil {
			return err
		}
		if b.ex.CAFile == "" {
			return fmt.Errorf("L2TP with a machine certificate needs the CA certificate of the gateway")
		}
		b.data["machine-auth-type"] = "tls"
		b.data["machine-ca"], b.data["machine-cert"], b.data["machine-key"] = b.ex.CAFile, cert, key
	} else {
		k, err := b.psk()
		if err != nil {
			return err
		}
		b.data["machine-auth-type"] = "psk"
		b.secrets["ipsec-psk"] = k
		b.data["ipsec-psk-flags"] = "0"
	}
	return b.proposals("ipsec-ike", "ipsec-esp")
}

func buildNetworkMacsec(c *pb.NetworkConnection, ex *networkExtra) (map[string]dbus.Variant, error) {
	v := dbus.MakeVariant
	m := c.GetMacsec()
	if m == nil {
		return nil, fmt.Errorf("the MACsec settings are missing")
	}
	ms := map[string]dbus.Variant{"encrypt": v(m.Encrypt == nil || m.GetEncrypt())}
	switch {
	case ex.ParentUUID != "":
		ms["parent"] = v(ex.ParentUUID)
	case networkIfaceRE.MatchString(m.GetParentInterface()):
		ms["parent"] = v(m.GetParentInterface())
	default:
		return nil, fmt.Errorf("a MACsec connection needs the wired interface or connection it runs on")
	}
	switch m.GetValidation() {
	case pb.NetworkMacsecValidation_NETWORK_MACSEC_VALIDATION_DISABLE:
		ms["validation"] = v(int32(0))
	case pb.NetworkMacsecValidation_NETWORK_MACSEC_VALIDATION_CHECK:
		ms["validation"] = v(int32(1))
	default:
		ms["validation"] = v(int32(2))
	}
	port := m.GetPort()
	if port == 0 {
		port = 1
	}
	if port < 1 || port > 65534 {
		return nil, fmt.Errorf("invalid MACsec port")
	}
	ms["port"] = v(port)
	switch m.GetMode() {
	case pb.NetworkMacsecMode_NETWORK_MACSEC_MODE_PSK:
		if c.GetIeee8021X() != nil {
			return nil, fmt.Errorf("MACsec with a shared key has no 802.1X settings")
		}
		cak, ckn := m.GetCak(), m.GetCkn()
		if (len(cak) != 32 && len(cak) != 64) || !networkHexRE.MatchString(cak) {
			return nil, fmt.Errorf("the MACsec key (CAK) must be 32 or 64 hexadecimal digits")
		}
		if len(ckn) < 2 || len(ckn) > 64 || len(ckn)%2 != 0 || !networkHexRE.MatchString(ckn) {
			return nil, fmt.Errorf("the MACsec key name (CKN) must be 2 to 64 hexadecimal digits")
		}
		if _, err := hex.DecodeString(cak); err != nil {
			return nil, fmt.Errorf("invalid MACsec key")
		}
		ms["mode"] = v(int32(0))
		ms["mka-cak"] = v(strings.ToLower(cak))
		ms["mka-cak-flags"] = v(uint32(0))
		ms["mka-ckn"] = v(strings.ToLower(ckn))
	case pb.NetworkMacsecMode_NETWORK_MACSEC_MODE_EAP:
		if c.GetIeee8021X() == nil {
			return nil, fmt.Errorf("MACsec with 802.1X needs the 802.1X settings")
		}
		ms["mode"] = v(int32(1))
	default:
		return nil, fmt.Errorf("unknown MACsec mode")
	}
	return ms, nil
}

// networkAddServerRules keeps the way to the Bor server outside a
// WireGuard tunnel that takes every route, unless the policy says the
// server is reached through it.
func networkAddServerRules(c *pb.NetworkConnection, s nm.Settings, ex *networkExtra) {
	if c.GetKind() != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD ||
		c.GetServerReach() == pb.NetworkServerReach_NETWORK_SERVER_REACH_THROUGH {
		return
	}
	full4, full6 := networkFullTunnel(c.GetWireguard())
	var rules4, rules6 []map[string]dbus.Variant
	ips := append([]string(nil), ex.ServerIPs...)
	sort.Strings(ips)
	for _, raw := range ips {
		ip := net.ParseIP(raw)
		if ip == nil {
			continue
		}
		rule := map[string]dbus.Variant{
			"priority": dbus.MakeVariant(uint32(networkServerRulePriority)),
			"to":       dbus.MakeVariant(ip.String()),
			"table":    dbus.MakeVariant(uint32(254)),
		}
		if ip.To4() != nil {
			if full4 {
				rule["family"], rule["to-len"] = dbus.MakeVariant(int32(2)), dbus.MakeVariant(uint8(32))
				rules4 = append(rules4, rule)
			}
		} else if full6 {
			rule["family"], rule["to-len"] = dbus.MakeVariant(int32(10)), dbus.MakeVariant(uint8(128))
			rules6 = append(rules6, rule)
		}
	}
	if len(rules4) > 0 && s["ipv4"] != nil {
		s["ipv4"]["routing-rules"] = dbus.MakeVariant(rules4)
	}
	if len(rules6) > 0 && s["ipv6"] != nil {
		s["ipv6"]["routing-rules"] = dbus.MakeVariant(rules6)
	}
}

// NetworkVPNPlugins lists the names of the installed NetworkManager VPN
// plugins.
func NetworkVPNPlugins(dirs []string) []string {
	seen := map[string]bool{}
	for _, dir := range dirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*.name"))
		for _, f := range files {
			data, err := os.ReadFile(f) //nolint:gosec // plugin descriptions in fixed system directories
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(data), "\n") {
				if name, ok := strings.CutPrefix(strings.TrimSpace(line), "name="); ok && name != "" {
					seen[name] = true
					break
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
