// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const (
	testWGPrivate = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="
	testWGPeer    = "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI="
)

const (
	okStatus  = pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
	errStatus = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
)

func wgConnection(allowed ...string) *pb.NetworkConnection {
	return &pb.NetworkConnection{
		Name: "Office VPN", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD,
		Wireguard: &pb.NetworkWireguard{
			AddressPoolV4: "10.90.0.0/24",
			Peers:         []*pb.NetworkWireguardPeer{{PublicKey: testWGPeer, Endpoint: "vpn.example.org:51820", AllowedIps: allowed, PersistentKeepalive: 25}},
		},
	}
}

func openvpnConnection() *pb.NetworkConnection {
	return &pb.NetworkConnection{
		Name: "OpenVPN", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN,
		Vpn: &pb.NetworkVpn{
			Type: pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENVPN, Gateway: "vpn.example.org", Port: 1194,
			Auth: pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE, CaNames: []string{"radius"}, DeviceCertificate: "machine",
			DataCiphers: "AES-256-GCM", VerifyX509Name: "vpn.example.org", TlsAuthDirection: -1,
			TlsCryptKey: "-----BEGIN OpenVPN Static key V1-----\nabcd\n-----END OpenVPN Static key V1-----\n",
			Extra:       map[string]string{"mssfix": "1300"},
		},
	}
}

func vpnData(t *testing.T, s map[string]map[string]dbus.Variant) (data, secrets map[string]string) {
	t.Helper()
	data, _ = s["vpn"]["data"].Value().(map[string]string)
	if sec, ok := s["vpn"]["secrets"]; ok {
		secrets, _ = sec.Value().(map[string]string)
	}
	if data == nil {
		t.Fatalf("no vpn data in %v", s["vpn"])
	}
	return data, secrets
}

func TestBuildNetworkWireguard(t *testing.T) {
	ex := &networkExtra{WGPrivateKey: testWGPrivate, WGAddresses: []string{"10.90.0.7/24"}, ServerIPs: []string{"192.0.2.10", "2001:db8::10"}}
	s, err := buildNetworkSettings(wgConnection("0.0.0.0/0", "::/0"), "uuid-1", ex, nil)
	if err != nil {
		t.Fatal(err)
	}
	if typ, _ := s["connection"]["type"].Value().(string); typ != "wireguard" {
		t.Fatalf("type = %q", typ)
	}
	if name, _ := s["connection"]["interface-name"].Value().(string); !strings.HasPrefix(name, "wg") || len(name) > 15 {
		t.Errorf("interface name = %q", name)
	}
	if key, _ := s["wireguard"]["private-key"].Value().(string); key != testWGPrivate {
		t.Error("the private key is not in the profile")
	}
	peers, _ := s["wireguard"]["peers"].Value().([]map[string]dbus.Variant)
	if len(peers) != 1 || peers[0]["endpoint"].Value() != "vpn.example.org:51820" || peers[0]["persistent-keepalive"].Value() != uint32(25) {
		t.Fatalf("peers = %v", peers)
	}
	addrs, _ := s["ipv4"]["address-data"].Value().([]map[string]dbus.Variant)
	if len(addrs) != 1 || addrs[0]["address"].Value() != "10.90.0.7" || addrs[0]["prefix"].Value() != uint32(24) {
		t.Fatalf("addresses = %v", s["ipv4"])
	}
	// A tunnel that takes every route leaves the way to the Bor server
	// outside.
	rules, _ := s["ipv4"]["routing-rules"].Value().([]map[string]dbus.Variant)
	if len(rules) != 1 || rules[0]["to"].Value() != "192.0.2.10" || rules[0]["table"].Value() != uint32(254) {
		t.Fatalf("routing rules = %v", s["ipv4"]["routing-rules"])
	}

	// A split tunnel needs no rule, and neither does a tunnel the
	// server is reached through.
	s, err = buildNetworkSettings(wgConnection("10.0.0.0/8"), "uuid-1", ex, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s["ipv4"]["routing-rules"]; ok {
		t.Error("a split tunnel got a routing rule")
	}
	through := wgConnection("0.0.0.0/0")
	through.ServerReach = pb.NetworkServerReach_NETWORK_SERVER_REACH_THROUGH
	if s, err = buildNetworkSettings(through, "uuid-1", ex, nil); err != nil {
		t.Fatal(err)
	} else if _, ok := s["ipv4"]["routing-rules"]; ok {
		t.Error("a tunnel the server is reached through got a routing rule")
	}

	if _, err = buildNetworkSettings(wgConnection("10.0.0.0/8"), "uuid-1", &networkExtra{}, nil); err == nil {
		t.Error("a profile without a private key was built")
	}
}

func TestBuildNetworkVPN(t *testing.T) {
	ex := &networkExtra{CAFile: "/etc/bor/network/ca.pem", CertFile: "/etc/bor/network/cert-machine.pem", KeyFile: "/etc/bor/network/cert-machine.key", TLSCryptFile: "/etc/bor/network/tc.key"}
	vars := map[string]string{"hostname": "pc1", "fqdn": "pc1.example.org"}

	s, err := buildNetworkSettings(openvpnConnection(), "uuid-1", ex, vars)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := s["vpn"]["service-type"].Value().(string); st != "org.freedesktop.NetworkManager.openvpn" {
		t.Fatalf("service type = %q", st)
	}
	data, secrets := vpnData(t, s)
	for k, want := range map[string]string{
		"remote": "vpn.example.org", "port": "1194", "connection-type": "tls", "ca": ex.CAFile, "cert": ex.CertFile,
		"key": ex.KeyFile, "remote-cert-tls": "server", "verify-x509-name": "name:vpn.example.org",
		"data-ciphers": "AES-256-GCM", "tls-crypt": ex.TLSCryptFile, "mssfix": "1300", "cert-pass-flags": "4",
	} {
		if data[k] != want {
			t.Errorf("openvpn %s = %q, want %q", k, data[k], want)
		}
	}
	if len(secrets) != 0 {
		t.Errorf("unexpected secrets: %v", secrets)
	}

	// Settings that run a program on the node are refused, also when a
	// policy reaches the agent without the server's validation.
	hook := openvpnConnection()
	hook.Vpn.Extra = map[string]string{"up": "/tmp/x"}
	if _, err = buildNetworkSettings(hook, "uuid-1", ex, vars); err == nil {
		t.Error("a script hook was accepted")
	}
	noCA := openvpnConnection()
	if _, err = buildNetworkSettings(noCA, "uuid-1", &networkExtra{CertFile: ex.CertFile, KeyFile: ex.KeyFile}, vars); err == nil {
		t.Error("an OpenVPN profile without a CA certificate was built")
	}

	ike := &pb.NetworkConnection{
		Name: "IKEv2", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN,
		Vpn: &pb.NetworkVpn{
			Type: pb.NetworkVpnType_NETWORK_VPN_TYPE_STRONGSWAN, Gateway: "ike.example.org",
			Auth: pb.NetworkVpnAuth_NETWORK_VPN_AUTH_EAP, Username: "${hostname}",
			PasswordSource: pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY, Password: "s3cret",
			Ike: "aes256gcm16-prfsha384-ecp384",
		},
	}
	if s, err = buildNetworkSettings(ike, "uuid-2", ex, vars); err != nil {
		t.Fatal(err)
	}
	data, secrets = vpnData(t, s)
	if data["address"] != "ike.example.org" || data["method"] != "eap" || data["user"] != "pc1" ||
		data["ike"] != "aes256gcm16-prfsha384-ecp384" || data["proposal"] != "yes" || data["certificate"] != ex.CAFile {
		t.Errorf("strongswan data = %v", data)
	}
	if secrets["password"] != "s3cret" || data["password-flags"] != "0" {
		t.Errorf("strongswan secrets = %v flags %q", secrets, data["password-flags"])
	}

	l2tp := &pb.NetworkConnection{
		Name: "L2TP", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN,
		Vpn: &pb.NetworkVpn{
			Type: pb.NetworkVpnType_NETWORK_VPN_TYPE_L2TP, Gateway: "l2tp.example.org", Auth: pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PSK,
			Username: "alice", Psk: "shared",
		},
	}
	if s, err = buildNetworkSettings(l2tp, "uuid-3", ex, vars); err != nil {
		t.Fatal(err)
	}
	data, secrets = vpnData(t, s)
	if data["gateway"] != "l2tp.example.org" || data["ipsec-enabled"] != "yes" || secrets["ipsec-psk"] != "shared" || data["password-flags"] != "1" {
		t.Errorf("l2tp data = %v secrets = %v", data, secrets)
	}

	oc := &pb.NetworkConnection{
		Name: "AnyConnect", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN,
		Vpn: &pb.NetworkVpn{
			Type: pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENCONNECT, Gateway: "asa.example.org",
			Protocol: pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_GLOBALPROTECT,
		},
	}
	if s, err = buildNetworkSettings(oc, "uuid-4", ex, vars); err != nil {
		t.Fatal(err)
	}
	if data, _ = vpnData(t, s); data["protocol"] != "gp" || data["authtype"] != "password" || data["cookie-flags"] != "2" {
		t.Errorf("openconnect data = %v", data)
	}
}

func TestBuildNetworkMacsec(t *testing.T) {
	c := &pb.NetworkConnection{
		Name: "MACsec", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_MACSEC,
		Macsec: &pb.NetworkMacsec{
			Mode: pb.NetworkMacsecMode_NETWORK_MACSEC_MODE_PSK, ParentInterface: "enp1s0",
			Cak: strings.Repeat("AB", 16), Ckn: strings.Repeat("cd", 16),
		},
	}
	s, err := buildNetworkSettings(c, "uuid-1", &networkExtra{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ms := s["macsec"]
	if ms["parent"].Value() != "enp1s0" || ms["mode"].Value() != int32(0) || ms["mka-cak"].Value() != strings.Repeat("ab", 16) ||
		ms["encrypt"].Value() != true || ms["validation"].Value() != int32(2) {
		t.Fatalf("macsec = %v", ms)
	}
	if typ, _ := s["connection"]["type"].Value().(string); typ != "macsec" {
		t.Errorf("type = %q", typ)
	}
	c.Macsec.Cak = "abcd"
	if _, err = buildNetworkSettings(c, "uuid-1", &networkExtra{}, nil); err == nil {
		t.Error("a short key was accepted")
	}
}

// testIssuer signs certificate requests like the Bor server does.
type testIssuer struct {
	t      *testing.T
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	calls  int
	fail   error
	serial int64
	// validity is the lifetime of what it issues.
	validity time.Duration
	now      func() time.Time
}

func newTestIssuer(t *testing.T, now func() time.Time) *testIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Bor CA"},
		NotBefore: now().Add(-time.Hour), NotAfter: now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testIssuer{t: t, cert: cert, key: key, validity: 90 * 24 * time.Hour, now: now}
}

func (i *testIssuer) issue(_ context.Context, _, _ string, csrPEM []byte) (certPEM, chainPEM []byte, err error) {
	i.calls++
	if i.fail != nil {
		return nil, nil, i.fail
	}
	block, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	i.serial++
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(100 + i.serial), Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: i.now(), NotAfter: i.now().Add(i.validity), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, i.cert, csr.PublicKey, i.key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.cert.Raw}), nil
}

func eapTLSWired() *pb.NetworkConnection {
	return &pb.NetworkConnection{
		Name: "Wired", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_ETHERNET,
		Ieee8021X: &pb.Network8021X{
			Eap: pb.NetworkEapMethod_NETWORK_EAP_METHOD_TLS, Identity: "host/${fqdn}", CaNames: []string{"radius"},
			DomainSuffixMatch: "radius.example.org", DeviceCertificate: "machine",
		},
	}
}

func TestSyncNetworkDeviceCertificate(t *testing.T) {
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	deps.Now = func() time.Time { return now }
	issuer := newTestIssuer(t, deps.Now)
	deps.IssueCertificate = issuer.issue
	pol := &pb.NetworkPolicy{
		TrustAnchors:       []*pb.NetworkTrustAnchor{{Name: "radius", Pem: testCAPEM(t)}},
		DeviceCertificates: []*pb.NetworkDeviceCertificate{{Name: "machine", Issuer: pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_BOR, DnsNames: []string{"${hostname}.vpn.example.org"}}},
		Connections:        []*pb.NetworkConnection{eapTLSWired()},
	}
	entries := []NetworkEntry{{ID: "p1", Priority: 10, Policy: pol}}

	res := SyncNetwork(context.Background(), deps, entries)
	if got := res.Policies["p1"]; got.Status != okStatus {
		t.Fatalf("status = %v: %s %v", got.Status, got.Message, got.Items)
	}
	certPath, keyPath := filepath.Join(deps.Dir, "cert-machine.pem"), filepath.Join(deps.Dir, "cert-machine.key")
	raw, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(raw)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "pc1.example.org" || len(cert.DNSNames) != 1 || cert.DNSNames[0] != "pc1.vpn.example.org" {
		t.Errorf("names = %q %v", cert.Subject.CommonName, cert.DNSNames)
	}
	if !strings.Contains(string(rest), "BEGIN CERTIFICATE") {
		t.Error("the CA certificate is not in the file")
	}
	if info, serr := os.Stat(keyPath); serr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", info, serr)
	}
	var x map[string]dbus.Variant
	for _, s := range f.profiles {
		x = s["802-1x"]
	}
	if got, _ := x["client-cert"].Value().([]byte); !strings.Contains(string(got), certPath) {
		t.Errorf("client-cert = %q", got)
	}
	if got, _ := x["private-key"].Value().([]byte); !strings.Contains(string(got), keyPath) {
		t.Errorf("private-key = %q", got)
	}
	found := false
	for _, p := range NetworkManagedPaths(deps) {
		found = found || p == keyPath
	}
	if !found {
		t.Error("the key file is not watched")
	}

	// Nothing is requested again while the certificate is fresh.
	if res = SyncNetwork(context.Background(), deps, entries); res.Changed || issuer.calls != 1 {
		t.Fatalf("second run: changed=%v calls=%d", res.Changed, issuer.calls)
	}

	// A certificate that was overwritten on the node is replaced, and
	// so is one whose key was swapped.
	if err = os.WriteFile(certPath, []byte("tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res = SyncNetwork(context.Background(), deps, entries); issuer.calls != 2 || res.Policies["p1"].Status != okStatus {
		t.Fatalf("overwritten certificate: calls=%d status=%v", issuer.calls, res.Policies["p1"].Status)
	}
	if raw, err = os.ReadFile(certPath); err != nil || !strings.Contains(string(raw), "BEGIN CERTIFICATE") {
		t.Fatalf("the certificate was not replaced: %v", err)
	}
	if err = os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if res = SyncNetwork(context.Background(), deps, entries); issuer.calls != 3 || !fileExists(keyPath) {
		t.Fatalf("removed key: calls=%d", issuer.calls)
	}

	// After two thirds of the lifetime the certificate is renewed with
	// a new key.
	oldKey, _ := os.ReadFile(keyPath)
	now = now.Add(61 * 24 * time.Hour)
	if res = SyncNetwork(context.Background(), deps, entries); issuer.calls != 4 || res.Policies["p1"].Status != okStatus {
		t.Fatalf("renewal: calls=%d status=%v", issuer.calls, res.Policies["p1"].Status)
	}
	if newKey, _ := os.ReadFile(keyPath); bytes.Equal(newKey, oldKey) {
		t.Error("the renewal kept the old key")
	}

	// A failed renewal keeps the certificate that still works.
	issuer.fail = errors.New("the server is away")
	now = now.Add(61 * 24 * time.Hour)
	res = SyncNetwork(context.Background(), deps, entries)
	if got := res.Policies["p1"]; got.Status == errStatus || !fileExists(certPath) {
		t.Fatalf("failed renewal: %v %s", got.Status, got.Message)
	}

	// Without the policy the certificate and its key are removed.
	issuer.fail = nil
	SyncNetwork(context.Background(), deps, nil)
	if fileExists(certPath) || fileExists(keyPath) {
		t.Error("the certificate stayed after the policy was unbound")
	}
}

func TestSyncNetworkCertificateUnavailable(t *testing.T) {
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	deps.IssueCertificate = func(context.Context, string, string, []byte) ([]byte, []byte, error) {
		return nil, nil, errors.New("refused")
	}
	pol := &pb.NetworkPolicy{
		TrustAnchors:       []*pb.NetworkTrustAnchor{{Name: "radius", Pem: testCAPEM(t)}},
		DeviceCertificates: []*pb.NetworkDeviceCertificate{{Name: "machine", Issuer: pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_BOR}},
		Connections:        []*pb.NetworkConnection{eapTLSWired()},
	}
	res := SyncNetwork(context.Background(), deps, []NetworkEntry{{ID: "p1", Priority: 10, Policy: pol}})
	if got := res.Policies["p1"]; got.Status != errStatus || len(f.profiles) != 0 {
		t.Fatalf("status = %v, %d profiles", got.Status, len(f.profiles))
	}
}

func TestSyncNetworkWireguard(t *testing.T) {
	f := newFakeNM(t)
	f.autoActivate = true
	deps := testNetworkDeps(t, f)
	registered := 0
	var gotKey string
	deps.RegisterPeer = func(_ context.Context, policyID, connection, publicKey string) ([]string, error) {
		registered++
		gotKey = publicKey
		if policyID != "p1" || connection != "Office VPN" {
			t.Errorf("registered %q %q", policyID, connection)
		}
		return []string{"10.90.0.7/24"}, nil
	}
	confirmed := 0
	deps.Confirm = func(context.Context) error { confirmed++; return nil }
	entries := []NetworkEntry{{ID: "p1", Priority: 10, Policy: &pb.NetworkPolicy{Connections: []*pb.NetworkConnection{wgConnection("10.0.0.0/8")}}}}

	res := SyncNetwork(context.Background(), deps, entries)
	if got := res.Policies["p1"]; got.Status != okStatus {
		t.Fatalf("status = %v: %s %v", got.Status, got.Message, got.Items)
	}
	// A profile that comes up by itself is added under a checkpoint.
	if got := strings.Join(f.calls, ","); got != "checkpoint,add,destroy" || confirmed != 1 {
		t.Fatalf("calls = %s, confirmed %d", got, confirmed)
	}
	uuid := NetworkUUID("node-1", "Office VPN")
	keyPath := filepath.Join(deps.Dir, "wg-"+uuid+".key")
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", info, err)
	}
	var wg, ip4 map[string]dbus.Variant
	for _, s := range f.profiles {
		wg, ip4 = s["wireguard"], s["ipv4"]
	}
	priv, _ := wg["private-key"].Value().(string)
	if !networkWireguardKeyValid(priv) || priv == gotKey || !networkWireguardKeyValid(gotKey) {
		t.Fatalf("private %q public %q", priv, gotKey)
	}
	if addrs, _ := ip4["address-data"].Value().([]map[string]dbus.Variant); len(addrs) != 1 || addrs[0]["address"].Value() != "10.90.0.7" {
		t.Fatalf("addresses = %v", ip4)
	}

	// The key and the registration are kept.
	f.calls = nil
	if res = SyncNetwork(context.Background(), deps, entries); res.Changed || registered != 1 || len(f.calls) != 0 {
		t.Fatalf("second run: changed=%v registered=%d calls=%v", res.Changed, registered, f.calls)
	}
	if inv := NetworkInventoryOf(deps); len(inv.GetWireguard()) != 1 || inv.GetWireguard()[0].GetPublicKey() != gotKey {
		t.Errorf("inventory = %v", inv.GetWireguard())
	}

	SyncNetwork(context.Background(), deps, nil)
	if fileExists(keyPath) || len(f.profiles) != 0 {
		t.Error("the key or the profile stayed after the policy was unbound")
	}
}

func TestSyncNetworkWireguardRollback(t *testing.T) {
	f := newFakeNM(t)
	f.autoActivate = true
	deps := testNetworkDeps(t, f)
	deps.RegisterPeer = func(context.Context, string, string, string) ([]string, error) { return []string{"10.90.0.7/24"}, nil }
	deps.Confirm = func(context.Context) error { return errors.New("unreachable") }
	entries := []NetworkEntry{{ID: "p1", Priority: 10, Policy: &pb.NetworkPolicy{Connections: []*pb.NetworkConnection{wgConnection("0.0.0.0/0")}}}}

	res := SyncNetwork(context.Background(), deps, entries)
	if got := res.Policies["p1"]; got.Status != errStatus || !strings.Contains(got.Message+itemText(got.Items), "could not be reached") {
		t.Fatalf("status = %v: %s %s", got.Status, got.Message, itemText(got.Items))
	}
	if got := strings.Join(f.calls, ","); got != "checkpoint,add,rollback" || len(f.profiles) != 0 {
		t.Fatalf("calls = %s, %d profiles", got, len(f.profiles))
	}
	// The same settings are not tried again and again.
	f.calls = nil
	SyncNetwork(context.Background(), deps, entries)
	if len(f.calls) != 0 {
		t.Fatalf("the failed profile was tried again: %v", f.calls)
	}
}

func itemText(items []*pb.ComplianceItemResult) string {
	var b strings.Builder
	for _, it := range items {
		b.WriteString(" " + it.GetMessage())
	}
	return b.String()
}

func TestSyncNetworkPluginVPN(t *testing.T) {
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	issuer := newTestIssuer(t, deps.Now)
	deps.IssueCertificate = issuer.issue
	office := pskWifi("Office", "Office", "correct horse")
	vpn := openvpnConnection()
	vpn.AlwaysOnWith = []string{"Office"}
	pol := &pb.NetworkPolicy{
		TrustAnchors:       []*pb.NetworkTrustAnchor{{Name: "radius", Pem: testCAPEM(t)}},
		DeviceCertificates: []*pb.NetworkDeviceCertificate{{Name: "machine", Issuer: pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_BOR}},
		Connections:        []*pb.NetworkConnection{office, vpn},
	}
	entries := []NetworkEntry{{ID: "p1", Priority: 10, Policy: pol}}

	// Without the plugin the VPN profile is not created and the policy
	// names the package.
	res := SyncNetwork(context.Background(), deps, entries)
	if got := res.Policies["p1"]; got.Status != errStatus || !strings.Contains(itemText(got.Items), "NetworkManager-openvpn") {
		t.Fatalf("status = %v: %s", got.Status, itemText(got.Items))
	}

	plugins := t.TempDir()
	if err := os.WriteFile(filepath.Join(plugins, "nm-openvpn-service.name"), []byte("[VPN Connection]\nname=openvpn\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deps.PluginDirs = []string{plugins}
	res = SyncNetwork(context.Background(), deps, entries)
	if got := res.Policies["p1"]; got.Status != okStatus {
		t.Fatalf("status = %v: %s %s", got.Status, got.Message, itemText(got.Items))
	}
	vpnUUID := NetworkUUID("node-1", "OpenVPN")
	tcPath := filepath.Join(deps.Dir, "tc-"+vpnUUID+".key")
	if info, err := os.Stat(tcPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("tls-crypt key: %v %v", info, err)
	}
	for _, s := range f.profiles {
		switch id, _ := s["connection"]["id"].Value().(string); id {
		case "Office":
			if sec, _ := s["connection"]["secondaries"].Value().([]string); len(sec) != 1 || sec[0] != vpnUUID {
				t.Errorf("secondaries = %v", s["connection"]["secondaries"])
			}
		case "OpenVPN":
			if data, _ := vpnData(t, s); data["tls-crypt"] != tcPath {
				t.Errorf("tls-crypt = %q", data["tls-crypt"])
			}
		}
	}
	if inv := NetworkInventoryOf(deps); len(inv.GetVpnPlugins()) != 1 || len(inv.GetCertificates()) != 1 {
		t.Errorf("inventory plugins %v certificates %v", inv.GetVpnPlugins(), inv.GetCertificates())
	}
}

func TestSyncNetworkHold(t *testing.T) {
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	pol := &pb.NetworkPolicy{Connections: []*pb.NetworkConnection{pskWifi("Office", "Office", "correct horse")}}
	entries := []NetworkEntry{{ID: "p1", Priority: 10, Policy: pol}}
	SyncNetwork(context.Background(), deps, entries)
	f.calls = nil

	// A held policy changes nothing, whatever it says, and what is in
	// place stays.
	pol.Hold = true
	pol.Connections = []*pb.NetworkConnection{pskWifi("Lab", "Lab", "other passphrase")}
	res := SyncNetwork(context.Background(), deps, entries)
	if len(f.calls) != 0 || len(f.profiles) != 1 {
		t.Fatalf("calls = %v, %d profiles", f.calls, len(f.profiles))
	}
	if got := res.Policies["p1"]; got.Status == errStatus || !strings.Contains(got.Message+itemText(got.Items), "tried on other nodes first") {
		t.Fatalf("status = %v: %s %s", got.Status, got.Message, itemText(got.Items))
	}

	pol.Hold = false
	SyncNetwork(context.Background(), deps, entries)
	if id, _ := onlyProfile(t, f)["connection"]["id"].Value().(string); id != "Lab" {
		t.Fatalf("after the release the profile is %q", id)
	}
}

func onlyProfile(t *testing.T, f *fakeNM) map[string]map[string]dbus.Variant {
	t.Helper()
	if len(f.profiles) != 1 {
		t.Fatalf("%d profiles", len(f.profiles))
	}
	for _, s := range f.profiles {
		return s
	}
	return nil
}

func TestSyncNetworkKeepAfterRemoval(t *testing.T) {
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	deps.Now = func() time.Time { return now }
	old := pskWifi("Old", "Old", "correct horse")
	old.KeepAfterRemovalDays = 7
	SyncNetwork(context.Background(), deps, []NetworkEntry{{ID: "p1", Priority: 10, Policy: &pb.NetworkPolicy{Connections: []*pb.NetworkConnection{old}}}})

	next := []NetworkEntry{{ID: "p1", Priority: 10, Policy: &pb.NetworkPolicy{Connections: []*pb.NetworkConnection{pskWifi("New", "New", "another passphrase")}}}}
	SyncNetwork(context.Background(), deps, next)
	if len(f.profiles) != 2 {
		t.Fatalf("%d profiles right after the change, want the old one kept", len(f.profiles))
	}
	now = now.Add(6 * 24 * time.Hour)
	SyncNetwork(context.Background(), deps, next)
	if len(f.profiles) != 2 {
		t.Fatalf("%d profiles after 6 days", len(f.profiles))
	}
	now = now.Add(2 * 24 * time.Hour)
	SyncNetwork(context.Background(), deps, next)
	if id, _ := onlyProfile(t, f)["connection"]["id"].Value().(string); id != "New" {
		t.Fatalf("after 8 days the profile is %q", id)
	}
}

func TestSyncNetworkFallback(t *testing.T) {
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	deps.Now = func() time.Time { return now }
	rescue := pskWifi("Rescue", "Rescue", "rescue passphrase")
	rescue.Fallback, rescue.FallbackAfterMinutes = true, 15
	entries := []NetworkEntry{{ID: "p1", Priority: 10, Policy: &pb.NetworkPolicy{
		Connections: []*pb.NetworkConnection{pskWifi("Office", "Office", "correct horse"), rescue},
	}}}

	res := SyncNetwork(context.Background(), deps, entries)
	if !res.Fallback {
		t.Fatal("the result does not say a fallback exists")
	}
	for _, s := range f.profiles {
		if id, _ := s["connection"]["id"].Value().(string); id == "Rescue" {
			if auto, ok := s["connection"]["autoconnect"].Value().(bool); !ok || auto {
				t.Errorf("the fallback profile connects by itself: %v", s["connection"]["autoconnect"])
			}
		}
	}
	activations := func() int {
		n := 0
		for _, c := range f.calls {
			if c == "activate" {
				n++
			}
		}
		return n
	}

	// While the office network is connected nothing happens.
	f.activate("Office", true)
	now = now.Add(time.Hour)
	SyncNetwork(context.Background(), deps, entries)
	if activations() != 0 {
		t.Fatal("the fallback came up while the node was connected")
	}
	// Disconnected for less than the delay: still nothing.
	f.active = nil
	now = now.Add(10 * time.Minute)
	SyncNetwork(context.Background(), deps, entries)
	if activations() != 0 {
		t.Fatal("the fallback came up too early")
	}
	now = now.Add(10 * time.Minute)
	SyncNetwork(context.Background(), deps, entries)
	if activations() != 1 {
		t.Fatalf("the fallback was brought up %d times", activations())
	}
}
