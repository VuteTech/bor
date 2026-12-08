// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

func networkTestCert(t *testing.T, isCA bool, notAfter time.Time, rsaBits int) string {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter,
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	var der []byte
	var err error
	if rsaBits > 0 {
		key, kerr := rsa.GenerateKey(rand.Reader, rsaBits)
		if kerr != nil {
			t.Fatal(kerr)
		}
		der, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	} else {
		key, kerr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kerr != nil {
			t.Fatal(kerr)
		}
		der, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func validPeap() *pb.NetworkConnection {
	return &pb.NetworkConnection{
		Name: "Corp", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI,
		Wifi: &pb.NetworkWifi{Ssid: "Corp", Security: pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_EAP},
		Ieee8021X: &pb.Network8021X{
			Eap: pb.NetworkEapMethod_NETWORK_EAP_METHOD_PEAP, Phase2Auth: pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_MSCHAPV2,
			Identity: "host/${fqdn}", CaNames: []string{"radius"},
			PasswordSource: pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED,
		},
	}
}

func validTLS() *pb.NetworkConnection {
	return &pb.NetworkConnection{
		Name: "Wired", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_ETHERNET,
		Ieee8021X: &pb.Network8021X{
			Eap: pb.NetworkEapMethod_NETWORK_EAP_METHOD_TLS, Identity: "pc", SystemCaCerts: true,
			DomainSuffixMatch: "radius.example.org", ClientCert: "/etc/pki/host.crt", PrivateKey: "/etc/pki/host.key",
			PrivateKeyPasswordSource: pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_NONE,
		},
	}
}

func TestValidateNetworkPolicy(t *testing.T) {
	ca := networkTestCert(t, true, time.Now().Add(24*time.Hour), 0)
	yes := true
	// build returns a valid policy changed by mutate.
	build := func(mutate func(p *pb.NetworkPolicy)) *pb.NetworkPolicy {
		p := &pb.NetworkPolicy{
			Connections: []*pb.NetworkConnection{
				validPeap(), validTLS(),
				{Name: "Guest", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI,
					Wifi: &pb.NetworkWifi{Ssid: "Guest", Security: pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_SAE, Psk: "correct horse"}},
			},
			TrustAnchors: []*pb.NetworkTrustAnchor{{Name: "radius", Pem: ca}},
		}
		if mutate != nil {
			mutate(p)
		}
		return p
	}
	tests := []struct {
		name    string
		policy  *pb.NetworkPolicy
		wantErr string
	}{
		{"valid", build(nil), ""},
		{"only daemon settings", &pb.NetworkPolicy{Daemon: &pb.NetworkDaemonSettings{NoAutoDefault: &yes}}, ""},
		{"only a rule for other profiles", &pb.NetworkPolicy{UnmanagedProfiles: &pb.NetworkUnmanagedProfiles{
			Action: pb.NetworkUnmanagedAction_NETWORK_UNMANAGED_ACTION_REPORT}}, ""},
		{"empty", &pb.NetworkPolicy{}, "is empty"},
		{"only trust anchors", &pb.NetworkPolicy{TrustAnchors: []*pb.NetworkTrustAnchor{{Name: "radius", Pem: ca}}}, "needs a connection"},
		{"duplicate name, different case", build(func(p *pb.NetworkPolicy) { p.Connections[2].Name = "corp" }), "used twice"},
		{"name with a path", build(func(p *pb.NetworkPolicy) { p.Connections[0].Name = "../x" }), "connection name"},
		{"no kind", build(func(p *pb.NetworkPolicy) { p.Connections[0].Kind = 0 }), "kind of connection"},
		{"empty ssid", build(func(p *pb.NetworkPolicy) { p.Connections[2].Wifi.Ssid = "" }), "SSID"},
		{"long ssid", build(func(p *pb.NetworkPolicy) { p.Connections[2].Wifi.Ssid = strings.Repeat("x", 33) }), "SSID"},
		{"short passphrase", build(func(p *pb.NetworkPolicy) { p.Connections[2].Wifi.Psk = "short" }), "8 to 63"},
		{"missing passphrase", build(func(p *pb.NetworkPolicy) { p.Connections[2].Wifi.Psk = "" }), "passphrase"},
		{"sealed passphrase", build(func(p *pb.NetworkPolicy) { p.Connections[2].Wifi.Psk = "bor-sealed:v1:a.b.c" }), ""},
		{"passphrase on open network", build(func(p *pb.NetworkPolicy) {
			p.Connections[2].Wifi.Security = pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_OPEN
		}), "no passphrase"},
		{"enterprise wifi without 802.1X", build(func(p *pb.NetworkPolicy) { p.Connections[0].Ieee8021X = nil }), "needs 802.1X"},
		{"802.1X on personal wifi", build(func(p *pb.NetworkPolicy) { p.Connections[2].Ieee8021X = validPeap().Ieee8021X }), "only used with enterprise"},
		{"no server validation", build(func(p *pb.NetworkPolicy) { p.Connections[0].Ieee8021X.CaNames = nil }), "must be validated"},
		{"system CAs without a domain", build(func(p *pb.NetworkPolicy) { p.Connections[1].Ieee8021X.DomainSuffixMatch = "" }), "domain"},
		{"unknown CA name", build(func(p *pb.NetworkPolicy) { p.Connections[0].Ieee8021X.CaNames = []string{"other"} }), "not defined"},
		{"missing identity", build(func(p *pb.NetworkPolicy) { p.Connections[0].Ieee8021X.Identity = "" }), "identity"},
		{"unknown placeholder", build(func(p *pb.NetworkPolicy) { p.Connections[0].Ieee8021X.Identity = "${user}" }), "placeholder"},
		{"identity with a newline", build(func(p *pb.NetworkPolicy) { p.Connections[0].Ieee8021X.Identity = "a\nb" }), "not allowed"},
		{"windows style identity", build(func(p *pb.NetworkPolicy) { p.Connections[0].Ieee8021X.Identity = `CORP\svc-wifi` }), ""},
		{"PEAP without inner method", build(func(p *pb.NetworkPolicy) { p.Connections[0].Ieee8021X.Phase2Auth = 0 }), "inner authentication"},
		{"PAP inside PEAP", build(func(p *pb.NetworkPolicy) {
			p.Connections[0].Ieee8021X.Phase2Auth = pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_PAP
		}), "TTLS"},
		{"password source missing", build(func(p *pb.NetworkPolicy) { p.Connections[0].Ieee8021X.PasswordSource = 0 }), "where the password"},
		{"policy password missing", build(func(p *pb.NetworkPolicy) {
			p.Connections[0].Ieee8021X.PasswordSource = pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY
		}), "enter the password"},
		{"password although the user enters it", build(func(p *pb.NetworkPolicy) { p.Connections[0].Ieee8021X.Password = "x" }), "user enters"},
		{"TLS without a certificate", build(func(p *pb.NetworkPolicy) { p.Connections[1].Ieee8021X.ClientCert = "" }), "client certificate"},
		{"TLS with a relative key path", build(func(p *pb.NetworkPolicy) { p.Connections[1].Ieee8021X.PrivateKey = "keys/host.key" }), "absolute"},
		{"TLS with an unclean path", build(func(p *pb.NetworkPolicy) { p.Connections[1].Ieee8021X.PrivateKey = "/etc/../host.key" }), "absolute"},
		{"TLS with a token", build(func(p *pb.NetworkPolicy) { p.Connections[1].Ieee8021X.PrivateKey = "pkcs11:token=tpm;object=host" }), ""},
		{"TLS with a password", build(func(p *pb.NetworkPolicy) {
			p.Connections[1].Ieee8021X.PasswordSource = pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_ASK
		}), "does not use a password"},
		{"192-bit without TLS", build(func(p *pb.NetworkPolicy) {
			p.Connections[0].Wifi.Security = pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_EAP_SUITE_B_192
		}), "EAP-TLS"},
		{"bad user", build(func(p *pb.NetworkPolicy) { p.Connections[0].Users = []string{"Alice Smith"} }), "user"},
		{"bad zone", build(func(p *pb.NetworkPolicy) { p.Connections[0].Zone = "work zone" }), "zone"},
		{"priority out of range", build(func(p *pb.NetworkPolicy) { p.Connections[0].AutoconnectPriority = 1000 }), "priority"},
		{"IPv6 DNS in IPv4", build(func(p *pb.NetworkPolicy) {
			p.Connections[0].Ipv4 = &pb.NetworkIpSettings{Dns: []string{"2001:db8::1"}}
		}), "family"},
		{"ignore DNS without servers", build(func(p *pb.NetworkPolicy) {
			p.Connections[0].Ipv4 = &pb.NetworkIpSettings{IgnoreAutoDns: true}
		}), "DNS server"},
		{"proxy URL with a space", build(func(p *pb.NetworkPolicy) { p.Connections[0].ProxyPacUrl = "http://x/ y" }), "proxy"},
		{"unmanaged everything", build(func(p *pb.NetworkPolicy) {
			p.Daemon = &pb.NetworkDaemonSettings{UnmanagedDevices: []string{"*"}}
		}), "every device"},
		{"connectivity URL while off", build(func(p *pb.NetworkPolicy) {
			no := false
			p.Daemon = &pb.NetworkDaemonSettings{ConnectivityCheck: &no, ConnectivityCheckUri: "https://x.example.org/"}
		}), "turned off"},
		{"expired CA", build(func(p *pb.NetworkPolicy) {
			p.TrustAnchors[0].Pem = networkTestCert(t, true, time.Now().Add(-time.Hour), 0)
		}), "expired"},
		{"leaf certificate as CA", build(func(p *pb.NetworkPolicy) {
			p.TrustAnchors[0].Pem = networkTestCert(t, false, time.Now().Add(time.Hour), 0)
		}), "not a CA"},
		{"weak RSA CA", build(func(p *pb.NetworkPolicy) {
			p.TrustAnchors[0].Pem = networkTestCert(t, true, time.Now().Add(time.Hour), 2048)
		}), "3072"},
		{"private key as CA", build(func(p *pb.NetworkPolicy) {
			p.TrustAnchors[0].Pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
		}), "never a private key"},
		{"duplicate CA name", build(func(p *pb.NetworkPolicy) {
			p.TrustAnchors = append(p.TrustAnchors, &pb.NetworkTrustAnchor{Name: "RADIUS", Pem: ca})
		}), "used twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content, err := protojson.Marshal(tt.policy)
			if err != nil {
				t.Fatal(err)
			}
			err = ValidateNetworkContent(string(content))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
	for _, content := range []string{"", "{}", "{not json"} {
		if ValidateNetworkContent(content) == nil {
			t.Errorf("content %q was accepted", content)
		}
	}
}

func TestImportNetworkKeyfile(t *testing.T) {
	const enterprise = `[connection]
id=Corp WiFi
uuid=1fe34f18-37a5-8c5c-bc6a-44ed8012a1b5
type=wifi
interface-name=wlp2s0
permissions=user:alice:;
metered=2
zone=work
timestamp=1700000000

[wifi]
cloned-mac-address=permanent
mode=infrastructure
ssid=Corp
seen-bssids=AA:BB:CC:DD:EE:FF;

[wifi-security]
key-mgmt=wpa-eap
pmf=3

[802-1x]
anonymous-identity=anonymous@example.org
ca-cert=/home/alice/radius-ca.pem
domain-suffix-match=radius.example.org
eap=peap;
identity=alice
password-flags=1
phase2-auth=mschapv2

[ipv4]
dns=10.1.2.3;
dns-search=example.org;
method=auto
route-metric=50

[ipv6]
addr-gen-mode=default
method=disabled

[proxy]
`
	res, err := ImportNetworkKeyfile(enterprise)
	if err != nil {
		t.Fatal(err)
	}
	var c pb.NetworkConnection
	if err := protojson.Unmarshal(res.Connection, &c); err != nil {
		t.Fatal(err)
	}
	x := c.GetIeee8021X()
	switch {
	case c.GetName() != "Corp WiFi", c.GetKind() != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI:
		t.Errorf("name/kind = %q %v", c.GetName(), c.GetKind())
	case c.GetInterfaceName() != "" || len(c.GetUsers()) != 0:
		t.Error("machine-specific values were imported")
	case c.GetMetered() != pb.NetworkMetered_NETWORK_METERED_NO || c.GetZone() != "work":
		t.Errorf("metered/zone = %v %q", c.GetMetered(), c.GetZone())
	case c.GetMacAddress() != pb.NetworkMacAddressMode_NETWORK_MAC_ADDRESS_MODE_PERMANENT:
		t.Errorf("mac = %v", c.GetMacAddress())
	case c.GetWifi().GetSecurity() != pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_EAP || c.GetWifi().GetPmf() != pb.NetworkPmf_NETWORK_PMF_REQUIRED:
		t.Errorf("wifi = %v", c.GetWifi())
	case x.GetEap() != pb.NetworkEapMethod_NETWORK_EAP_METHOD_PEAP || x.GetPhase2Auth() != pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_MSCHAPV2:
		t.Errorf("eap = %v", x)
	case x.GetPasswordSource() != pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED || x.GetPassword() != "":
		t.Errorf("password = %v %q", x.GetPasswordSource(), x.GetPassword())
	case len(x.GetCaNames()) != 0:
		t.Error("a CA name was invented")
	case c.GetIpv4().GetDns()[0] != "10.1.2.3" || c.GetIpv6().GetMethod() != pb.NetworkIpMethod_NETWORK_IP_METHOD_DISABLED:
		t.Errorf("ip = %v %v", c.GetIpv4(), c.GetIpv6())
	}
	if len(res.Certificates) != 1 || res.Certificates[0].Path != "/home/alice/radius-ca.pem" {
		t.Errorf("certificates = %v", res.Certificates)
	}
	notes := strings.Join(res.Notes, "\n")
	for _, want := range []string{"wlp2s0", "user:alice", "radius-ca.pem", "ipv4.route-metric"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes do not mention %q:\n%s", want, notes)
		}
	}
	for _, unwanted := range []string{"connection.uuid", "connection.timestamp", "wifi.seen-bssids", "ipv6.addr-gen-mode"} {
		if strings.Contains(notes, unwanted) {
			t.Errorf("notes list %q as ignored", unwanted)
		}
	}

	t.Run("personal wifi keeps its passphrase", func(t *testing.T) {
		home, err := ImportNetworkKeyfile("[connection]\nid=Home\ntype=802-11-wireless\n\n[802-11-wireless]\nssid=72;111;109;101;\n\n[802-11-wireless-security]\nkey-mgmt=wpa-psk\npsk=correct\\shorse\n")
		if err != nil {
			t.Fatal(err)
		}
		var c pb.NetworkConnection
		if err := protojson.Unmarshal(home.Connection, &c); err != nil {
			t.Fatal(err)
		}
		if c.GetWifi().GetSsid() != "Home" || c.GetWifi().GetPsk() != "correct horse" {
			t.Errorf("ssid/psk = %q %q", c.GetWifi().GetSsid(), c.GetWifi().GetPsk())
		}
	})

	for name, tc := range map[string]struct{ text, wantErr string }{
		"unknown plugin": {"[connection]\nid=x\ntype=vpn\n[vpn]\nservice-type=org.freedesktop.NetworkManager.pptp\n", "is not supported"},
		"bridge profile": {"[connection]\nid=x\ntype=bridge\n", "cannot be imported"},
		"not a profile":  {"hello world\n", "not part of"},
		"no connection":  {"[wifi]\nssid=x\n", "[connection]"},
		"access point":   {"[connection]\nid=x\ntype=wifi\n[wifi]\nssid=x\nmode=ap\n", "not a connection"},
		"oversized file": {strings.Repeat("#", NetworkImportMaxBytes+1), "too large"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ImportNetworkKeyfile(tc.text); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
	// The result must be plain JSON for the editor.
	if !json.Valid(res.Connection) {
		t.Error("connection is not valid JSON")
	}
}
