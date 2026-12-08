// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const (
	testWGKeyA = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="
	testWGKeyB = "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI="
)

func validWireguard() *pb.NetworkConnection {
	return &pb.NetworkConnection{
		Name: "Office VPN", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD,
		Wireguard: &pb.NetworkWireguard{
			AddressPoolV4: "10.90.0.0/24",
			Peers: []*pb.NetworkWireguardPeer{{
				PublicKey: testWGKeyA, Endpoint: "vpn.example.org:51820", AllowedIps: []string{"10.0.0.0/8"},
			}},
		},
	}
}

func validOpenVPN() *pb.NetworkConnection {
	return &pb.NetworkConnection{
		Name: "OpenVPN", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN,
		Vpn: &pb.NetworkVpn{
			Type: pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENVPN, Gateway: "vpn.example.org",
			Auth: pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE, CaNames: []string{"radius"},
			DeviceCertificate: "machine", DataCiphers: "AES-256-GCM", TlsAuthDirection: -1,
		},
	}
}

func validIKEv2() *pb.NetworkConnection {
	return &pb.NetworkConnection{
		Name: "IKEv2", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN,
		Vpn: &pb.NetworkVpn{
			Type: pb.NetworkVpnType_NETWORK_VPN_TYPE_STRONGSWAN, Gateway: "ike.example.org",
			Auth: pb.NetworkVpnAuth_NETWORK_VPN_AUTH_EAP, Username: "${hostname}",
			PasswordSource: pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED,
			Ike:            "aes256gcm16-prfsha384-ecp384",
		},
	}
}

func validMacsec() *pb.NetworkConnection {
	return &pb.NetworkConnection{
		Name: "MACsec", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_MACSEC,
		Macsec: &pb.NetworkMacsec{
			Mode: pb.NetworkMacsecMode_NETWORK_MACSEC_MODE_PSK, ParentInterface: "enp1s0",
			Cak: strings.Repeat("ab", 16), Ckn: strings.Repeat("cd", 16),
		},
	}
}

func TestValidateNetworkPolicyKinds(t *testing.T) {
	ca := networkTestCert(t, true, time.Now().Add(365*24*time.Hour), 0)
	build := func(conn *pb.NetworkConnection, mutate func(*pb.NetworkPolicy, *pb.NetworkConnection)) *pb.NetworkPolicy {
		p := &pb.NetworkPolicy{
			TrustAnchors: []*pb.NetworkTrustAnchor{{Name: "radius", Pem: ca}},
			DeviceCertificates: []*pb.NetworkDeviceCertificate{{
				Name: "machine", Issuer: pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_BOR,
			}},
			Connections: []*pb.NetworkConnection{conn},
		}
		if mutate != nil {
			mutate(p, conn)
		}
		return p
	}
	type mut = func(*pb.NetworkPolicy, *pb.NetworkConnection)
	tests := []struct {
		name    string
		conn    *pb.NetworkConnection
		mutate  mut
		wantErr string
	}{
		{"wireguard", validWireguard(), nil, ""},
		{"wireguard fixed address", validWireguard(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Wireguard.AddressPoolV4 = ""
			c.Ipv4 = &pb.NetworkIpSettings{Method: pb.NetworkIpMethod_NETWORK_IP_METHOD_MANUAL, Addresses: []string{"10.90.0.7/24"}}
		}, ""},
		{"wireguard no address", validWireguard(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Wireguard.AddressPoolV4 = "" }, "address pool or an address"},
		{"wireguard pool not a network", validWireguard(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Wireguard.AddressPoolV4 = "10.90.0.5/24" }, "network address"},
		{"wireguard wide pool", validWireguard(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Wireguard.AddressPoolV4 = "10.0.0.0/8" }, "prefix length"},
		{"wireguard bad peer key", validWireguard(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Wireguard.Peers[0].PublicKey = "short" }, "public key"},
		{"wireguard no peers", validWireguard(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Wireguard.Peers = nil }, "1 to"},
		{"wireguard bad endpoint", validWireguard(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Wireguard.Peers[0].Endpoint = "vpn.example.org" }, "host:port"},
		{"wireguard shared key with pool", validWireguard(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Wireguard.KeySource = pb.NetworkWireguardKeySource_NETWORK_WIREGUARD_KEY_SOURCE_POLICY
			c.Wireguard.PrivateKey = testWGKeyB
		}, "key per node"},
		{"wireguard with always on", validWireguard(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.AlwaysOnWith = []string{"*"} }, "plugin VPN"},
		{"openvpn", validOpenVPN(), nil, ""},
		{"openvpn always on", validOpenVPN(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.AlwaysOnWith = []string{"*"} }, ""},
		{"openvpn without CA", validOpenVPN(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Vpn.CaNames = nil }, "accept any server"},
		{"openvpn unknown certificate", validOpenVPN(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Vpn.DeviceCertificate = "other" }, "not part of this policy"},
		{"openvpn CBC cipher", validOpenVPN(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Vpn.DataCiphers = "AES-256-CBC" }, "not accepted"},
		{"openvpn SHA1 digest", validOpenVPN(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Vpn.AuthDigest = "SHA1" }, "SHA256"},
		{"openvpn script hook", validOpenVPN(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Vpn.Extra = map[string]string{"up": "/tmp/x"} }, "not accepted"},
		{"openvpn accepted extra", validOpenVPN(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Vpn.Extra = map[string]string{"mssfix": "1300"} }, ""},
		{"openvpn stored password without user", validOpenVPN(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Vpn.Auth, c.Vpn.DeviceCertificate = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PASSWORD, ""
			c.Vpn.PasswordSource, c.Vpn.Password = pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY, "pw"
		}, "user name"},
		{"vpn with 802.1X", validOpenVPN(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Ieee8021X = validTLS().Ieee8021X }, "no 802.1X"},
		{"ikev2", validIKEv2(), nil, ""},
		{"ikev2 weak proposal", validIKEv2(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Vpn.Ike = "aes256-sha1-modp1024" }, "below the accepted minimum"},
		{"ikev2 3des", validIKEv2(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Vpn.Esp = "3des-sha256" }, "below the accepted minimum"},
		{"ikev2 psk missing", validIKEv2(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Vpn.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PSK
		}, "pre-shared key"},
		{"libreswan file certificate", validIKEv2(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Vpn.Type, c.Vpn.Auth = pb.NetworkVpnType_NETWORK_VPN_TYPE_LIBRESWAN, pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE
			c.Vpn.ClientCert = "/etc/pki/host.crt"
		}, "nickname"},
		{"openconnect stored password", validIKEv2(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Vpn.Type, c.Vpn.Auth, c.Vpn.Ike = pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENCONNECT, pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PASSWORD, ""
			c.Vpn.PasswordSource, c.Vpn.Password = pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY, "pw"
		}, "cannot be stored"},
		{"vpn no type", validIKEv2(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Vpn.Type = 0 }, "kind of VPN"},
		{"macsec", validMacsec(), nil, ""},
		{"macsec short key", validMacsec(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Macsec.Cak = "abcd" }, "32 or 64"},
		{"macsec odd key name", validMacsec(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Macsec.Ckn = "abc" }, "even number"},
		{"macsec no parent", validMacsec(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Macsec.ParentInterface = "" }, "wired interface or the wired connection"},
		{"macsec unknown parent connection", validMacsec(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Macsec.ParentInterface, c.Macsec.ParentConnection = "", "Nowhere"
		}, "not a wired connection"},
		{"macsec on wired connection", validMacsec(), func(p *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Macsec.ParentInterface, c.Macsec.ParentConnection = "", "Uplink"
			p.Connections = append(p.Connections, &pb.NetworkConnection{Name: "Uplink", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_ETHERNET})
		}, ""},
		{"macsec eap without 802.1X", validMacsec(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Macsec.Mode, c.Macsec.Cak, c.Macsec.Ckn = pb.NetworkMacsecMode_NETWORK_MACSEC_MODE_EAP, "", ""
		}, "needs the 802.1X"},
		{"EAP-TLS with device certificate", validTLS(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Ieee8021X.ClientCert, c.Ieee8021X.PrivateKey, c.Ieee8021X.DeviceCertificate = "", "", "machine"
		}, ""},
		{"EAP-TLS with both", validTLS(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Ieee8021X.DeviceCertificate = "machine" }, "not both"},
		{"device certificate with PEAP", validPeap(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Ieee8021X.DeviceCertificate = "machine" }, "EAP-TLS"},
		{"fallback", validTLS(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Fallback, c.FallbackAfterMinutes = true, 15 }, ""},
		{"fallback VPN", validOpenVPN(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.Fallback = true }, "Wi-Fi or wired"},
		{"fallback delay without fallback", validTLS(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.FallbackAfterMinutes = 5 }, "fallback"},
		{"keep too long", validTLS(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) { c.KeepAfterRemovalDays = 400 }, "365"},
		{"server reach on wired", validTLS(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.ServerReach = pb.NetworkServerReach_NETWORK_SERVER_REACH_THROUGH
		}, "VPN connections"},
		{"manual without address", validTLS(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Ipv4 = &pb.NetworkIpSettings{Method: pb.NetworkIpMethod_NETWORK_IP_METHOD_MANUAL}
		}, "needs an address"},
		{"route", validTLS(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Ipv4 = &pb.NetworkIpSettings{Routes: []string{"10.0.0.0/8 via 192.168.1.1", "172.16.0.0/12"}}
		}, ""},
		{"bad route", validTLS(), func(_ *pb.NetworkPolicy, c *pb.NetworkConnection) {
			c.Ipv4 = &pb.NetworkIpSettings{Routes: []string{"10.0.0.0/8 via gateway"}}
		}, "write it as"},
		{"rollout", validTLS(), func(p *pb.NetworkPolicy, _ *pb.NetworkConnection) {
			p.Rollout = &pb.NetworkRollout{CanaryPercent: 10, WaitMinutes: 30, MaxFailurePercent: 20}
		}, ""},
		{"rollout short wait", validTLS(), func(p *pb.NetworkPolicy, _ *pb.NetworkConnection) {
			p.Rollout = &pb.NetworkRollout{CanaryPercent: 10, WaitMinutes: 1}
		}, "waiting time"},
		{"hold in content", validTLS(), func(p *pb.NetworkPolicy, _ *pb.NetworkConnection) { p.Hold = true }, "set by the server"},
		{"EST over http", validTLS(), func(p *pb.NetworkPolicy, _ *pb.NetworkConnection) {
			p.DeviceCertificates[0].Issuer, p.DeviceCertificates[0].EstUrl = pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_EST, "http://ca.example.org/.well-known/est"
		}, "https://"},
		{"EST", validTLS(), func(p *pb.NetworkPolicy, _ *pb.NetworkConnection) {
			p.DeviceCertificates[0].Issuer, p.DeviceCertificates[0].EstUrl = pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_EST, "https://ca.example.org/.well-known/est"
			p.DeviceCertificates[0].ServerCaNames = []string{"radius"}
		}, ""},
		{"SCEP with an elliptic key", validTLS(), func(p *pb.NetworkPolicy, _ *pb.NetworkConnection) {
			d := p.DeviceCertificates[0]
			d.Issuer, d.ScepUrl = pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_SCEP, "http://ca.example.org/scep"
			d.KeyAlgorithm = pb.NetworkKeyAlgorithm_NETWORK_KEY_ALGORITHM_ECDSA_P256
		}, "RSA key"},
		{"SCEP", validTLS(), func(p *pb.NetworkPolicy, _ *pb.NetworkConnection) {
			d := p.DeviceCertificates[0]
			d.Issuer, d.ScepUrl, d.ScepChallenge = pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_SCEP, "http://ca.example.org/scep", "enrol-me"
			d.ScepCaFingerprint = strings.Repeat("a1", 32)
		}, ""},
		{"certificate lifetime", validTLS(), func(p *pb.NetworkPolicy, _ *pb.NetworkConnection) { p.DeviceCertificates[0].ValidityDays = 800 }, "397"},
		{"duplicate device certificate", validTLS(), func(p *pb.NetworkPolicy, _ *pb.NetworkConnection) {
			p.DeviceCertificates = append(p.DeviceCertificates, &pb.NetworkDeviceCertificate{Name: "Machine", Issuer: pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_BOR})
		}, "used twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content, err := protojson.Marshal(build(tt.conn, tt.mutate))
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
}

func importedConnection(t *testing.T, text, filename string) (*pb.NetworkConnection, *NetworkImportResult) {
	t.Helper()
	res, err := ImportNetworkProfile(text, filename)
	if err != nil {
		t.Fatal(err)
	}
	var c pb.NetworkConnection
	if err := protojson.Unmarshal(res.Connection, &c); err != nil {
		t.Fatal(err)
	}
	return &c, res
}

func TestImportNetworkOpenVPN(t *testing.T) {
	text := `client
dev tun
proto udp
remote vpn.example.org 1194
remote backup.example.org 1194
remote-cert-tls server
cipher AES-256-CBC
data-ciphers AES-256-GCM:AES-128-GCM
auth SHA256
auth-user-pass
verify-x509-name vpn.example.org name
up /etc/openvpn/update-resolv-conf
key-direction 1
<ca>
-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
BBBB
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
CCCC
-----END PRIVATE KEY-----
</key>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
dddd
-----END OpenVPN Static key V1-----
</tls-auth>
`
	c, res := importedConnection(t, text, "Head Office.ovpn")
	vp := c.GetVpn()
	if c.GetName() != "Head Office" || c.GetKind() != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN ||
		vp.GetType() != pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENVPN {
		t.Fatalf("connection = %v", c)
	}
	if vp.GetGateway() != "vpn.example.org" || vp.GetPort() != 1194 || vp.GetTcp() {
		t.Errorf("gateway = %q port %d tcp %v", vp.GetGateway(), vp.GetPort(), vp.GetTcp())
	}
	if vp.GetAuth() != pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE_AND_PASSWORD {
		t.Errorf("auth = %v", vp.GetAuth())
	}
	if vp.GetDataCiphers() != "AES-256-GCM:AES-128-GCM" || vp.GetAuthDigest() != "SHA256" || vp.GetVerifyX509Name() != "vpn.example.org" {
		t.Errorf("ciphers %q digest %q name %q", vp.GetDataCiphers(), vp.GetAuthDigest(), vp.GetVerifyX509Name())
	}
	if !strings.Contains(vp.GetTlsAuthKey(), "Static key") || vp.GetTlsAuthDirection() != 1 {
		t.Errorf("tls-auth key %q direction %d", vp.GetTlsAuthKey(), vp.GetTlsAuthDirection())
	}
	if len(res.TrustAnchors) != 1 || res.TrustAnchors[0].Name != "Head-Office-ca" || len(vp.GetCaNames()) != 1 {
		t.Errorf("trust anchors = %+v, names %v", res.TrustAnchors, vp.GetCaNames())
	}
	notes := strings.Join(res.Notes, "\n")
	for _, want := range []string{"runs no commands", "several gateways", "private key", "AES-256-CBC"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	if strings.Contains(string(res.Connection), "CCCC") || strings.Contains(string(res.Connection), "BBBB") {
		t.Error("the client certificate or key was imported")
	}
}

func TestImportNetworkWireguardConf(t *testing.T) {
	text := `[Interface]
PrivateKey = ` + testWGKeyB + `
Address = 10.90.0.5/24
DNS = 10.0.0.53, fd00::53
PostUp = iptables -A FORWARD -i %i -j ACCEPT

[Peer]
PublicKey = ` + testWGKeyA + `
AllowedIPs = 10.0.0.0/8, 172.16.0.0/12
Endpoint = vpn.example.org:51820
PersistentKeepalive = 25
`
	c, res := importedConnection(t, text, "office.conf")
	w := c.GetWireguard()
	if c.GetName() != "office" || c.GetKind() != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD || len(w.GetPeers()) != 1 {
		t.Fatalf("connection = %v", c)
	}
	p := w.GetPeers()[0]
	if p.GetPublicKey() != testWGKeyA || p.GetEndpoint() != "vpn.example.org:51820" || len(p.GetAllowedIps()) != 2 || p.GetPersistentKeepalive() != 25 {
		t.Errorf("peer = %v", p)
	}
	if w.GetPrivateKey() != "" || strings.Contains(string(res.Connection), testWGKeyB) {
		t.Error("the private key was imported")
	}
	if len(c.GetIpv4().GetDns()) != 1 || len(c.GetIpv6().GetDns()) != 1 {
		t.Errorf("dns = %v %v", c.GetIpv4().GetDns(), c.GetIpv6().GetDns())
	}
	notes := strings.Join(res.Notes, "\n")
	for _, want := range []string{"address pool", "runs no commands", "makes its own key"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
}

func TestImportNetworkVPNKeyfile(t *testing.T) {
	text := `[connection]
id=IKEv2
type=vpn

[vpn]
service-type=org.freedesktop.NetworkManager.strongswan
address=ike.example.org
certificate=/etc/pki/ca.pem
method=eap
user=alice
password-flags=1
virtual=yes
ike=aes256gcm16-prfsha384-ecp384
proposal=yes
unknown-thing=1
`
	c, res := importedConnection(t, text, "ikev2.nmconnection")
	vp := c.GetVpn()
	if vp.GetType() != pb.NetworkVpnType_NETWORK_VPN_TYPE_STRONGSWAN || vp.GetGateway() != "ike.example.org" ||
		vp.GetAuth() != pb.NetworkVpnAuth_NETWORK_VPN_AUTH_EAP || vp.GetUsername() != "alice" {
		t.Fatalf("vpn = %v", vp)
	}
	if vp.GetIke() != "aes256gcm16-prfsha384-ecp384" || vp.GetExtra()["virtual"] != "yes" {
		t.Errorf("ike %q extra %v", vp.GetIke(), vp.GetExtra())
	}
	if vp.GetPasswordSource() != pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED {
		t.Errorf("password source = %v", vp.GetPasswordSource())
	}
	notes := strings.Join(res.Notes, "\n")
	if !strings.Contains(notes, "unknown-thing") || len(res.Certificates) != 1 {
		t.Errorf("notes:\n%s\ncertificates %v", notes, res.Certificates)
	}

	wg := "[connection]\nid=wg\ntype=wireguard\n[wireguard]\nprivate-key=" + testWGKeyB + "\n[wireguard-peer." + testWGKeyA +
		"]\nendpoint=vpn.example.org:51820\nallowed-ips=0.0.0.0/0;::/0;\n[ipv4]\naddress1=10.9.0.2/24\nmethod=manual\n"
	c, res = importedConnection(t, wg, "wg.nmconnection")
	if len(c.GetWireguard().GetPeers()) != 1 || len(c.GetWireguard().GetPeers()[0].GetAllowedIps()) != 2 {
		t.Fatalf("wireguard = %v", c.GetWireguard())
	}
	if strings.Contains(string(res.Connection), testWGKeyB) {
		t.Error("the private key was imported")
	}
}
