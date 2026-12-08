// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/netvpn"
)

// NetworkImportAnchor is a CA certificate found inside an imported
// file; the editor adds it to the policy.
type NetworkImportAnchor struct {
	Name string `json:"name"`
	PEM  string `json:"pem"`
}

// ImportNetworkProfile turns a file into a connection of a network
// policy. It reads NetworkManager profile files, OpenVPN client
// configurations (.ovpn) and WireGuard configurations (wg-quick).
func ImportNetworkProfile(text, filename string) (*NetworkImportResult, error) {
	if len(text) > NetworkImportMaxBytes {
		return nil, fmt.Errorf("the file is too large")
	}
	name := strings.TrimSuffix(path.Base(strings.ReplaceAll(filename, "\\", "/")), path.Ext(filename))
	if name == "." || name == "/" {
		name = ""
	}
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "[connection]"):
		return ImportNetworkKeyfile(text)
	case strings.Contains(lower, "[interface]") && strings.Contains(lower, "[peer]"):
		return importNetworkWireguardConf(text, name)
	case strings.HasSuffix(strings.ToLower(filename), ".ovpn") || strings.Contains(lower, "\nremote ") || strings.HasPrefix(lower, "remote "):
		return importNetworkOpenVPN(text, name)
	}
	return nil, fmt.Errorf("the file is not a NetworkManager profile, an OpenVPN configuration or a WireGuard configuration")
}

func finishNetworkImport(res *NetworkImportResult, conn *pb.NetworkConnection) (*NetworkImportResult, error) {
	raw, err := protojson.Marshal(conn)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the connection: %w", err)
	}
	res.Connection = raw
	return res, nil
}

func atoi32(v string) int32 {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 32)
	if err != nil {
		return 0
	}
	return int32(n)
}

// importNetworkKeyfileWireguard reads the wireguard sections of a
// NetworkManager profile.
func importNetworkKeyfileWireguard(kf keyfile, get func(string, string) string, used map[string]bool, note func(string, ...any)) *pb.NetworkWireguard {
	w := &pb.NetworkWireguard{ListenPort: atoi32(get("wireguard", "listen-port")), Mtu: atoi32(get("wireguard", "mtu"))}
	if get("wireguard", "private-key") != "" {
		note("The private key in the file belongs to the machine it came from and was not imported. Every node makes its own key; the server lists the public keys for the gateway.")
	}
	for _, k := range []string{"private-key-flags", "fwmark", "peer-routes", "ip4-auto-default-route", "ip6-auto-default-route"} {
		get("wireguard", k)
	}
	sections := make([]string, 0, len(kf))
	for s := range kf {
		if strings.HasPrefix(s, "wireguard-peer.") {
			sections = append(sections, s)
		}
	}
	sort.Strings(sections)
	for _, s := range sections {
		p := &pb.NetworkWireguardPeer{
			PublicKey: strings.TrimPrefix(s, "wireguard-peer."), Endpoint: kf[s]["endpoint"],
			PresharedKey: kf[s]["preshared-key"], AllowedIps: keyfileList(kf[s]["allowed-ips"]),
			PersistentKeepalive: atoi32(kf[s]["persistent-keepalive"]),
		}
		for k := range kf[s] {
			used[s+"."+k] = true
		}
		w.Peers = append(w.Peers, p)
	}
	return w
}

func importNetworkKeyfileMacsec(get func(string, string) string, note func(string, ...any)) *pb.NetworkMacsec {
	m := &pb.NetworkMacsec{Ckn: get("macsec", "mka-ckn"), Cak: get("macsec", "mka-cak"), Port: atoi32(get("macsec", "port"))}
	get("macsec", "mka-cak-flags")
	if get("macsec", "mode") == "1" {
		m.Mode = pb.NetworkMacsecMode_NETWORK_MACSEC_MODE_EAP
	} else {
		m.Mode = pb.NetworkMacsecMode_NETWORK_MACSEC_MODE_PSK
		if m.Cak == "" {
			note("The file holds no key (CAK). Enter it in the editor.")
		}
	}
	if v := get("macsec", "encrypt"); v != "" {
		b := keyfileBool(v)
		m.Encrypt = &b
	}
	switch get("macsec", "validation") {
	case "0":
		m.Validation = pb.NetworkMacsecValidation_NETWORK_MACSEC_VALIDATION_DISABLE
	case "1":
		m.Validation = pb.NetworkMacsecValidation_NETWORK_MACSEC_VALIDATION_CHECK
	}
	if parent := get("macsec", "parent"); networkIfaceRE.MatchString(parent) {
		m.ParentInterface = parent
	} else if parent != "" {
		note("The profile ran on the connection %s. Choose the wired interface or connection in the editor.", parent)
	}
	return m
}

// vpnFields takes the settings a policy has fields for out of the data
// of a plugin VPN.
type vpnFields struct {
	data, secrets map[string]string
	res           *NetworkImportResult
	note          func(string, ...any)
}

func (f *vpnFields) take(key string) string {
	v := f.data[key]
	delete(f.data, key)
	return v
}

func (f *vpnFields) secret(key string) string {
	v := f.secrets[key]
	delete(f.secrets, key)
	return v
}

func (f *vpnFields) file(key, role string) string {
	v := f.take(key)
	if v != "" {
		f.res.Certificates = append(f.res.Certificates, NetworkImportCertificate{Role: role, Path: v})
	}
	return v
}

// password reads a secret and its flags.
func (f *vpnFields) password(key string) (value string, src pb.NetworkSecretSource) {
	value = f.secret(key)
	return value, secretSourceFromFlags(f.take(key+"-flags"), value != "")
}

func importNetworkVPNData(service string, f *vpnFields) (*pb.NetworkVpn, error) {
	t, ok := netvpn.ByService(service)
	if !ok {
		return nil, fmt.Errorf("the VPN plugin %q is not supported: OpenVPN, strongSwan, Libreswan, OpenConnect and L2TP are", service)
	}
	vp := &pb.NetworkVpn{Type: t}
	cert := func(certKey, keyKey string) {
		vp.ClientCert, vp.PrivateKey = f.file(certKey, "client-cert"), f.file(keyKey, "private-key")
	}
	switch t {
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENVPN:
		remote := strings.Fields(strings.ReplaceAll(f.take("remote"), ",", " "))
		if len(remote) > 0 {
			host, port, _ := strings.Cut(remote[0], ":")
			vp.Gateway, vp.Port = host, atoi32(port)
			if len(remote) > 1 {
				f.note("The file names several gateways; only %s was imported.", host)
			}
		}
		if p := f.take("port"); p != "" {
			vp.Port = atoi32(p)
		}
		vp.Tcp = f.take("proto-tcp") == "yes"
		f.file("ca", "ca-cert")
		switch f.take("connection-type") {
		case "password":
			vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PASSWORD
		case "password-tls":
			vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE_AND_PASSWORD
		case "static-key":
			return nil, fmt.Errorf("OpenVPN with a static key gives no forward secrecy and is not supported")
		default:
			vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE
		}
		cert("cert", "key")
		vp.Username = f.take("username")
		vp.Password, vp.PasswordSource = f.password("password")
		vp.PrivateKeyPassword, vp.PrivateKeyPasswordSource = f.password("cert-pass")
		if ta := f.file("ta", "tls-auth-key"); ta != "" {
			f.note("The tls-auth key is a file on the machine the profile came from (%s). Paste its content in the editor.", ta)
			vp.TlsAuthDirection = -1
			if d := f.take("ta-dir"); d != "" {
				vp.TlsAuthDirection = atoi32(d)
			}
		}
		if tc := f.file("tls-crypt", "tls-crypt-key"); tc != "" {
			f.note("The tls-crypt key is a file on the machine the profile came from (%s). Paste its content in the editor.", tc)
		}
		vp.VerifyX509Name = strings.TrimPrefix(f.take("verify-x509-name"), "name:")
		vp.DataCiphers, vp.AuthDigest, vp.TlsVersionMin = f.take("data-ciphers"), f.take("auth"), f.take("tls-version-min")
		f.take("remote-cert-tls")
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_STRONGSWAN:
		vp.Gateway = f.take("address")
		f.file("certificate", "ca-cert")
		switch f.take("method") {
		case "cert", "key", "agent", "smartcard":
			vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE
			cert("usercert", "userkey")
		case "psk":
			vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PSK
			vp.Psk = f.secret("password")
			f.take("password-flags")
		default:
			vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_EAP
			vp.Username = f.take("user")
			vp.Password, vp.PasswordSource = f.password("password")
		}
		vp.Ike, vp.Esp = f.take("ike"), f.take("esp")
		f.take("proposal")
		vp.RemoteIdentity, vp.LocalIdentity = f.take("remote-identity"), f.take("local-identity")
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_LIBRESWAN:
		vp.Gateway = f.take("right")
		if v := f.take("ikev2"); v == "never" || v == "no" {
			f.note("The profile used IKEv1. Bor configures Libreswan for IKEv2 only.")
		}
		if nick := f.take("leftcert"); nick != "" {
			vp.Auth, vp.ClientCert = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE, nick
		} else {
			vp.Auth, vp.Psk = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PSK, f.secret("pskvalue")
		}
		f.take("pskvalue-flags")
		vp.Ike, vp.Esp = f.take("ike"), f.take("esp")
		vp.RemoteIdentity, vp.LocalIdentity = f.take("rightid"), f.take("leftid")
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENCONNECT:
		vp.Gateway = f.take("gateway")
		protocols := map[string]pb.NetworkOpenconnectProtocol{
			"anyconnect": pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_ANYCONNECT,
			"gp":         pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_GLOBALPROTECT,
			"pulse":      pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_PULSE,
			"nc":         pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_NC,
			"f5":         pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_F5,
			"fortinet":   pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_FORTINET,
			"array":      pb.NetworkOpenconnectProtocol_NETWORK_OPENCONNECT_PROTOCOL_ARRAY,
		}
		vp.Protocol = protocols[f.take("protocol")]
		f.file("cacert", "ca-cert")
		vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PASSWORD
		if f.take("authtype") == "cert" || f.data["usercert"] != "" {
			vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE
		}
		cert("usercert", "userkey")
		for _, k := range []string{"cookie-flags", "gateway-flags", "gwcert-flags"} {
			f.take(k)
		}
	case pb.NetworkVpnType_NETWORK_VPN_TYPE_L2TP:
		vp.Gateway = f.take("gateway")
		vp.Username = f.take("user")
		vp.Password, vp.PasswordSource = f.password("password")
		f.take("ipsec-enabled")
		if f.take("machine-auth-type") == "tls" {
			vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE
			f.file("machine-ca", "ca-cert")
			cert("machine-cert", "machine-key")
		} else {
			vp.Auth, vp.Psk = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PSK, f.secret("ipsec-psk")
		}
		f.take("ipsec-psk-flags")
		vp.Ike, vp.Esp = f.take("ipsec-ike"), f.take("ipsec-esp")
	}
	if vp.Password != "" || vp.Psk != "" || vp.PrivateKeyPassword != "" {
		f.note("Passwords and keys were taken from the file. They are stored encrypted once the policy is saved.")
	}

	plugin := netvpn.ByType(t)
	var dropped []string
	for k, v := range f.data {
		if plugin.Extra[k] && v != "" {
			if vp.Extra == nil {
				vp.Extra = map[string]string{}
			}
			vp.Extra[k] = v
		} else {
			dropped = append(dropped, k)
		}
	}
	for k := range f.secrets {
		dropped = append(dropped, k+" (secret)")
	}
	sort.Strings(dropped)
	if len(dropped) > 0 {
		f.note("VPN settings that were not imported: %s.", strings.Join(dropped, ", "))
	}
	if len(f.res.Certificates) > 0 {
		f.note("The profile points to certificate files on the machine it came from. Add the CA certificate to the policy, and use a device certificate or paths that exist on every node.")
	}
	return vp, nil
}

func importNetworkKeyfileVPN(kf keyfile, used map[string]bool, note func(string, ...any), res *NetworkImportResult) (*pb.NetworkVpn, error) {
	f := &vpnFields{data: map[string]string{}, secrets: map[string]string{}, res: res, note: note}
	for k, v := range kf["vpn"] {
		used["vpn."+k] = true
		if k != "service-type" && k != "user-name" && k != "persistent" && k != "timeout" {
			f.data[k] = v
		}
	}
	for k, v := range kf["vpn-secrets"] {
		used["vpn-secrets."+k] = true
		f.secrets[k] = v
	}
	return importNetworkVPNData(kf["vpn"]["service-type"], f)
}

// importNetworkWireguardConf reads a wg-quick configuration.
func importNetworkWireguardConf(text, name string) (*NetworkImportResult, error) {
	res := &NetworkImportResult{Notes: []string{}, Certificates: []NetworkImportCertificate{}}
	note := func(format string, a ...any) { res.Notes = append(res.Notes, fmt.Sprintf(format, a...)) }
	w := &pb.NetworkWireguard{}
	conn := &pb.NetworkConnection{Name: name, Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD, Wireguard: w}
	var peer *pb.NetworkWireguardPeer
	var ignored []string
	list := func(v string) []string {
		var out []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		switch strings.ToLower(line) {
		case "":
			continue
		case "[interface]":
			peer = nil
			continue
		case "[peer]":
			peer = &pb.NetworkWireguardPeer{}
			w.Peers = append(w.Peers, peer)
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("the line %q is not a setting", line)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if peer != nil {
			switch k {
			case "publickey":
				peer.PublicKey = v
			case "presharedkey":
				peer.PresharedKey = v
			case "endpoint":
				peer.Endpoint = v
			case "allowedips":
				peer.AllowedIps = append(peer.AllowedIps, list(v)...)
			case "persistentkeepalive":
				peer.PersistentKeepalive = atoi32(v)
			default:
				ignored = append(ignored, k)
			}
			continue
		}
		switch k {
		case "privatekey":
			note("The private key in the file belongs to one machine and was not imported. Every node makes its own key; the server lists the public keys for the gateway.")
		case "address":
			note("The address %s belongs to one machine and was not imported. Enter an address pool: the server gives every node its own address.", v)
		case "dns":
			for _, d := range list(v) {
				ip := &conn.Ipv4
				if strings.Contains(d, ":") {
					ip = &conn.Ipv6
				}
				if *ip == nil {
					*ip = &pb.NetworkIpSettings{}
				}
				(*ip).Dns = append((*ip).Dns, d)
			}
		case "mtu":
			w.Mtu = atoi32(v)
		case "listenport":
			w.ListenPort = atoi32(v)
		case "preup", "postup", "predown", "postdown", "saveconfig", "table", "fwmark":
			note("The setting %s was not imported: a policy runs no commands on the nodes.", k)
		default:
			ignored = append(ignored, k)
		}
	}
	if len(w.Peers) == 0 {
		return nil, fmt.Errorf("the file has no [Peer] section")
	}
	if len(ignored) > 0 {
		sort.Strings(ignored)
		note("Settings that were not imported: %s.", strings.Join(ignored, ", "))
	}
	return finishNetworkImport(res, conn)
}

// importNetworkOpenVPN reads an OpenVPN client configuration.
func importNetworkOpenVPN(text, name string) (*NetworkImportResult, error) {
	res := &NetworkImportResult{Notes: []string{}, Certificates: []NetworkImportCertificate{}}
	note := func(format string, a ...any) { res.Notes = append(res.Notes, fmt.Sprintf(format, a...)) }
	vp := &pb.NetworkVpn{Type: pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENVPN, TlsAuthDirection: -1}
	conn := &pb.NetworkConnection{Name: name, Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN, Vpn: vp}
	inline := map[string]string{}
	var block string
	var body []string
	var ignored []string
	hasCert, hasUserPass, remotes := false, false, 0
	file := func(role, p string) {
		res.Certificates = append(res.Certificates, NetworkImportCertificate{Role: role, Path: p})
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if block != "" {
			if line == "</"+block+">" {
				inline[block] = strings.Join(body, "\n") + "\n"
				block, body = "", nil
			} else {
				body = append(body, line)
			}
			continue
		}
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "<") && strings.HasSuffix(line, ">") {
			block = strings.Trim(line, "<>")
			continue
		}
		f := strings.Fields(line)
		arg := func(i int) string {
			if i < len(f) {
				return strings.Trim(f[i], `"'`)
			}
			return ""
		}
		switch f[0] {
		case "remote":
			remotes++
			if remotes > 1 {
				continue
			}
			vp.Gateway = arg(1)
			if p := arg(2); p != "" {
				vp.Port = atoi32(p)
			}
			if strings.HasPrefix(arg(3), "tcp") {
				vp.Tcp = true
			}
		case "port", "rport":
			if vp.Port == 0 {
				vp.Port = atoi32(arg(1))
			}
		case "proto":
			vp.Tcp = strings.HasPrefix(arg(1), "tcp")
		case "ca":
			file("ca-cert", arg(1))
		case "cert":
			hasCert = true
			vp.ClientCert = arg(1)
			file("client-cert", arg(1))
		case "key":
			vp.PrivateKey = arg(1)
			file("private-key", arg(1))
		case "pkcs12":
			hasCert = true
			note("The file uses a PKCS#12 bundle (%s). Use a device certificate, or the paths of a certificate and a key on the nodes.", arg(1))
		case "auth-user-pass":
			hasUserPass = true
		case "tls-auth":
			file("tls-auth-key", arg(1))
			note("The tls-auth key is a file (%s). Paste its content in the editor.", arg(1))
			if d := arg(2); d != "" {
				vp.TlsAuthDirection = atoi32(d)
			}
		case "key-direction":
			vp.TlsAuthDirection = atoi32(arg(1))
		case "tls-crypt":
			file("tls-crypt-key", arg(1))
			note("The tls-crypt key is a file (%s). Paste its content in the editor.", arg(1))
		case "verify-x509-name":
			vp.VerifyX509Name = arg(1)
		case "data-ciphers":
			vp.DataCiphers = arg(1)
		case "cipher":
			if c := strings.ToUpper(arg(1)); strings.HasSuffix(c, "-GCM") && vp.DataCiphers == "" {
				vp.DataCiphers = c
			} else if !strings.HasSuffix(c, "-GCM") {
				note("The cipher %s is not accepted and was not imported: use AES-256-GCM, AES-128-GCM or CHACHA20-POLY1305.", arg(1))
			}
		case "auth":
			if a := strings.ToUpper(arg(1)); a == "SHA256" || a == "SHA384" || a == "SHA512" {
				vp.AuthDigest = a
			} else {
				note("The digest %s is not accepted and was not imported.", arg(1))
			}
		case "tls-version-min":
			if v := arg(1); v == "1.2" || v == "1.3" {
				vp.TlsVersionMin = v
			} else {
				note("The lowest TLS version %s is not accepted; 1.2 is used.", arg(1))
			}
		case "up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify", "auth-user-pass-verify",
			"client-connect", "client-disconnect", "learn-address", "script-security", "plugin":
			note("The setting %s was not imported: a policy runs no commands on the nodes.", f[0])
		case "client", "dev", "nobind", "persist-key", "persist-tun", "remote-cert-tls", "resolv-retry", "verb",
			"mute", "pull", "tls-client", "auth-nocache", "mute-replay-warnings", "explicit-exit-notify":
		default:
			ignored = append(ignored, f[0])
		}
	}
	if vp.Gateway == "" {
		return nil, fmt.Errorf("the file names no gateway (remote)")
	}
	if remotes > 1 {
		note("The file names several gateways; only %s was imported.", vp.Gateway)
	}
	if ca := inline["ca"]; ca != "" {
		anchor := "vpn-ca"
		if name != "" {
			anchor = strings.Map(func(r rune) rune {
				if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
					return r
				}
				return '-'
			}, name) + "-ca"
		}
		res.TrustAnchors = append(res.TrustAnchors, NetworkImportAnchor{Name: anchor, PEM: ca})
		vp.CaNames = []string{anchor}
		note("The CA certificate inside the file was added to the policy as %s.", anchor)
	}
	if inline["cert"] != "" || inline["key"] != "" {
		hasCert = true
		note("The file carries a client certificate and its private key. They belong to one machine or person and were not imported: use a device certificate, which every node requests for itself.")
	}
	if k := inline["tls-auth"]; k != "" {
		vp.TlsAuthKey = k
	}
	if k := inline["tls-crypt"]; k != "" {
		vp.TlsCryptKey = k
	}
	if inline["tls-crypt-v2"] != "" {
		note("The file carries a tls-crypt-v2 key, which belongs to one client and was not imported.")
	}
	if vp.TlsAuthKey != "" || vp.TlsCryptKey != "" {
		note("The static key was taken from the file. It is stored encrypted once the policy is saved.")
	}
	switch {
	case hasCert && hasUserPass:
		vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE_AND_PASSWORD
	case hasUserPass:
		vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_PASSWORD
	default:
		vp.Auth = pb.NetworkVpnAuth_NETWORK_VPN_AUTH_CERTIFICATE
	}
	if hasUserPass {
		vp.PasswordSource = pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED
	}
	if len(ignored) > 0 {
		sort.Strings(ignored)
		note("Settings that were not imported: %s.", strings.Join(ignored, ", "))
	}
	return finishNetworkImport(res, conn)
}
