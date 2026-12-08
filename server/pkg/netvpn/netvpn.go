// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package netvpn holds what the server and the agent both need to know
// about the NetworkManager VPN plugins a Network policy can configure:
// their service names, the packages that provide them and the plugin
// settings a policy may carry besides the ones it has fields for.
package netvpn

import (
	"fmt"
	"sort"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Plugin describes one NetworkManager VPN plugin.
type Plugin struct {
	// Name is the name in the plugin's .name file.
	Name string
	// Service is the D-Bus service type of the vpn setting.
	Service string
	// Label is the name shown to people.
	Label string
	// Packages names the package per packaging family.
	Packages string
	// Extra is the set of further settings a policy may carry.
	Extra map[string]bool
}

func set(keys ...string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

var plugins = map[pb.NetworkVpnType]*Plugin{
	pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENVPN: {
		Name: "openvpn", Service: "org.freedesktop.NetworkManager.openvpn", Label: "OpenVPN",
		Packages: "NetworkManager-openvpn (Fedora, RHEL, openSUSE), network-manager-openvpn (Debian, Ubuntu)",
		Extra: set("allow-compression", "allow-pull-fqdn", "cipher", "comp-lzo", "compress", "connect-timeout",
			"crl-verify-dir", "crl-verify-file", "dev", "dev-type", "extra-certs", "float", "fragment-size",
			"http-proxy-username", "keysize", "local-ip", "max-routes", "mssfix", "mtu-disc", "nobind",
			"ns-cert-type", "ping", "ping-exit", "ping-restart", "proxy-port", "proxy-retry", "proxy-server",
			"proxy-type", "push-peer-info", "remote-ip", "remote-random", "remote-random-hostname",
			"reneg-seconds", "tap-dev", "tls-cipher", "tls-version-max", "tun-ipv6", "tunnel-mtu"),
	},
	pb.NetworkVpnType_NETWORK_VPN_TYPE_STRONGSWAN: {
		Name: "strongswan", Service: "org.freedesktop.NetworkManager.strongswan", Label: "IKEv2 (strongSwan)",
		Packages: "NetworkManager-strongswan (Fedora, RHEL, openSUSE), network-manager-strongswan (Debian, Ubuntu)",
		Extra:    set("cert-source", "encap", "ipcomp", "local-ts", "remote-ts", "server-port", "virtual"),
	},
	pb.NetworkVpnType_NETWORK_VPN_TYPE_LIBRESWAN: {
		Name: "libreswan", Service: "org.freedesktop.NetworkManager.libreswan", Label: "IKEv2 (Libreswan)",
		Packages: "NetworkManager-libreswan (Fedora, RHEL), network-manager-libreswan (Debian, Ubuntu)",
		Extra: set("authby", "clientaddrfamily", "dhgroup", "domain", "dpdaction", "dpddelay", "dpdtimeout",
			"fragmentation", "hostaddrfamily", "ikelifetime", "ipsec-interface", "keyingtries",
			"leftmodecfgclient", "leftrsasigkey", "leftsubnet", "mobike", "narrowing", "pfs", "pfsgroup",
			"rekey", "require-id-on-certificate", "rightcert", "rightrsasigkey", "rightsubnet", "salifetime",
			"type", "vendor"),
	},
	pb.NetworkVpnType_NETWORK_VPN_TYPE_OPENCONNECT: {
		Name: "openconnect", Service: "org.freedesktop.NetworkManager.openconnect", Label: "OpenConnect",
		Packages: "NetworkManager-openconnect (Fedora, RHEL, openSUSE), network-manager-openconnect (Debian, Ubuntu)",
		Extra: set("disable_udp", "mcacert", "mcakey", "pem_passphrase_fsid", "prevent_invalid_cert", "proxy",
			"reported_os", "useragent"),
	},
	pb.NetworkVpnType_NETWORK_VPN_TYPE_L2TP: {
		Name: "l2tp", Service: "org.freedesktop.NetworkManager.l2tp", Label: "L2TP over IPsec",
		Packages: "NetworkManager-l2tp (Fedora, RHEL, openSUSE), network-manager-l2tp (Debian, Ubuntu)",
		Extra: set("domain", "ephemeral-port", "ipsec-forceencaps", "ipsec-gateway-id", "ipsec-ikelifetime",
			"ipsec-ikev2", "ipsec-ipcomp", "ipsec-pfs", "ipsec-remote-id", "ipsec-salifetime",
			"lcp-echo-failure", "lcp-echo-interval", "mrru", "mru", "mtu", "noaccomp", "nobsdcomp",
			"nodeflate", "nopcomp", "no-vj-comp", "refuse-chap", "refuse-eap", "refuse-mschap",
			"refuse-mschapv2", "refuse-pap", "usepeerdns"),
	},
}

// ByType returns the plugin of a VPN type, nil when the type is unknown.
func ByType(t pb.NetworkVpnType) *Plugin { return plugins[t] }

// ByService returns the VPN type of a service name. The short form
// ("openvpn") is accepted as well.
func ByService(service string) (pb.NetworkVpnType, bool) {
	for t, p := range plugins {
		if service == p.Service || service == p.Name {
			return t, true
		}
	}
	return pb.NetworkVpnType_NETWORK_VPN_TYPE_UNSPECIFIED, false
}

// CheckExtra validates the further settings of a VPN. Settings that
// make a plugin run a program, and settings the policy has a field for,
// are not in the lists, so they are refused here.
func CheckExtra(t pb.NetworkVpnType, extra map[string]string) error {
	p := plugins[t]
	if p == nil {
		return fmt.Errorf("unknown VPN type")
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !p.Extra[k] {
			return fmt.Errorf("the setting %q is not accepted for %s", k, p.Label)
		}
		v := extra[k]
		if v == "" || len(v) > 1024 || strings.ContainsAny(v, "\n\r\x00") {
			return fmt.Errorf("the value of the setting %q is empty or invalid", k)
		}
	}
	return nil
}

// ExtraKeys lists the accepted further settings of a VPN type, sorted.
func ExtraKeys(t pb.NetworkVpnType) []string {
	p := plugins[t]
	if p == nil {
		return nil
	}
	keys := make([]string, 0, len(p.Extra))
	for k := range p.Extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
