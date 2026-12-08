// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package models

// NetworkInventoryData is what a node reports about its network: the
// devices, the active connections and what Bor manages. Profiles the
// users made themselves are counted, never named.
type NetworkInventoryData struct {
	Available         bool                 `json:"available"`
	Version           string               `json:"version"`
	VPNPlugins        []string             `json:"vpn_plugins"`
	Devices           []NetworkDevice      `json:"devices"`
	Active            []NetworkActive      `json:"active"`
	Certificates      []NetworkCertificate `json:"certificates"`
	Wireguard         []NetworkWireguard   `json:"wireguard"`
	UnmanagedProfiles int                  `json:"unmanaged_profiles"`
	SuspendedUntil    string               `json:"suspended_until,omitempty"`
}

// NetworkDevice is a network interface of a node.
type NetworkDevice struct {
	Interface string `json:"interface"`
	Type      string `json:"type"`
	State     string `json:"state"`
	Managed   bool   `json:"managed"`
}

// NetworkActive is a connection that is up on a node.
type NetworkActive struct {
	Name         string `json:"name"`
	Type         string `json:"type"`
	Managed      bool   `json:"managed"`
	DefaultRoute bool   `json:"default_route"`
	VPN          bool   `json:"vpn"`
}

// NetworkCertificate is a device certificate on a node.
type NetworkCertificate struct {
	Name     string `json:"name"`
	Issuer   string `json:"issuer"`
	Subject  string `json:"subject"`
	Serial   string `json:"serial"`
	NotAfter string `json:"not_after"`
	Key      string `json:"key"`
}

// NetworkWireguard is the WireGuard key of a node for a connection.
type NetworkWireguard struct {
	Connection string   `json:"connection"`
	PublicKey  string   `json:"public_key"`
	Addresses  []string `json:"addresses"`
}
