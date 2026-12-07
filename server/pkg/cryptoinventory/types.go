// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinventory

import "time"

// Kinds of node facts the inventory is built from.
const (
	factCrypto         = "crypto"
	factDiskEncryption = "disk_encryption"
	factHardware       = "hardware"
)

// Asset is one use of cryptography on a node. Status is filled in when
// the inventory is read (see Classify).
type Asset struct {
	Category  string            `json:"category"`
	Component string            `json:"component"`
	Product   string            `json:"product,omitempty"`
	Version   string            `json:"version,omitempty"`
	Usage     string            `json:"usage"`
	Algorithm string            `json:"algorithm"`
	Parameter string            `json:"parameter,omitempty"`
	Source    string            `json:"source,omitempty"`
	Attrs     map[string]string `json:"attrs,omitempty"`
	Status    string            `json:"status,omitempty"`
}

// Hardware is the make, model and firmware level of a node.
type Hardware struct {
	SysVendor      string `json:"sys_vendor,omitempty"`
	ProductName    string `json:"product_name,omitempty"`
	ProductVersion string `json:"product_version,omitempty"`
	BIOSVendor     string `json:"bios_vendor,omitempty"`
	BIOSVersion    string `json:"bios_version,omitempty"`
	BIOSDate       string `json:"bios_date,omitempty"`
	TPMVersion     string `json:"tpm_version,omitempty"`
}

// CryptoData is the stored body of a crypto section.
type CryptoData struct {
	Assets []Asset `json:"assets"`
}

// DiskEncryptionFacts is the stored body of a disk_encryption section:
// the cryptography of each volume, without key material or fingerprints.
type DiskEncryptionFacts struct {
	SecureBoot        string              `json:"secure_boot,omitempty"`
	TPM2Present       bool                `json:"tpm2_present"`
	Volumes           []DiskEncryptionVol `json:"volumes"`
	UnencryptedMounts []string            `json:"unencrypted_mounts,omitempty"`
}

// DiskEncryptionVol is one LUKS volume of DiskEncryptionFacts.
type DiskEncryptionVol struct {
	Mapping     string   `json:"mapping,omitempty"`
	Mountpoints []string `json:"mountpoints,omitempty"`
	IsSystem    bool     `json:"is_system"`
	LUKSVersion uint32   `json:"luks_version"`
	Cipher      string   `json:"cipher"`
	KeyBits     uint32   `json:"key_bits"`
	// KDFs are the key derivation functions of the keyslots.
	KDFs []string `json:"kdfs,omitempty"`
	// TangServers counts the Tang servers the volume's keyslots are
	// bound to.
	TangServers int `json:"tang_servers,omitempty"`
}

// StatusNotReported is the worst status of a node without any asset.
const StatusNotReported = "not_reported"

// NodeInventory is the classified cryptography of one node.
type NodeInventory struct {
	NodeID     string   `json:"node_id"`
	NodeName   string   `json:"node_name,omitempty"`
	OSName     string   `json:"os_name,omitempty"`
	OSVersion  string   `json:"os_version,omitempty"`
	NodeGroups []string `json:"node_groups,omitempty"`
	Assets     []Asset  `json:"assets"`
	Hardware   Hardware `json:"hardware"`
	// ReportedAt is the latest report the inventory is built from; zero
	// when the node reported nothing.
	ReportedAt time.Time `json:"reported_at"`
	// Counts is the number of assets per status.
	Counts map[string]int `json:"counts"`
	// Worst is the most severe status among the assets, or
	// StatusNotReported.
	Worst string `json:"worst"`
}

// Finding is one kind of asset across the fleet with the nodes it was
// found on.
type Finding struct {
	Category  string `json:"category"`
	Component string `json:"component"`
	Usage     string `json:"usage"`
	Algorithm string `json:"algorithm"`
	Parameter string `json:"parameter,omitempty"`
	Status    string `json:"status"`
	// Nodes is the number of nodes with at least one such asset.
	Nodes int `json:"nodes"`
	// Assets is the number of such assets on all nodes.
	Assets int `json:"assets"`
	// Remediation names the policy type that deals with the finding;
	// nil when Bor has none.
	Remediation *Remediation `json:"remediation,omitempty"`
}

// Fleet is the inventory of every node in scope.
type Fleet struct {
	Nodes    []NodeInventory `json:"nodes"`
	Findings []Finding       `json:"findings"`
	// NodesByWorst counts nodes per worst status.
	NodesByWorst map[string]int `json:"nodes_by_worst"`
	// AssetsByStatus counts assets per status.
	AssetsByStatus map[string]int `json:"assets_by_status"`
	// NodeGroups names the node groups of the nodes in scope, whatever
	// the filter, for choosing one.
	NodeGroups []string `json:"node_groups"`
	// WebTLS counts the handshakes on the server's web interface port
	// since it started; the store leaves it empty.
	WebTLS []WebTLSCount `json:"web_tls,omitempty"`
	// OutboundTLS lists what the server negotiated with the services it
	// connects to since it started. It is null for callers limited to
	// some node groups; the store leaves it so.
	OutboundTLS []OutboundTLS `json:"outbound_tls"`
}

// Scope limits a fleet query to the nodes of some node groups.
type Scope struct {
	// All lifts the limit.
	All          bool
	NodeGroupIDs []string
}
