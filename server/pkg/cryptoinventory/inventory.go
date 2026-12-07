// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinventory

import (
	"slices"
	"sort"
	"strconv"
	"strings"
)

// severity orders statuses, worst first; StatusInfo never decides a
// node's worst status.
var severity = map[string]int{
	StatusLegacy: 5, StatusVulnerable: 4, StatusUnknown: 3, StatusInterim: 2, StatusPQ: 1, StatusInfo: 0,
}

// Finish classifies the assets of an inventory and fills in its counts
// and worst status.
func (inv *NodeInventory) Finish() {
	inv.Counts = map[string]int{}
	inv.Worst = StatusNotReported
	if inv.Assets == nil {
		inv.Assets = []Asset{}
	}
	worst := -1
	for i := range inv.Assets {
		a := &inv.Assets[i]
		a.Status = Classify(a.Usage, a.Algorithm, a.Parameter)
		inv.Counts[a.Status]++
		if s := severity[a.Status]; s > worst {
			worst, inv.Worst = s, a.Status
		}
	}
}

// DiskEncryptionAssets turns disk encryption facts into assets: the
// cipher of each volume, its keyslot KDFs, and system mounts that are not
// encrypted.
func DiskEncryptionAssets(d *DiskEncryptionFacts) []Asset {
	var out []Asset
	for _, v := range d.Volumes {
		name := v.Mapping
		if len(v.Mountpoints) > 0 {
			name = strings.Join(v.Mountpoints, " ")
		}
		alg, param, mode := luksCipher(v.Cipher, v.KeyBits)
		attrs := map[string]string{"cipher": v.Cipher, "luks_version": strconv.FormatUint(uint64(v.LUKSVersion), 10)}
		if mode != "" {
			attrs["mode"] = mode
		}
		if v.IsSystem {
			attrs["system"] = "true"
		}
		out = append(out, Asset{
			Category: "disk_encryption", Component: "luks", Usage: "symmetric",
			Algorithm: alg, Parameter: param, Source: name, Attrs: attrs,
		})
		if v.TangServers > 0 {
			// A Tang binding derives the volume key from an exchange with
			// the server's P-521 key; the public half is in the LUKS header.
			out = append(out, Asset{
				Category: "disk_encryption", Component: "clevis-tang", Usage: "key_establishment",
				Algorithm: "ecdh", Parameter: "P-521", Source: name,
				Attrs: map[string]string{"role": "network_unlock", "count": strconv.Itoa(v.TangServers)},
			})
		}
		for _, kdf := range v.KDFs {
			out = append(out, Asset{
				Category: "disk_encryption", Component: "luks", Usage: "kdf",
				Algorithm: kdf, Source: name,
			})
		}
	}
	for _, m := range d.UnencryptedMounts {
		out = append(out, Asset{
			Category: "disk_encryption", Component: "filesystem", Usage: "symmetric",
			Algorithm: "none", Source: m, Attrs: map[string]string{"system": "true"},
		})
	}
	return out
}

// luksCipher splits a dm-crypt cipher spec ("aes-xts-plain64") into the
// algorithm, its key size and the mode. XTS uses two keys of half the
// volume key each.
func luksCipher(spec string, keyBits uint32) (alg, param, mode string) {
	parts := strings.Split(strings.ToLower(spec), "-")
	alg = parts[0]
	if len(parts) > 1 {
		mode = parts[1]
	}
	bits := keyBits
	if mode == "xts" {
		bits /= 2
	}
	if bits > 0 {
		param = strconv.FormatUint(uint64(bits), 10)
	}
	return alg, param, mode
}

// ConnectionAssets describes the node's own connection to the Bor
// server: the key exchange group negotiated last and the key of the
// agent's certificate, as the server recorded them.
func ConnectionAssets(tlsVersion, group, certKeyAlgorithm string) []Asset {
	var out []Asset
	const source = "connection to the Bor server"
	if group != "" {
		alg, param := tlsGroup(group)
		out = append(out, Asset{
			Category: "bor", Component: "bor-agent", Usage: "key_establishment",
			Algorithm: alg, Parameter: param, Source: source,
			Attrs: map[string]string{"name": group, "tls_version": tlsVersion},
		})
	}
	if certKeyAlgorithm != "" {
		alg, param := keyAlgorithm(certKeyAlgorithm)
		out = append(out, Asset{
			Category: "bor", Component: "bor-agent", Usage: "signature",
			Algorithm: alg, Parameter: param, Source: source,
			Attrs: map[string]string{"name": certKeyAlgorithm, "role": "client_certificate"},
		})
	}
	return out
}

// tlsGroup maps a TLS group as crypto/tls names it to an algorithm and
// parameter.
func tlsGroup(name string) (alg, param string) {
	switch n := strings.ToUpper(name); {
	case strings.Contains(n, "MLKEM"):
		return "mlkem", name
	case n == "X25519":
		return "x25519", "X25519"
	case n == "CURVEP256":
		return "ecdh", "P-256"
	case n == "CURVEP384":
		return "ecdh", "P-384"
	case n == "CURVEP521":
		return "ecdh", "P-521"
	}
	return "unknown", name
}

// keyAlgorithm maps a certificate key name ("ECDSA P-384", "RSA 3072",
// "ML-DSA-87", "Ed25519") to an algorithm and parameter.
func keyAlgorithm(name string) (alg, param string) {
	switch {
	case strings.HasPrefix(name, "ML-DSA-"):
		return "mldsa", name
	case strings.HasPrefix(name, "ECDSA "):
		return "ecdsa", strings.TrimPrefix(name, "ECDSA ")
	case strings.HasPrefix(name, "RSA "):
		return "rsa", strings.TrimPrefix(name, "RSA ")
	case name == "Ed25519":
		return "ed25519", "Ed25519"
	}
	return "unknown", name
}

// Flags are the asset attributes a fleet can be filtered by: assets
// reachable from the network and keys other trust derives from.
var Flags = []string{"network_exposed", "root_of_trust"}

// Filter returns the fleet limited to the nodes of one node group, to
// the assets carrying a flag, or both; an empty value does not limit.
// With a flag, nodes without such an asset are left out. The node
// groups offered stay those of the whole fleet.
func (f *Fleet) Filter(nodeGroup, flag string) *Fleet {
	if nodeGroup == "" && flag == "" {
		return f
	}
	nodes := []NodeInventory{}
	for i := range f.Nodes {
		n := f.Nodes[i]
		if nodeGroup != "" && !slices.Contains(n.NodeGroups, nodeGroup) {
			continue
		}
		if flag != "" {
			assets := []Asset{}
			for j := range n.Assets {
				if n.Assets[j].Attrs[flag] == "true" {
					assets = append(assets, n.Assets[j])
				}
			}
			if len(assets) == 0 {
				continue
			}
			n.Assets = assets
			n.Finish()
		}
		nodes = append(nodes, n)
	}
	out := NewFleet(nodes)
	out.NodeGroups = f.NodeGroups
	return out
}

// NewFleet summarises finished node inventories.
func NewFleet(nodes []NodeInventory) *Fleet {
	f := &Fleet{Nodes: nodes, Findings: []Finding{}, NodesByWorst: map[string]int{}, AssetsByStatus: map[string]int{}, NodeGroups: []string{}}
	for i := range nodes {
		for _, g := range nodes[i].NodeGroups {
			if !slices.Contains(f.NodeGroups, g) {
				f.NodeGroups = append(f.NodeGroups, g)
			}
		}
	}
	sort.Strings(f.NodeGroups)
	if f.Nodes == nil {
		f.Nodes = []NodeInventory{}
	}
	type key struct{ category, component, usage, algorithm, parameter string }
	found := map[key]*Finding{}
	for i := range nodes {
		n := &nodes[i]
		f.NodesByWorst[n.Worst]++
		seen := map[key]bool{}
		for j := range n.Assets {
			a := &n.Assets[j]
			f.AssetsByStatus[a.Status]++
			k := key{a.Category, a.Component, a.Usage, a.Algorithm, a.Parameter}
			fd := found[k]
			if fd == nil {
				fd = &Finding{Category: a.Category, Component: a.Component, Usage: a.Usage,
					Algorithm: a.Algorithm, Parameter: a.Parameter, Status: a.Status}
				found[k] = fd
			}
			fd.Assets++
			if !seen[k] {
				seen[k] = true
				fd.Nodes++
			}
		}
	}
	for _, fd := range found {
		fd.Remediation = RemediationFor(fd)
		f.Findings = append(f.Findings, *fd)
	}
	sort.Slice(f.Findings, func(i, j int) bool {
		a, b := f.Findings[i], f.Findings[j]
		if severity[a.Status] != severity[b.Status] {
			return severity[a.Status] > severity[b.Status]
		}
		if a.Nodes != b.Nodes {
			return a.Nodes > b.Nodes
		}
		return strings.Join([]string{a.Category, a.Component, a.Usage, a.Algorithm, a.Parameter}, "\x00") <
			strings.Join([]string{b.Category, b.Component, b.Usage, b.Algorithm, b.Parameter}, "\x00")
	})
	return f
}
