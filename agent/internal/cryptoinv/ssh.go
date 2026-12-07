// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"sort"
	"strconv"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

var opensshPackages = []struct{ component, pkg string }{
	{"sshd", "openssh-server"},
	{"sshd", "openssh"},
}

// OpenSSH reports the SSH server: package version, host keys, the key
// exchange algorithms it offers and the addresses it listens on.
func (c *Collector) OpenSSH(ctx context.Context) []*pb.CryptoAsset {
	var assets []*pb.CryptoAsset
	product, version := "", ""
	if v := c.packageVersions(ctx, opensshPackages); len(v) > 0 {
		product, version = v[0].pkg, v[0].version
	}
	for _, path := range c.glob("/etc/ssh/ssh_host_*_key.pub") {
		data, err := c.readFile(path)
		if err != nil {
			continue
		}
		alg, param := parseSSHPublicKey(string(data))
		if alg == "" {
			continue
		}
		assets = append(assets, &pb.CryptoAsset{
			Category: CategorySSH, Component: "sshd", Product: product, Version: version,
			Usage: UsageSignature, Algorithm: alg, Parameter: param, Source: path,
			Attrs: map[string]string{"role": "host_key"},
		})
	}

	conf := parseSSHDConfig(c.run(ctx, "sshd", "-T"))
	listen := strings.Join(conf["listenaddress"], " ")
	exposed := "false"
	for _, a := range conf["listenaddress"] {
		if !isLoopback(a) {
			exposed = "true"
		}
	}
	for _, kex := range conf["kexalgorithms"] {
		alg, param := normalizeSSHKex(kex)
		attrs := map[string]string{"name": kex}
		if listen != "" {
			attrs["listen"] = listen
			attrs["network_exposed"] = exposed
		}
		assets = append(assets, &pb.CryptoAsset{
			Category: CategorySSH, Component: "sshd", Product: product, Version: version,
			Usage: UsageKeyEstablishment, Algorithm: alg, Parameter: param,
			Source: "sshd -T", Attrs: attrs,
		})
	}
	return assets
}

// parseSSHDConfig reads `sshd -T` output: lowercase keywords with values;
// comma-separated lists and repeated keywords both become value lists.
func parseSSHDConfig(out string) map[string][]string {
	conf := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		switch key {
		case "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms":
			conf[key] = append(conf[key], strings.Split(value, ",")...)
		case "listenaddress":
			conf[key] = append(conf[key], value)
		}
	}
	for _, v := range conf {
		sort.Strings(v)
	}
	return conf
}

func isLoopback(addr string) bool {
	host := addr
	if i := strings.LastIndex(addr, ":"); i >= 0 && !strings.HasSuffix(addr, "]") {
		host = addr[:i]
	}
	host = strings.Trim(host, "[]")
	return strings.HasPrefix(host, "127.") || host == "::1" || host == "localhost"
}

// normalizeSSHKex maps an SSH key exchange name to an algorithm and
// parameter.
func normalizeSSHKex(name string) (alg, param string) {
	n := strings.TrimSuffix(name, "@openssh.com")
	switch {
	case strings.HasPrefix(n, "mlkem"):
		return "mlkem", strings.SplitN(n, "-", 2)[0]
	case strings.HasPrefix(n, "sntrup"):
		return "sntrup", strings.SplitN(n, "-", 2)[0]
	case strings.HasPrefix(n, "curve25519"):
		return "x25519", "X25519"
	case strings.HasPrefix(n, "curve448"):
		return "x448", "X448"
	case strings.HasPrefix(n, "ecdh-sha2-nistp"):
		return "ecdh", "P-" + strings.TrimPrefix(n, "ecdh-sha2-nistp")
	case strings.HasPrefix(n, "diffie-hellman-group-exchange"):
		return "dh", "gex" + sha1Suffix(n)
	case strings.HasPrefix(n, "diffie-hellman-group"):
		bits := map[string]string{"1": "1024", "14": "2048", "15": "3072", "16": "4096", "17": "6144", "18": "8192"}
		group := strings.TrimPrefix(n, "diffie-hellman-group")
		group, _, _ = strings.Cut(group, "-")
		if b, ok := bits[group]; ok {
			return "dh", b + sha1Suffix(n)
		}
		return "dh", n
	case strings.HasPrefix(n, "ext-info") || strings.HasPrefix(n, "kex-strict"):
		return "extension", n
	default:
		return "unknown", name
	}
}

func sha1Suffix(name string) string {
	if strings.HasSuffix(name, "-sha1") {
		return "-sha1"
	}
	return ""
}

// parseSSHPublicKey reads an OpenSSH public key line ("type base64
// comment") and returns the key algorithm and its size or curve.
func parseSSHPublicKey(line string) (alg, param string) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return "", ""
	}
	typ := strings.TrimPrefix(f[0], "sk-")
	switch {
	case strings.HasPrefix(typ, "ssh-ed25519"):
		return "ed25519", "Ed25519"
	case strings.HasPrefix(typ, "ssh-ed448"):
		return "ed448", "Ed448"
	case strings.HasPrefix(typ, "ecdsa-sha2-nistp"):
		curve := strings.TrimPrefix(typ, "ecdsa-sha2-nistp")
		curve, _, _ = strings.Cut(curve, "@")
		return "ecdsa", "P-" + curve
	case typ == "ssh-dss":
		return "dsa", "1024"
	case typ == "ssh-rsa":
		blob, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil {
			return "rsa", ""
		}
		if bits := rsaBits(blob); bits > 0 {
			return "rsa", strconv.Itoa(bits)
		}
		return "rsa", ""
	default:
		return "unknown", f[0]
	}
}

// rsaBits reads the modulus size of an ssh-rsa key blob: string type,
// mpint e, mpint n.
func rsaBits(blob []byte) int {
	var fields [3][]byte
	for i := range fields {
		if len(blob) < 4 {
			return 0
		}
		n := int64(binary.BigEndian.Uint32(blob))
		if n > int64(len(blob)-4) {
			return 0
		}
		fields[i], blob = blob[4:4+n], blob[4+n:]
	}
	return new(big.Int).SetBytes(fields[2]).BitLen()
}
