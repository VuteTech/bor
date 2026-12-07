// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// rpmKeySep separates the fields of the rpm query below.
const rpmKeySep = "@@BOR-KEY@@"

// SigningKeys reports the package signing keys the package managers
// trust: the rpm keyring, the apt keyrings and keys named by signed-by
// in apt sources, the apk keys and the keys of the system Flatpak
// remotes. Only the algorithm and size of each primary key are reported.
func (c *Collector) SigningKeys(ctx context.Context) []*pb.CryptoAsset {
	var assets []*pb.CryptoAsset
	out := c.run(ctx, "rpm", "-q", "gpg-pubkey", "--qf", "%{VERSION}-%{RELEASE}"+rpmKeySep+"%{SUMMARY}"+rpmKeySep+"%{DESCRIPTION}"+rpmKeySep+"\n")
	parts := strings.Split(out, rpmKeySep)
	for i := 0; i+2 < len(parts); i += 3 {
		id := strings.TrimSpace(parts[i])
		for _, k := range parseOpenPGPKeys([]byte(parts[i+2])) {
			assets = append(assets, signingAsset("rpm", "rpm gpg-pubkey-"+id, k,
				map[string]string{"key_id": id, "summary": strings.TrimSpace(parts[i+1])}))
		}
	}

	files := map[string]bool{}
	for _, pattern := range []string{"/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d/*", "/etc/apt/keyrings/*"} {
		for _, f := range c.glob(pattern) {
			files[f] = true
		}
	}
	for _, src := range c.glob("/etc/apt/sources.list.d/*") {
		data, err := c.readFile(src)
		if err != nil {
			continue
		}
		for _, f := range signedByPaths(string(data)) {
			files[f] = true
		}
	}
	for f := range files {
		data, err := c.readFile(f)
		if err != nil {
			continue
		}
		for _, k := range parseOpenPGPKeys(data) {
			assets = append(assets, signingAsset("apt", f, k, map[string]string{"keyring": filepath.Base(f)}))
		}
	}
	for _, f := range c.glob("/etc/apk/keys/*.pub") {
		data, err := c.readFile(f)
		if err != nil {
			continue
		}
		if k, ok := parsePEMPublicKey(data); ok {
			assets = append(assets, signingAsset("apk", f, k, map[string]string{"keyring": filepath.Base(f)}))
		}
	}
	// Flatpak keeps the keys of a remote next to the repository
	// configuration; remotes without signature checking have none.
	for _, f := range c.glob("/var/lib/flatpak/repo/*.trustedkeys.gpg") {
		data, err := c.readFile(f)
		if err != nil {
			continue
		}
		remote := strings.TrimSuffix(filepath.Base(f), ".trustedkeys.gpg")
		for _, k := range parseOpenPGPKeys(data) {
			assets = append(assets, signingAsset("flatpak", f, k, map[string]string{"remote": remote}))
		}
	}
	return assets
}

// parsePEMPublicKey reads a PEM public key, the format of apk keys.
func parsePEMPublicKey(data []byte) (openPGPKey, bool) {
	block, _ := pem.Decode(data)
	if block == nil {
		return openPGPKey{}, false
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return openPGPKey{}, false
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return openPGPKey{"rsa", strconv.Itoa(k.N.BitLen())}, true
	case *ecdsa.PublicKey:
		return openPGPKey{"ecdsa", k.Curve.Params().Name}, true
	case ed25519.PublicKey:
		return openPGPKey{"ed25519", "Ed25519"}, true
	}
	return openPGPKey{"unknown", ""}, true
}

func signingAsset(component, source string, k openPGPKey, attrs map[string]string) *pb.CryptoAsset {
	attrs["root_of_trust"] = "true"
	return &pb.CryptoAsset{
		Category: CategoryCodeSigning, Component: component,
		Usage: UsageSignature, Algorithm: k.algorithm, Parameter: k.parameter,
		Source: source, Attrs: attrs,
	}
}

var signedByRe = regexp.MustCompile(`(?i)signed-by[=:]\s*([^\s\]]+)`)

// signedByPaths returns the key files named by signed-by in an apt
// sources file (one-line or deb822 format).
func signedByPaths(text string) []string {
	var paths []string
	for _, m := range signedByRe.FindAllStringSubmatch(text, -1) {
		for _, p := range strings.Split(m[1], ",") {
			if strings.HasPrefix(p, "/") {
				paths = append(paths, p)
			}
		}
	}
	return paths
}

type openPGPKey struct{ algorithm, parameter string }

// parseOpenPGPKeys returns the primary public keys of an OpenPGP keyring,
// binary or ASCII-armored (several armored blocks are allowed).
func parseOpenPGPKeys(data []byte) []openPGPKey {
	if bytes.Contains(data, []byte("-----BEGIN PGP")) {
		var keys []openPGPKey
		for _, block := range dearmor(data) {
			keys = append(keys, parseOpenPGPPackets(block)...)
		}
		return keys
	}
	return parseOpenPGPPackets(data)
}

// dearmor decodes every ASCII-armored block in data.
func dearmor(data []byte) [][]byte {
	var blocks [][]byte
	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(strings.TrimSpace(lines[i]), "-----BEGIN PGP") {
			continue
		}
		// Skip armor headers up to the blank line.
		j := i + 1
		for j < len(lines) && strings.TrimSpace(lines[j]) != "" && strings.Contains(lines[j], ":") {
			j++
		}
		var b64 strings.Builder
		for j++; j < len(lines); j++ {
			l := strings.TrimSpace(lines[j])
			if strings.HasPrefix(l, "-----END PGP") || strings.HasPrefix(l, "=") {
				break
			}
			b64.WriteString(l)
		}
		if raw, err := base64.StdEncoding.DecodeString(b64.String()); err == nil {
			blocks = append(blocks, raw)
		}
		i = j
	}
	return blocks
}

// parseOpenPGPPackets walks OpenPGP packets and describes each primary
// public key packet (tag 6).
func parseOpenPGPPackets(data []byte) []openPGPKey {
	var keys []openPGPKey
	for len(data) > 0 {
		tag, body, rest, ok := nextPacket(data)
		if !ok {
			break
		}
		if tag == 6 {
			if k, ok := describePublicKey(body); ok {
				keys = append(keys, k)
			}
		}
		data = rest
	}
	return keys
}

func nextPacket(data []byte) (tag int, body, rest []byte, ok bool) {
	b := data[0]
	if b&0x80 == 0 {
		return 0, nil, nil, false
	}
	var length, hdr int
	if b&0x40 == 0 { // old format
		tag = int(b>>2) & 0x0f
		switch b & 3 {
		case 0:
			if len(data) < 2 {
				return 0, nil, nil, false
			}
			length, hdr = int(data[1]), 2
		case 1:
			if len(data) < 3 {
				return 0, nil, nil, false
			}
			length, hdr = int(binary.BigEndian.Uint16(data[1:])), 3
		case 2:
			if len(data) < 5 {
				return 0, nil, nil, false
			}
			length, hdr = int(binary.BigEndian.Uint32(data[1:])), 5
		default:
			return 0, nil, nil, false
		}
	} else { // new format
		tag = int(b & 0x3f)
		if len(data) < 2 {
			return 0, nil, nil, false
		}
		switch o := int(data[1]); {
		case o < 192:
			length, hdr = o, 2
		case o < 224:
			if len(data) < 3 {
				return 0, nil, nil, false
			}
			length, hdr = (o-192)<<8+int(data[2])+192, 3
		case o == 255:
			if len(data) < 6 {
				return 0, nil, nil, false
			}
			length, hdr = int(binary.BigEndian.Uint32(data[2:])), 6
		default: // partial lengths are not used for keys
			return 0, nil, nil, false
		}
	}
	if length < 0 || hdr+length > len(data) {
		return 0, nil, nil, false
	}
	return tag, data[hdr : hdr+length], data[hdr+length:], true
}

// Curve OIDs used in OpenPGP ECC keys.
var openPGPCurves = map[string]string{
	"2a8648ce3d030107":     "P-256",
	"2b81040022":           "P-384",
	"2b81040023":           "P-521",
	"2b06010401da470f01":   "Ed25519",
	"2b060104019755010501": "Curve25519",
	"2b2403030208010107":   "brainpoolP256r1",
	"2b240303020801010b":   "brainpoolP384r1",
	"2b240303020801010d":   "brainpoolP512r1",
}

// describePublicKey reads the version, algorithm and size or curve of a
// public key packet.
func describePublicKey(body []byte) (openPGPKey, bool) {
	if len(body) < 6 {
		return openPGPKey{}, false
	}
	var algo byte
	var material []byte
	switch body[0] {
	case 3:
		if len(body) < 8 {
			return openPGPKey{}, false
		}
		algo, material = body[7], body[8:]
	case 4:
		algo, material = body[5], body[6:]
	case 5, 6:
		if len(body) < 10 {
			return openPGPKey{}, false
		}
		algo, material = body[5], body[10:]
	default:
		return openPGPKey{}, false
	}
	mpiBits := func() string {
		if len(material) < 2 {
			return ""
		}
		return strconv.Itoa(int(binary.BigEndian.Uint16(material)))
	}
	curve := func() string {
		if len(material) < 1 || int(material[0])+1 > len(material) {
			return ""
		}
		oid := hex.EncodeToString(material[1 : 1+int(material[0])])
		if name, ok := openPGPCurves[oid]; ok {
			return name
		}
		return "oid:" + oid
	}
	switch algo {
	case 1, 2, 3:
		return openPGPKey{"rsa", mpiBits()}, true
	case 16:
		return openPGPKey{"elgamal", mpiBits()}, true
	case 17:
		return openPGPKey{"dsa", mpiBits()}, true
	case 18:
		return openPGPKey{"ecdh", curve()}, true
	case 19:
		return openPGPKey{"ecdsa", curve()}, true
	case 22:
		return openPGPKey{"ed25519", curve()}, true
	case 25:
		return openPGPKey{"x25519", "X25519"}, true
	case 26:
		return openPGPKey{"x448", "X448"}, true
	case 27:
		return openPGPKey{"ed25519", "Ed25519"}, true
	case 28:
		return openPGPKey{"ed448", "Ed448"}, true
	case 30:
		return openPGPKey{"mldsa", "ML-DSA-65+Ed25519"}, true
	case 31:
		return openPGPKey{"mldsa", "ML-DSA-87+Ed448"}, true
	case 32, 33, 34:
		return openPGPKey{"slhdsa", "algorithm " + strconv.Itoa(int(algo))}, true
	default:
		return openPGPKey{"unknown", "algorithm " + strconv.Itoa(int(algo))}, true
	}
}
