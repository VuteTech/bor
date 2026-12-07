// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"encoding/binary"
	"sort"
	"strconv"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const keytabPath = "/etc/krb5.keytab"

// Kerberos encryption types by number (keytab) and by name (krb5.conf).
var krbEnctypeNames = map[uint16]string{
	1: "des-cbc-crc", 2: "des-cbc-md4", 3: "des-cbc-md5", 16: "des3-cbc-sha1",
	17: "aes128-cts-hmac-sha1-96", 18: "aes256-cts-hmac-sha1-96",
	19: "aes128-cts-hmac-sha256-128", 20: "aes256-cts-hmac-sha384-192",
	23: "rc4-hmac", 24: "rc4-hmac-exp",
	25: "camellia128-cts-cmac", 26: "camellia256-cts-cmac",
}

// normalizeEnctype maps a Kerberos encryption type or family name to a
// cipher and key size in bits.
func normalizeEnctype(name string) (alg, param string) {
	n := strings.ToLower(name)
	switch {
	case strings.HasPrefix(n, "aes256"):
		return "aes", "256"
	case strings.HasPrefix(n, "aes"): // aes128 and the "aes" family
		return "aes", "128"
	case strings.HasPrefix(n, "camellia256"):
		return "camellia", "256"
	case strings.HasPrefix(n, "camellia"):
		return "camellia", "128"
	case strings.HasPrefix(n, "rc4"), strings.HasPrefix(n, "arcfour"):
		return "rc4", ""
	case strings.HasPrefix(n, "des3"):
		return "3des", ""
	case strings.HasPrefix(n, "des"):
		return "des", ""
	}
	return "unknown", name
}

// Kerberos reports the encryption types krb5.conf permits and the
// encryption types of the keys in the host keytab. Principal names and
// keys are not read out.
func (c *Collector) Kerberos(_ context.Context) []*pb.CryptoAsset {
	var assets []*pb.CryptoAsset
	files := append([]string{"/etc/krb5.conf"}, c.glob("/etc/krb5.conf.d/*")...)
	for _, path := range files {
		data, err := c.readFile(path)
		if err != nil {
			continue
		}
		for _, e := range parseKrb5Enctypes(string(data)) {
			alg, param := normalizeEnctype(e.name)
			assets = append(assets, &pb.CryptoAsset{
				Category: CategoryKerberos, Component: "krb5",
				Usage: UsageSymmetric, Algorithm: alg, Parameter: param,
				Source: path, Attrs: map[string]string{"name": e.name, "setting": e.setting},
			})
		}
	}
	if data, err := c.readFile(keytabPath); err == nil {
		counts := keytabEnctypes(data)
		types := make([]int, 0, len(counts))
		for t := range counts {
			types = append(types, int(t))
		}
		sort.Ints(types)
		for _, t := range types {
			name, ok := krbEnctypeNames[uint16(t)] //nolint:gosec // G115: t came from a uint16
			if !ok {
				name = "enctype " + strconv.Itoa(t)
			}
			alg, param := normalizeEnctype(name)
			assets = append(assets, &pb.CryptoAsset{
				Category: CategoryKerberos, Component: "keytab",
				Usage: UsageSymmetric, Algorithm: alg, Parameter: param,
				Source: keytabPath,
				Attrs:  map[string]string{"name": name, "count": strconv.Itoa(counts[uint16(t)])}, //nolint:gosec // G115: as above
			})
		}
	}
	return assets
}

type krbEnctype struct{ setting, name string }

// parseKrb5Enctypes returns the encryption types listed by the enctype
// settings of a krb5.conf. Entries removed with "-" and the DEFAULT
// keyword are skipped.
func parseKrb5Enctypes(text string) []krbEnctype {
	var out []krbEnctype
	seen := map[krbEnctype]bool{}
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		switch key {
		case "permitted_enctypes", "default_tkt_enctypes", "default_tgs_enctypes":
		default:
			continue
		}
		for _, name := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' }) {
			if strings.HasPrefix(name, "-") || strings.EqualFold(name, "DEFAULT") {
				continue
			}
			e := krbEnctype{key, strings.TrimPrefix(name, "+")}
			if !seen[e] {
				seen[e] = true
				out = append(out, e)
			}
		}
	}
	return out
}

// keytabEnctypes counts the keys of a keytab (file format 0x0502) by
// encryption type.
func keytabEnctypes(data []byte) map[uint16]int {
	if len(data) < 2 || data[0] != 5 || data[1] != 2 {
		return nil
	}
	counts := map[uint16]int{}
	data = data[2:]
	for len(data) >= 4 {
		size := int(int32(binary.BigEndian.Uint32(data))) //nolint:gosec // G115: the format stores a signed size
		data = data[4:]
		if size < 0 { // a deleted entry
			size = -size
			if size > len(data) {
				break
			}
			data = data[size:]
			continue
		}
		if size == 0 || size > len(data) {
			break
		}
		if t, ok := keytabEntryEnctype(data[:size]); ok {
			counts[t]++
		}
		data = data[size:]
	}
	return counts
}

// keytabEntryEnctype reads the key type of one keytab entry: component
// count, realm, components, name type, timestamp, key version, key type.
func keytabEntryEnctype(e []byte) (uint16, bool) {
	if len(e) < 2 {
		return 0, false
	}
	components := int(binary.BigEndian.Uint16(e))
	e = e[2:]
	for i := 0; i <= components; i++ { // the realm, then each component
		if len(e) < 2 {
			return 0, false
		}
		n := int(binary.BigEndian.Uint16(e))
		if n > len(e)-2 {
			return 0, false
		}
		e = e[2+n:]
	}
	const fixed = 4 + 4 + 1 // name type, timestamp, key version
	if len(e) < fixed+2 {
		return 0, false
	}
	return binary.BigEndian.Uint16(e[fixed:]), true
}
