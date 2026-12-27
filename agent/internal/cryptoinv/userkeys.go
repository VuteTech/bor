// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"sort"
	"strconv"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// maxPasswdUsers bounds how many home directories are searched.
const maxPasswdUsers = 1000

// UserSSHKeys counts the public keys in the authorized_keys files of the
// local accounts, by key type. Only counts are reported: no key
// material, account names or file paths.
func (c *Collector) UserSSHKeys(_ context.Context) []*pb.CryptoAsset {
	data, err := c.readFile("/etc/passwd")
	if err != nil {
		return nil
	}
	type keyType struct{ alg, param string }
	counts := map[keyType]int{}
	homes := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || len(homes) >= maxPasswdUsers {
			continue
		}
		home := f[5]
		if home == "" || home == "/" || !strings.HasPrefix(home, "/") || homes[home] {
			continue
		}
		homes[home] = true
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			keys, err := c.readUserFile(home + "/.ssh/" + name)
			if err != nil {
				continue
			}
			for _, l := range strings.Split(string(keys), "\n") {
				if alg, param := parseAuthorizedKey(l); alg != "" {
					counts[keyType{alg, param}]++
				}
			}
		}
	}
	types := make([]keyType, 0, len(counts))
	for t := range counts {
		types = append(types, t)
	}
	sort.Slice(types, func(i, j int) bool {
		return types[i].alg+types[i].param < types[j].alg+types[j].param
	})
	assets := make([]*pb.CryptoAsset, 0, len(types))
	for _, t := range types {
		assets = append(assets, &pb.CryptoAsset{
			Category: CategorySSH, Component: "authorized_keys",
			Usage: UsageSignature, Algorithm: t.alg, Parameter: t.param,
			Source: "authorized_keys of local accounts",
			Attrs:  map[string]string{"role": "user_key", "count": strconv.Itoa(counts[t])},
		})
	}
	return assets
}

// parseAuthorizedKey reads one authorized_keys line, which may start
// with options, and returns the key algorithm and its size or curve.
func parseAuthorizedKey(line string) (alg, param string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", ""
	}
	f := strings.Fields(line)
	for i, field := range f {
		for _, prefix := range []string{"ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"} {
			if strings.HasPrefix(field, prefix) {
				return parseSSHPublicKey(strings.Join(f[i:], " "))
			}
		}
	}
	return "", ""
}
