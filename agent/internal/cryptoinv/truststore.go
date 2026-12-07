// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"sort"
	"strconv"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// UsageTrustAnchor marks certificate authorities the node trusts. Their
// algorithms are set by the authorities, not by the node.
const UsageTrustAnchor = "trust_anchor"

// caBundles are the system CA bundles by distribution family; several
// are links to the same file, so the first one found is read.
var caBundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Arch, Alpine
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // Fedora, RHEL
	"/etc/ssl/ca-bundle.pem",                            // openSUSE
	"/var/lib/ca-certificates/ca-bundle.pem",            // openSUSE
}

// TrustStore reports the certificate authorities in the system CA
// bundle as counts per key algorithm.
func (c *Collector) TrustStore(_ context.Context) []*pb.CryptoAsset {
	for _, bundle := range caBundles {
		data, err := c.readFile(bundle)
		if err != nil {
			continue
		}
		type keyType struct{ alg, param string }
		counts := map[keyType]int{}
		for _, cert := range parseCerts(data) {
			alg, param, _ := describeCert(cert)
			counts[keyType{alg, param}]++
		}
		if len(counts) == 0 {
			continue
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
				Category: CategoryTLS, Component: "ca-certificates",
				Usage: UsageTrustAnchor, Algorithm: t.alg, Parameter: t.param,
				Source: bundle,
				Attrs:  map[string]string{"role": "trust_anchor", "count": strconv.Itoa(counts[t])},
			})
		}
		return assets
	}
	return nil
}
