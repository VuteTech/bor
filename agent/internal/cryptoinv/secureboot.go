// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"crypto/x509"
	"encoding/binary"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const (
	efivarsDir    = "/sys/firmware/efi/efivars/"
	efiGlobalGUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
)

// UEFI variables holding the Secure Boot trust anchors.
var secureBootVars = []struct{ component, file string }{
	{"PK", "PK-" + efiGlobalGUID},
	{"KEK", "KEK-" + efiGlobalGUID},
	{"db", "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"},
	{"MOK", "MokListRT-605dab50-e046-4300-abb6-3dd810dd8b23"},
}

// efiCertX509GUID is EFI_CERT_X509_GUID in its on-disk byte order.
var efiCertX509GUID = [16]byte{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}

// SecureBoot reports the certificates firmware trusts to verify the boot
// chain: the platform key, key exchange keys, the signature database and
// the machine owner keys. They are roots of trust that an operating
// system update cannot replace.
func (c *Collector) SecureBoot(_ context.Context) []*pb.CryptoAsset {
	enabled := "unknown"
	if data, err := c.readFile(efivarsDir + "SecureBoot-" + efiGlobalGUID); err == nil && len(data) >= 5 {
		enabled = "false"
		if data[4] == 1 {
			enabled = "true"
		}
	}
	var assets []*pb.CryptoAsset
	for _, v := range secureBootVars {
		data, err := c.readFile(efivarsDir + v.file)
		if err != nil || len(data) < 4 {
			continue
		}
		// The first four bytes are the variable's attributes.
		for _, cert := range parseEFISignatureLists(data[4:]) {
			alg, param, attrs := describeCert(cert)
			attrs["root_of_trust"] = "true"
			attrs["secure_boot_enabled"] = enabled
			assets = append(assets, &pb.CryptoAsset{
				Category: CategorySecureBoot, Component: v.component,
				Usage: UsageSignature, Algorithm: alg, Parameter: param,
				Source: "UEFI variable " + v.component, Attrs: attrs,
			})
		}
	}
	return assets
}

// parseEFISignatureLists returns the X.509 certificates of a sequence of
// EFI_SIGNATURE_LIST structures. Hash entries are skipped.
func parseEFISignatureLists(data []byte) []*x509.Certificate {
	const listHeader = 28 // type GUID, list size, header size, signature size
	var certs []*x509.Certificate
	for len(data) >= listHeader {
		listSize := int(binary.LittleEndian.Uint32(data[16:]))
		headerSize := int(binary.LittleEndian.Uint32(data[20:]))
		sigSize := int(binary.LittleEndian.Uint32(data[24:]))
		if listSize < listHeader || listSize > len(data) {
			break
		}
		list := data[listHeader:listSize]
		isX509 := [16]byte(data[:16]) == efiCertX509GUID
		data = data[listSize:]
		if !isX509 || sigSize <= 16 || headerSize > len(list) {
			continue
		}
		// Each signature is the owner GUID followed by the certificate.
		for list = list[headerSize:]; len(list) >= sigSize; list = list[sigSize:] {
			if cert, err := x509.ParseCertificate(list[16:sigSize]); err == nil {
				certs = append(certs, cert)
			}
		}
	}
	return certs
}
