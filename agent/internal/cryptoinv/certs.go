// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"strconv"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Public key and signature algorithms the standard library may not name,
// by object identifier.
var certOIDs = map[string][2]string{
	"1.3.101.113":             {"ed448", "Ed448"},
	"2.16.840.1.101.3.4.3.17": {"mldsa", "ML-DSA-44"},
	"2.16.840.1.101.3.4.3.18": {"mldsa", "ML-DSA-65"},
	"2.16.840.1.101.3.4.3.19": {"mldsa", "ML-DSA-87"},
}

func oidAlgorithm(oid asn1.ObjectIdentifier) (alg, param string) {
	s := oid.String()
	if a, ok := certOIDs[s]; ok {
		return a[0], a[1]
	}
	// SLH-DSA parameter sets are 2.16.840.1.101.3.4.3.20 to .31.
	if rest, ok := strings.CutPrefix(s, "2.16.840.1.101.3.4.3."); ok {
		if n, err := strconv.Atoi(rest); err == nil && n >= 20 && n <= 31 {
			return "slhdsa", "SLH-DSA"
		}
	}
	return "unknown", "oid:" + s
}

// describeCert returns the public key algorithm and size or curve of a
// certificate, with its signature algorithm, expiry date and subject
// common name as attributes.
func describeCert(cert *x509.Certificate) (alg, param string, attrs map[string]string) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		alg, param = "rsa", strconv.Itoa(pub.N.BitLen())
	case *ecdsa.PublicKey:
		alg, param = "ecdsa", pub.Curve.Params().Name
	case ed25519.PublicKey:
		alg, param = "ed25519", "Ed25519"
	default:
		alg, param = "unknown", ""
		var spki struct {
			Algorithm pkix.AlgorithmIdentifier
			Key       asn1.BitString
		}
		if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err == nil {
			alg, param = oidAlgorithm(spki.Algorithm.Algorithm)
		}
	}
	sig := cert.SignatureAlgorithm.String()
	if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		var outer struct {
			TBS       asn1.RawValue
			Algorithm pkix.AlgorithmIdentifier
			Signature asn1.BitString
		}
		if _, err := asn1.Unmarshal(cert.Raw, &outer); err == nil {
			_, sig = oidAlgorithm(outer.Algorithm.Algorithm)
		}
	}
	attrs = map[string]string{
		"signature_algorithm": sig,
		"not_after":           cert.NotAfter.UTC().Format("2006-01-02"),
	}
	if cn := cert.Subject.CommonName; cn != "" {
		attrs["subject"] = cn
	}
	return alg, param, attrs
}

// parseCerts returns the certificates of a PEM bundle or a single DER
// certificate. Anything that does not parse is skipped.
func parseCerts(data []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			certs = append(certs, cert)
		}
	}
	if len(certs) == 0 {
		if cert, err := x509.ParseCertificate(data); err == nil {
			certs = append(certs, cert)
		}
	}
	return certs
}

// certAsset describes the first certificate of a file, or nil.
func (c *Collector) certAsset(category, component, path string, extra map[string]string) *pb.CryptoAsset {
	data, err := c.readFile(path)
	if err != nil {
		return nil
	}
	certs := parseCerts(data)
	if len(certs) == 0 {
		return nil
	}
	alg, param, attrs := describeCert(certs[0])
	for k, v := range extra {
		attrs[k] = v
	}
	return &pb.CryptoAsset{
		Category: category, Component: component,
		Usage: UsageSignature, Algorithm: alg, Parameter: param,
		Source: path, Attrs: attrs,
	}
}
