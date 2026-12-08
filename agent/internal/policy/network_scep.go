// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
)

func init() {
	// SCEP messages are CMS. The library defaults to DES and SHA-1;
	// AES-256 and SHA-256 are what RFC 8894 asks servers to support.
	pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES256CBC
	_ = pkcs7.SetDefaultDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
}

// scepEnroll obtains a certificate through SCEP. The messages are made
// and read on the node, which holds the key; the Bor server only passes
// them on to the service the policy names.
func (n *networkSync) scepEnroll(ctx context.Context, cd *networkCertDesired, key crypto.Signer, req *x509.CertificateRequest) (certPEM, chainPEM []byte, err error) {
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("SCEP needs an RSA key")
	}
	if n.deps.ScepRelay == nil {
		return nil, nil, errors.New("the Bor server cannot be asked")
	}
	relay := func(op string, msg []byte) ([]byte, error) {
		return n.deps.ScepRelay(ctx, cd.policyID, cd.def.GetName(), op, msg)
	}
	caRaw, err := relay("GetCACert", nil)
	if err != nil {
		return nil, nil, fmt.Errorf("SCEP service: %w", err)
	}
	// A service with one certificate sends it as it is, one with more
	// sends them in a CMS message.
	var caCerts []*x509.Certificate
	if single, perr := x509.ParseCertificate(caRaw); perr == nil {
		caCerts = []*x509.Certificate{single}
	} else {
		caCerts, err = scep.CACerts(caRaw)
	}
	if err != nil || len(caCerts) == 0 {
		return nil, nil, errors.New("the SCEP service did not send its CA certificate")
	}
	if want := strings.ToLower(strings.ReplaceAll(cd.def.GetScepCaFingerprint(), ":", "")); want != "" {
		found := false
		for _, c := range caCerts {
			sum := sha256.Sum256(c.Raw)
			found = found || hex.EncodeToString(sum[:]) == want
		}
		if !found {
			return nil, nil, errors.New("the CA certificate of the SCEP service does not have the fingerprint the policy names")
		}
	}

	csrDER, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: *req, ChallengePassword: cd.def.GetScepChallenge(),
	}, rsaKey)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, nil, err
	}
	// The request is signed with a short-lived certificate over the same
	// key, as the protocol asks for a first enrolment.
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	now := n.deps.Now()
	selfTmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: req.Subject.CommonName},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	selfDER, err := x509.CreateCertificate(rand.Reader, selfTmpl, selfTmpl, rsaKey.Public(), rsaKey)
	if err != nil {
		return nil, nil, err
	}
	selfCert, err := x509.ParseCertificate(selfDER)
	if err != nil {
		return nil, nil, err
	}
	msg, err := scep.NewCSRRequest(csr, &scep.PKIMessage{
		MessageType: scep.PKCSReq, Recipients: caCerts, SignerKey: rsaKey, SignerCert: selfCert,
	}, scep.WithCertsSelector(scep.EnciphermentCertsSelector()))
	if err != nil {
		// A service with one certificate for everything does not mark
		// it for encryption.
		msg, err = scep.NewCSRRequest(csr, &scep.PKIMessage{
			MessageType: scep.PKCSReq, Recipients: caCerts[:1], SignerKey: rsaKey, SignerCert: selfCert,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("cannot make the SCEP request: %w", err)
		}
	}
	respRaw, err := relay("PKIOperation", msg.Raw)
	if err != nil {
		return nil, nil, fmt.Errorf("SCEP service: %w", err)
	}
	resp, err := scep.ParsePKIMessage(respRaw, scep.WithCACerts(caCerts))
	if err != nil {
		return nil, nil, fmt.Errorf("the answer of the SCEP service cannot be read: %w", err)
	}
	if resp.CertRepMessage == nil {
		return nil, nil, errors.New("the SCEP service did not answer the request")
	}
	switch resp.PKIStatus {
	case scep.SUCCESS:
	case scep.PENDING:
		return nil, nil, errors.New("the request waits for approval at the certificate authority")
	default:
		return nil, nil, fmt.Errorf("the certificate authority refused the request (%s)", resp.FailInfo)
	}
	if err := resp.DecryptPKIEnvelope(selfCert, rsaKey); err != nil {
		return nil, nil, fmt.Errorf("the answer of the SCEP service cannot be decrypted: %w", err)
	}
	if resp.Certificate == nil {
		return nil, nil, errors.New("the answer of the SCEP service holds no certificate")
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: resp.Certificate.Raw})
	for _, c := range caCerts {
		if c.IsCA {
			chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
	}
	return certPEM, chainPEM, nil
}
