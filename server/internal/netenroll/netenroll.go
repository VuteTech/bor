// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package netenroll obtains device certificates for nodes from the
// organisation's certificate authority: as an EST client (RFC 7030),
// and by passing on the SCEP messages (RFC 8894) a node makes.
package netenroll

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/VuteTech/Bor/server/pkg/outboundtls"
	"github.com/smallstep/pkcs7"
)

const (
	// maxBody bounds what is read from, and sent to, a CA service.
	maxBody = 1 << 20
	timeout = 45 * time.Second
)

// ErrPending is returned when the CA accepted a request but has not
// issued the certificate yet.
var ErrPending = errors.New("the request waits for approval at the certificate authority")

// client returns an HTTP client that validates the service against
// roots (the system's certificate authorities when nil) and follows no
// redirects, so a request never leaves the address the policy names.
func client(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:       outboundtls.Observe(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, "Device certificate authority"),
			Proxy:                 http.ProxyFromEnvironment,
			ResponseHeaderTimeout: timeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func readBody(resp *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBody {
		return nil, errors.New("the answer is too large")
	}
	return body, nil
}

// certsOnly decodes the base64 PKCS#7 "certs-only" body EST answers
// with.
func certsOnly(body []byte) ([]*x509.Certificate, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, string(body))
	der, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("the answer is not base64: %w", err)
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, fmt.Errorf("the answer is not a PKCS#7 message: %w", err)
	}
	if len(p7.Certificates) == 0 {
		return nil, errors.New("the answer holds no certificate")
	}
	return p7.Certificates, nil
}

// ESTEnroll sends a certificate request to an EST service and returns
// the certificate and the CA certificates of the service. baseURL is
// the address up to and without the operation, for example
// https://ca.example.org/.well-known/est .
func ESTEnroll(ctx context.Context, baseURL string, roots *x509.CertPool, username, password string, csrDER []byte) (cert *x509.Certificate, chain []*x509.Certificate, err error) {
	base := strings.TrimRight(baseURL, "/")
	hc := client(roots)

	body := base64.StdEncoding.EncodeToString(csrDER)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/simpleenroll", strings.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/pkcs10")
	req.Header.Set("Content-Transfer-Encoding", "base64")
	if username != "" {
		req.SetBasicAuth(username, password)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("EST service: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := readBody(resp)
	if err != nil {
		return nil, nil, fmt.Errorf("EST service: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusAccepted:
		return nil, nil, ErrPending
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, nil, errors.New("the EST service refused the server's credentials")
	default:
		return nil, nil, fmt.Errorf("the EST service answered %s", resp.Status)
	}
	certs, err := certsOnly(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("EST service: %w", err)
	}
	cert = certs[0]

	// The CA certificates are a convenience for the node; without them
	// the certificate is still good.
	creq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/cacerts", http.NoBody)
	if err == nil {
		if cresp, cerr := hc.Do(creq); cerr == nil {
			defer func() { _ = cresp.Body.Close() }()
			if craw, rerr := readBody(cresp); rerr == nil && cresp.StatusCode == http.StatusOK {
				chain, _ = certsOnly(craw)
			}
		}
	}
	return cert, chain, nil
}

// SCEPRelay passes one SCEP operation to a service and returns its
// answer unchanged. The messages are made and read by the node.
func SCEPRelay(ctx context.Context, serviceURL string, roots *x509.CertPool, operation string, message []byte) (body []byte, contentType string, err error) {
	u, err := url.Parse(serviceURL)
	if err != nil {
		return nil, "", errors.New("invalid SCEP address")
	}
	q := u.Query()
	var req *http.Request
	switch operation {
	case "GetCACert":
		q.Set("operation", "GetCACert")
		q.Set("message", "bor")
		u.RawQuery = q.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	case "PKIOperation":
		if len(message) == 0 || len(message) > maxBody {
			return nil, "", errors.New("invalid SCEP message")
		}
		q.Set("operation", "PKIOperation")
		u.RawQuery = q.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(message))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-pki-message")
		}
	default:
		return nil, "", errors.New("unknown SCEP operation")
	}
	if err != nil {
		return nil, "", err
	}
	resp, err := client(roots).Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("SCEP service: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err = readBody(resp)
	if err != nil {
		return nil, "", fmt.Errorf("SCEP service: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("the SCEP service answered %s", resp.Status)
	}
	return body, resp.Header.Get("Content-Type"), nil
}

// EncodeCerts renders certificates as PEM.
func EncodeCerts(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		if c != nil {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
	}
	return out
}

var placeholderRE = regexp.MustCompile(`\$\{([a-z_]+)\}`)

// MatchTemplate reports whether value is what template gives for a
// node. known holds the placeholder values the server is sure of; any
// other placeholder stands for a host-name-like string the node fills
// in. This keeps a node from asking for a name the policy does not
// give it.
func MatchTemplate(template, value string, known map[string]string) bool {
	var re strings.Builder
	re.WriteString("^")
	last := 0
	for _, m := range placeholderRE.FindAllStringSubmatchIndex(template, -1) {
		re.WriteString(regexp.QuoteMeta(template[last:m[0]]))
		if v, ok := known[template[m[2]:m[3]]]; ok && v != "" {
			re.WriteString(regexp.QuoteMeta(v))
		} else {
			re.WriteString(`[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?`)
		}
		last = m[1]
	}
	re.WriteString(regexp.QuoteMeta(template[last:]))
	re.WriteString("$")
	ok, err := regexp.MatchString(re.String(), value)
	return err == nil && ok
}
