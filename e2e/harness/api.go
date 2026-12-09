// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package harness

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"time"
)

// API is a REST client for the Bor web API, signed in as one user.
type API struct {
	base string
	http *http.Client
}

// NewAPI returns a client for base (https://host:port) that trusts only
// the server's own CA, given as PEM.
func NewAPI(base string, caPEM []byte) (*API, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("the server CA is not a PEM certificate")
	}
	return &API{
		base: base,
		http: &http.Client{
			Jar:     jar,
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			},
		},
	}, nil
}

// APIError is a non-2xx response.
type APIError struct {
	Method, Path string
	Status       int
	Body         string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Body)
}

// Do sends a request with a JSON body (nil for none) and decodes a JSON
// response into out (nil to discard). State-changing requests carry the
// CSRF token from the bor_csrf cookie.
func (a *API) Do(ctx context.Context, method, path string, body, out any) error {
	return a.DoWithHeaders(ctx, method, path, nil, body, out)
}

// DoWithHeaders is Do with extra request headers.
func (a *API) DoWithHeaders(ctx context.Context, method, path string, headers map[string]string, body, out any) error {
	var rd io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if method != http.MethodGet {
		u, _ := url.Parse(a.base)
		for _, c := range a.http.Jar.Cookies(u) {
			if c.Name == "bor_csrf" {
				req.Header.Set("X-CSRF-Token", c.Value)
			}
		}
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{Method: method, Path: path, Status: resp.StatusCode, Body: string(data)}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s %s: decode response: %w", method, path, err)
		}
	}
	return nil
}

// Login signs in with a username and password.
func (a *API) Login(ctx context.Context, username, password string) error {
	return a.Do(ctx, http.MethodPost, "/api/v1/auth/login",
		map[string]string{"username": username, "password": password}, nil)
}

// Group is a node group.
type Group struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// CreateGroup creates a node group.
func (a *API) CreateGroup(ctx context.Context, name string) (*Group, error) {
	var g Group
	err := a.Do(ctx, http.MethodPost, "/api/v1/node-groups",
		map[string]string{"name": name, "description": "end-to-end test"}, &g)
	return &g, err
}

// EnrollmentToken creates a one-time enrollment token for a group.
func (a *API) EnrollmentToken(ctx context.Context, groupID string) (string, error) {
	var tok struct {
		Token string `json:"token"`
	}
	if err := a.Do(ctx, http.MethodPost, "/api/v1/node-groups/"+groupID+"/tokens", nil, &tok); err != nil {
		return "", err
	}
	return tok.Token, nil
}

// Policy is a Bor policy.
type Policy struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Type  string `json:"type"`
	State string `json:"state"`
}

// CreateReleasedPolicy creates a policy of type with content (marshalled to
// the JSON the policy editor stores) and releases it.
func (a *API) CreateReleasedPolicy(ctx context.Context, name, typ string, content any) (*Policy, error) {
	raw, err := json.Marshal(content)
	if err != nil {
		return nil, err
	}
	var p Policy
	if err := a.Do(ctx, http.MethodPost, "/api/v1/policies/all", map[string]string{
		"name": name, "description": "end-to-end test", "type": typ, "content": string(raw),
	}, &p); err != nil {
		return nil, err
	}
	if err := a.Do(ctx, http.MethodPut, "/api/v1/policies/all/"+p.ID+"/state",
		map[string]string{"state": "released"}, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// Binding is a policy binding.
type Binding struct {
	ID       string `json:"id"`
	PolicyID string `json:"policy_id"`
	GroupID  string `json:"group_id"`
	State    string `json:"state"`
	Priority int    `json:"priority"`
}

// Bind binds a policy to a group and enables the binding.
func (a *API) Bind(ctx context.Context, policyID, groupID string, priority int) (*Binding, error) {
	var b Binding
	if err := a.Do(ctx, http.MethodPost, "/api/v1/policy-bindings", map[string]any{
		"policy_id": policyID, "group_id": groupID, "priority": priority,
	}, &b); err != nil {
		return nil, err
	}
	if err := a.Do(ctx, http.MethodPut, "/api/v1/policy-bindings/"+b.ID,
		map[string]string{"state": "enabled"}, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

// SetBindingPriority changes the priority of a binding.
func (a *API) SetBindingPriority(ctx context.Context, bindingID string, priority int) error {
	return a.Do(ctx, http.MethodPut, "/api/v1/policy-bindings/"+bindingID, map[string]int{"priority": priority}, nil)
}

// BindingConflict is a policy that would set at least one setting
// differently on the same nodes at the same priority.
type BindingConflict struct {
	PolicyID      string   `json:"policy_id"`
	PolicyName    string   `json:"policy_name"`
	GroupID       string   `json:"group_id"`
	Priority      int      `json:"priority"`
	Keys          []string `json:"keys"`
	AffectedNodes int      `json:"affected_nodes"`
}

// BindingConflicts returns the conflicts of the policy bound to the group
// at the priority. excludeBindingID names the binding being edited, if any.
func (a *API) BindingConflicts(ctx context.Context, policyID, groupID string, priority int, excludeBindingID string) ([]BindingConflict, error) {
	q := url.Values{"policy_id": {policyID}, "group_id": {groupID}, "priority": {strconv.Itoa(priority)}}
	if excludeBindingID != "" {
		q.Set("exclude_binding_id", excludeBindingID)
	}
	var out []BindingConflict
	if err := a.Do(ctx, http.MethodGet, "/api/v1/policy-bindings/conflicts?"+q.Encode(), nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Unbind deletes a policy binding.
func (a *API) Unbind(ctx context.Context, bindingID string) error {
	return a.Do(ctx, http.MethodDelete, "/api/v1/policy-bindings/"+bindingID, nil, nil)
}

// Node is an enrolled node.
type Node struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Status     string  `json:"status"`
	CertSerial *string `json:"cert_serial"`
	// Reported in the system section of the node facts.
	OSName       *string `json:"os_name"`
	AgentVersion *string `json:"agent_version"`
	// Cryptography of the node's latest policy port connection.
	TLSGroup         string `json:"tls_group"`
	CertKeyAlgorithm string `json:"cert_key_algorithm"`
	CryptoReadiness  string `json:"crypto_readiness"`
}

// CryptoAsset is one asset of a node's cryptography inventory.
type CryptoAsset struct {
	Category  string `json:"category"`
	Component string `json:"component"`
	Usage     string `json:"usage"`
	Algorithm string `json:"algorithm"`
	Parameter string `json:"parameter"`
	Status    string `json:"status"`
}

// NodeCryptoInventory returns the classified assets a node reported, or
// nil before it reported any.
func (a *API) NodeCryptoInventory(ctx context.Context, nodeID string) ([]CryptoAsset, error) {
	var resp struct {
		Assets []CryptoAsset `json:"assets"`
	}
	if err := a.Do(ctx, "GET", "/api/v1/nodes/"+nodeID+"/crypto", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Assets, nil
}

// NodeFact is when a node last reported one kind of data.
type NodeFact struct {
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
}

// NodeFacts lists the kinds of data a node reported.
func (a *API) NodeFacts(ctx context.Context, nodeID string) ([]NodeFact, error) {
	var facts []NodeFact
	if err := a.Do(ctx, http.MethodGet, "/api/v1/nodes/"+nodeID+"/facts", nil, &facts); err != nil {
		return nil, err
	}
	return facts, nil
}

// NodeByName returns the node with exactly this name, or nil.
func (a *API) NodeByName(ctx context.Context, name string) (*Node, error) {
	var resp struct {
		Items []*Node `json:"items"`
	}
	if err := a.Do(ctx, http.MethodGet, "/api/v1/nodes?per_page=100&search="+url.QueryEscape(name), nil, &resp); err != nil {
		return nil, err
	}
	for _, n := range resp.Items {
		if n.Name == name {
			return n, nil
		}
	}
	return nil, nil
}

// RevokeNode revokes a node's certificates.
func (a *API) RevokeNode(ctx context.Context, nodeID string) error {
	return a.Do(ctx, http.MethodPost, "/api/v1/nodes/"+nodeID+"/revoke",
		map[string]string{"reason": "end-to-end test"}, nil)
}

// Compliance is one compliance result.
type Compliance struct {
	NodeName   string  `json:"node_name"`
	PolicyID   string  `json:"policy_id"`
	PolicyName string  `json:"policy_name"`
	Status     string  `json:"status"`
	Message    *string `json:"message"`
}

// ComplianceFor returns the compliance result of a policy on a node, or nil
// when none is reported yet.
func (a *API) ComplianceFor(ctx context.Context, nodeName, policyID string) (*Compliance, error) {
	var resp struct {
		Items []*Compliance `json:"items"`
	}
	if err := a.Do(ctx, http.MethodGet, "/api/v1/compliance?per_page=100&search="+url.QueryEscape(nodeName), nil, &resp); err != nil {
		return nil, err
	}
	for _, c := range resp.Items {
		if c.NodeName == nodeName && c.PolicyID == policyID {
			return c, nil
		}
	}
	return nil, nil
}
