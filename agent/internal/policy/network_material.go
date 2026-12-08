// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/VuteTech/Bor/agent/internal/nm"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/netvpn"
)

const (
	networkItemCertificate = "certificate"
	networkItemRollout     = "rollout"

	// networkFallbackDefaultMinutes is how long no managed profile may
	// be connected before a fallback profile is brought up.
	networkFallbackDefaultMinutes = 10
)

var networkCertNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// networkCertState is what the agent remembers about a device
// certificate.
type networkCertState struct {
	Name     string `json:"name"`
	PolicyID string `json:"policy_id"`
	// Spec identifies what the policy asked for; a change replaces the
	// certificate.
	Spec      string    `json:"spec"`
	Issuer    string    `json:"issuer"`
	Subject   string    `json:"subject"`
	Serial    string    `json:"serial"`
	Key       string    `json:"key"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

// networkWGState is what the agent remembers about the WireGuard key
// of a connection.
type networkWGState struct {
	Connection string   `json:"connection"`
	PolicyID   string   `json:"policy_id"`
	PublicKey  string   `json:"public_key"`
	Addresses  []string `json:"addresses,omitempty"`
	// Registered identifies what the server was last told.
	Registered string `json:"registered,omitempty"`
}

// networkCertDesired is a device certificate a policy asks for.
type networkCertDesired struct {
	def      *pb.NetworkDeviceCertificate
	policyID string
}

// networkCertFiles is where a device certificate lives on the node.
type networkCertFiles struct {
	Cert string
	Key  string
	// Err says why the certificate is not there.
	Err string
}

func (n *networkSync) certPaths(name string) (cert, key string) {
	base := filepath.Join(n.deps.Dir, "cert-"+strings.ToLower(name))
	return base + ".pem", base + ".key"
}

func networkKeyAlgorithm(def *pb.NetworkDeviceCertificate) pb.NetworkKeyAlgorithm {
	alg := def.GetKeyAlgorithm()
	if alg != pb.NetworkKeyAlgorithm_NETWORK_KEY_ALGORITHM_UNSPECIFIED {
		return alg
	}
	// SCEP answers are encrypted to the requester's key, which only RSA
	// can do.
	if def.GetIssuer() == pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_SCEP {
		return pb.NetworkKeyAlgorithm_NETWORK_KEY_ALGORITHM_RSA_3072
	}
	return pb.NetworkKeyAlgorithm_NETWORK_KEY_ALGORITHM_ECDSA_P256
}

func networkGenerateKey(alg pb.NetworkKeyAlgorithm) (crypto.Signer, error) {
	switch alg {
	case pb.NetworkKeyAlgorithm_NETWORK_KEY_ALGORITHM_ECDSA_P256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case pb.NetworkKeyAlgorithm_NETWORK_KEY_ALGORITHM_ECDSA_P384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case pb.NetworkKeyAlgorithm_NETWORK_KEY_ALGORITHM_RSA_3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case pb.NetworkKeyAlgorithm_NETWORK_KEY_ALGORITHM_RSA_4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	}
	return nil, fmt.Errorf("unknown key algorithm")
}

// networkCertRequest expands the names a device certificate asks for.
func networkCertRequest(def *pb.NetworkDeviceCertificate, vars map[string]string) (*x509.CertificateRequest, error) {
	cnTemplate := def.GetCommonName()
	if cnTemplate == "" {
		cnTemplate = "${fqdn}"
	}
	cn, err := expandNetworkVars(cnTemplate, vars)
	if err != nil {
		return nil, err
	}
	if cn == "" || !networkPrintable(cn, 64) {
		return nil, fmt.Errorf("invalid common name")
	}
	req := &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}
	for _, d := range def.GetDnsNames() {
		name, derr := expandNetworkVars(d, vars)
		if derr != nil {
			return nil, derr
		}
		if !networkHostRE.MatchString(name) || strings.Contains(name, ":") {
			return nil, fmt.Errorf("invalid DNS name %q", name)
		}
		req.DNSNames = append(req.DNSNames, name)
	}
	return req, nil
}

func networkCertSpec(def *pb.NetworkDeviceCertificate, req *x509.CertificateRequest, policyID string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		policyID, def.GetIssuer().String(), networkKeyAlgorithm(def).String(), req.Subject.CommonName,
		strings.Join(req.DNSNames, ","), def.GetEstUrl(), def.GetScepUrl(),
	}, "|")))
	return hex.EncodeToString(sum[:])
}

// ensureCertificates obtains and renews the device certificates of the
// plan and removes the ones no policy asks for.
func (n *networkSync) ensureCertificates(ctx context.Context, plan *networkPlan) {
	names := make([]string, 0, len(plan.certs))
	for k := range plan.certs {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, key := range names {
		cd := plan.certs[key]
		files, status, msg := n.ensureCertificate(ctx, key, cd)
		n.certs[key] = files
		n.item(cd.policyID, networkItemCertificate, cd.def.GetName(), status, msg)
	}
	for key, st := range n.state.Certs {
		if _, wanted := plan.certs[key]; wanted || plan.held[st.PolicyID] {
			continue
		}
		cert, keyFile := n.certPaths(key)
		n.beforeWrite(cert, keyFile)
		_ = os.Remove(cert)
		_ = os.Remove(keyFile)
		delete(n.state.Certs, key)
		n.changed = true
	}
}

func (n *networkSync) ensureCertificate(ctx context.Context, key string, cd *networkCertDesired) (files *networkCertFiles, status pb.ComplianceStatus, message string) {
	const (
		compliant = pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
		failed    = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
	)
	files = &networkCertFiles{}
	if !networkCertNameRE.MatchString(cd.def.GetName()) {
		files.Err = "invalid name"
		return files, failed, "Invalid name of the device certificate"
	}
	req, err := networkCertRequest(cd.def, n.deps.Vars)
	if err != nil {
		files.Err = err.Error()
		return files, failed, err.Error()
	}
	spec := networkCertSpec(cd.def, req, cd.policyID)
	certPath, keyPath := n.certPaths(key)
	st := n.state.Certs[key]
	now := n.deps.Now()

	present := st != nil && st.Spec == spec && networkCertIntact(certPath, keyPath, st.Serial)
	valid := present && now.Before(st.NotAfter)
	renewAt := time.Time{}
	if present {
		renewAt = st.NotBefore.Add(st.NotAfter.Sub(st.NotBefore) * 2 / 3)
	}
	if valid && now.Before(renewAt) {
		files.Cert, files.Key = certPath, keyPath
		return files, compliant, "Valid until " + st.NotAfter.Format("2006-01-02")
	}

	newState, err := n.obtainCertificate(ctx, cd, req, certPath, keyPath)
	if err != nil {
		log.Printf("network: device certificate %q: %v", cd.def.GetName(), err)
		if valid {
			// The certificate in place still works; renewal is tried
			// again at the next check.
			files.Cert, files.Key = certPath, keyPath
			left := st.NotAfter.Sub(now)
			status = compliant
			if left < networkCertWarnDays*24*time.Hour {
				status = pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT
			}
			return files, status, fmt.Sprintf("Valid until %s; the renewal failed: %v", st.NotAfter.Format("2006-01-02"), err)
		}
		files.Err = err.Error()
		return files, failed, "The certificate could not be obtained: " + err.Error()
	}
	newState.Name, newState.PolicyID, newState.Spec = cd.def.GetName(), cd.policyID, spec
	n.state.Certs[key] = newState
	n.changed = true
	files.Cert, files.Key = certPath, keyPath
	return files, compliant, "Issued, valid until " + newState.NotAfter.Format("2006-01-02")
}

// networkCertIntact reports whether the files still hold the
// certificate with the given serial number and the key it was issued
// for. Files that were changed or removed are replaced by a new
// certificate: the key cannot be brought back.
func networkCertIntact(certPath, keyPath, serial string) bool {
	certPEM, err := os.ReadFile(certPath) //nolint:gosec // path built from a fixed directory and a validated name
	if err != nil {
		return false
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.SerialNumber.Text(16) != serial {
		return false
	}
	keyPEM, err := os.ReadFile(keyPath) //nolint:gosec // path built from a fixed directory and a validated name
	if err != nil {
		return false
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return false
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return false
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return false
	}
	want, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return false
	}
	got, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	return err == nil && bytes.Equal(want, got)
}

// obtainCertificate makes a new key, has the certificate issued and
// writes both. The key never leaves the node.
func (n *networkSync) obtainCertificate(ctx context.Context, cd *networkCertDesired, req *x509.CertificateRequest, certPath, keyPath string) (*networkCertState, error) {
	alg := networkKeyAlgorithm(cd.def)
	key, err := networkGenerateKey(alg)
	if err != nil {
		return nil, err
	}
	var certPEM, chainPEM []byte
	if cd.def.GetIssuer() == pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_SCEP {
		certPEM, chainPEM, err = n.scepEnroll(ctx, cd, key, req)
	} else {
		if n.deps.IssueCertificate == nil {
			return nil, errors.New("the Bor server cannot be asked")
		}
		der, cerr := x509.CreateCertificateRequest(rand.Reader, req, key)
		if cerr != nil {
			return nil, cerr
		}
		csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
		certPEM, chainPEM, err = n.deps.IssueCertificate(ctx, cd.policyID, cd.def.GetName(), csr)
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("the answer holds no certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the certificate cannot be read: %w", err)
	}
	want, _ := x509.MarshalPKIXPublicKey(key.Public())
	got, _ := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if !bytes.Equal(want, got) {
		return nil, errors.New("the certificate is not for the key of this node")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(n.deps.Dir, 0o755); err != nil { //nolint:gosec // the directory also holds public CA certificates
		return nil, err
	}
	n.beforeWrite(certPath, keyPath)
	if err := writeNetworkSecretFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return nil, err
	}
	full := append(pem.EncodeToMemory(block), chainPEM...)
	if err := WriteFileAtomically(certPath, full); err != nil {
		return nil, err
	}
	if err := os.Chmod(certPath, 0o644); err != nil { //nolint:gosec // certificates are public
		return nil, err
	}
	return &networkCertState{
		Issuer: cert.Issuer.String(), Subject: cert.Subject.String(), Serial: cert.SerialNumber.Text(16),
		Key: strings.TrimPrefix(alg.String(), "NETWORK_KEY_ALGORITHM_"), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter,
	}, nil
}

// writeNetworkSecretFile writes a file only root can read.
func writeNetworkSecretFile(p string, data []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// wireguardKey returns the private key and the addresses of a
// WireGuard connection. A node key is made once and stays on the node;
// the server learns the public key and reserves the addresses.
func (n *networkSync) wireguardKey(ctx context.Context, d *networkDesired, uuid string, st *networkProfileState) (key string, addrs []string, err error) {
	w := d.conn.GetWireguard()
	if w == nil {
		return "", nil, errors.New("the WireGuard settings are missing")
	}
	if w.GetKeySource() == pb.NetworkWireguardKeySource_NETWORK_WIREGUARD_KEY_SOURCE_POLICY {
		return w.GetPrivateKey(), nil, nil
	}
	keyPath := filepath.Join(n.deps.Dir, "wg-"+uuid+".key")
	var priv *ecdh.PrivateKey
	if data, rerr := os.ReadFile(keyPath); rerr == nil { //nolint:gosec // path built from a fixed directory and a UUID
		if raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data))); derr == nil {
			priv, _ = ecdh.X25519().NewPrivateKey(raw)
		}
	}
	if priv == nil {
		priv, err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return "", nil, fmt.Errorf("cannot make a WireGuard key: %w", err)
		}
		if merr := os.MkdirAll(n.deps.Dir, 0o755); merr != nil { //nolint:gosec // the directory also holds public CA certificates
			return "", nil, merr
		}
		n.beforeWrite(keyPath)
		if werr := writeNetworkSecretFile(keyPath, []byte(base64.StdEncoding.EncodeToString(priv.Bytes())+"\n")); werr != nil {
			return "", nil, werr
		}
		n.changed = true
	}
	st.Files = networkAppendUnique(st.Files, keyPath)
	pub := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())

	ws := n.state.Wireguard[uuid]
	if ws == nil {
		ws = &networkWGState{}
		n.state.Wireguard[uuid] = ws
	}
	ws.Connection, ws.PolicyID, ws.PublicKey = d.conn.GetName(), d.policyID, pub
	pooled := w.GetAddressPoolV4() != "" || w.GetAddressPoolV6() != ""
	want := strings.Join([]string{pub, d.policyID, w.GetAddressPoolV4(), w.GetAddressPoolV6()}, "|")
	if ws.Registered != want {
		if n.deps.RegisterPeer == nil {
			err = errors.New("the Bor server cannot be asked")
		} else {
			var got []string
			got, err = n.deps.RegisterPeer(ctx, d.policyID, d.conn.GetName(), pub)
			if err == nil {
				ws.Addresses, ws.Registered = got, want
			}
		}
		if err != nil {
			if pooled && len(ws.Addresses) == 0 {
				return "", nil, fmt.Errorf("the server has not reserved an address for this node: %w", err)
			}
			log.Printf("network: WireGuard connection %q: the public key is not registered yet: %v", d.conn.GetName(), err)
		}
	}
	if !pooled {
		ws.Addresses = nil
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()), ws.Addresses, nil
}

// prepare writes the files a profile refers to and collects the values
// only the node has.
func (n *networkSync) prepare(ctx context.Context, plan *networkPlan, d *networkDesired, uuid string, st *networkProfileState) (*networkExtra, error) {
	caFile, err := n.writeCA(d, uuid)
	if err != nil {
		return nil, fmt.Errorf("CA certificates: %w", err)
	}
	ex := &networkExtra{CAFile: caFile}
	if n.deps.ServerIPs != nil {
		ex.ServerIPs = n.deps.ServerIPs()
	}
	st.Files = nil
	c := d.conn
	certName := c.GetIeee8021X().GetDeviceCertificate()
	if c.GetVpn().GetDeviceCertificate() != "" {
		certName = c.GetVpn().GetDeviceCertificate()
	}
	if certName != "" {
		files := n.certs[strings.ToLower(certName)]
		switch {
		case files == nil:
			return nil, fmt.Errorf("the device certificate %q is not part of a policy bound to this node", certName)
		case files.Cert == "":
			return nil, fmt.Errorf("the device certificate %q is not available: %s", certName, files.Err)
		}
		ex.CertFile, ex.KeyFile = files.Cert, files.Key
	}
	switch c.GetKind() {
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD:
		ex.WGPrivateKey, ex.WGAddresses, err = n.wireguardKey(ctx, d, uuid, st)
		if err != nil {
			return nil, err
		}
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN:
		plugin := netvpn.ByType(c.GetVpn().GetType())
		if plugin == nil {
			return nil, errors.New("unknown VPN type")
		}
		if !n.plugins[plugin.Name] {
			return nil, fmt.Errorf("the NetworkManager plugin for %s is not installed on this node. Package: %s", plugin.Label, plugin.Packages)
		}
		for _, f := range []struct {
			content string
			suffix  string
			dst     *string
		}{
			{c.GetVpn().GetTlsAuthKey(), "ta", &ex.TLSAuthFile},
			{c.GetVpn().GetTlsCryptKey(), "tc", &ex.TLSCryptFile},
		} {
			if f.content == "" {
				continue
			}
			p := filepath.Join(n.deps.Dir, f.suffix+"-"+uuid+".key")
			if cur, rerr := os.ReadFile(p); rerr != nil || !bytes.Equal(cur, []byte(f.content)) { //nolint:gosec // path built from a fixed directory and a UUID
				if err := os.MkdirAll(n.deps.Dir, 0o755); err != nil { //nolint:gosec // the directory also holds public CA certificates
					return nil, err
				}
				n.beforeWrite(p)
				if err := writeNetworkSecretFile(p, []byte(f.content)); err != nil {
					return nil, err
				}
				n.changed = true
			}
			st.Files = networkAppendUnique(st.Files, p)
			*f.dst = p
		}
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_MACSEC:
		if parent := c.GetMacsec().GetParentConnection(); parent != "" {
			if _, ok := plan.connections[strings.ToLower(parent)]; !ok {
				return nil, fmt.Errorf("the wired connection %q of this MACsec connection is not part of a policy bound to this node", parent)
			}
			ex.ParentUUID = NetworkUUID(n.deps.NodeID, parent)
		}
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI, pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_ETHERNET:
		ex.Secondaries = networkSecondaries(plan, c.GetName(), n.deps.NodeID)
	}
	return ex, nil
}

// networkSecondaries lists the VPN profiles that are brought up with
// the named connection.
func networkSecondaries(plan *networkPlan, name, nodeID string) []string {
	var out []string
	keys := make([]string, 0, len(plan.connections))
	for k := range plan.connections {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c := plan.connections[k].conn
		if c.GetKind() != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN {
			continue
		}
		for _, with := range c.GetAlwaysOnWith() {
			if with == "*" || strings.EqualFold(with, name) {
				out = append(out, NetworkUUID(nodeID, c.GetName()))
				break
			}
		}
	}
	return out
}

// networkComesUpAlone reports whether NetworkManager activates a new
// profile of this connection without anybody asking, changing how the
// node reaches the network.
func networkComesUpAlone(c *pb.NetworkConnection) bool {
	return c.GetKind() == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD &&
		!c.GetFallback() && (c.Autoconnect == nil || c.GetAutoconnect())
}

// addConfirm creates a profile that comes up by itself. NetworkManager
// takes a checkpoint first and removes the profile again unless the
// Bor server can still be reached once it is up.
func (n *networkSync) addConfirm(ctx context.Context, settings nm.Settings, uuid string) error {
	b := n.deps.Backend
	cp, err := b.CheckpointCreate(networkRollbackSeconds, nm.CheckpointDeleteNewConnections)
	if err != nil {
		return fmt.Errorf("NetworkManager could not take a checkpoint, so the profile was not created: %w", err)
	}
	rollback := func(reason error) error {
		if rerr := b.CheckpointRollback(cp); rerr != nil {
			log.Printf("network: rollback failed, NetworkManager rolls back by itself within %d s: %v", networkRollbackSeconds, rerr)
		}
		return reason
	}
	if _, err := b.Add(settings); err != nil {
		return rollback(err)
	}
	if err := n.waitActivated(ctx, uuid); err != nil {
		return rollback(errors.New("the connection did not come up"))
	}
	if n.deps.Confirm != nil {
		cctx, cancel := context.WithTimeout(ctx, networkConfirmTimeout)
		err := n.deps.Confirm(cctx)
		cancel()
		if err != nil {
			return rollback(fmt.Errorf("the Bor server could not be reached while the connection was up: %w", err))
		}
	}
	if err := b.CheckpointDestroy(cp); err != nil {
		return rollback(fmt.Errorf("could not confirm the change to NetworkManager: %w", err))
	}
	return nil
}

// runFallback brings up a fallback profile when no other managed
// profile has been connected for the time the policy names.
func (n *networkSync) runFallback(plan *networkPlan) {
	var fallbacks []*networkDesired
	connected := false
	for _, d := range plan.connections {
		uuid := NetworkUUID(n.deps.NodeID, d.conn.GetName())
		a := n.active[uuid]
		up := a != nil && a.Activated
		if d.conn.GetFallback() {
			if !up {
				fallbacks = append(fallbacks, d)
			}
			n.hasFallback = true
			continue
		}
		connected = connected || up
	}
	now := n.deps.Now()
	if !n.hasFallback {
		n.state.LastManagedActive = time.Time{}
		return
	}
	if connected || n.state.LastManagedActive.IsZero() {
		n.state.LastManagedActive = now
		return
	}
	for _, d := range fallbacks {
		after := d.conn.GetFallbackAfterMinutes()
		if after <= 0 {
			after = networkFallbackDefaultMinutes
		}
		if now.Sub(n.state.LastManagedActive) < time.Duration(after)*time.Minute {
			continue
		}
		path, ok, err := n.deps.Backend.ByUUID(NetworkUUID(n.deps.NodeID, d.conn.GetName()))
		if err != nil || !ok {
			continue
		}
		if _, err := n.deps.Backend.Activate(path, "/"); err != nil {
			log.Printf("network: fallback profile %q did not come up: %v", d.conn.GetName(), err)
			continue
		}
		log.Printf("network: no managed profile has been connected for %d minutes; fallback profile %q brought up", after, d.conn.GetName())
		n.changed = true
	}
}

var networkDeviceTypes = map[uint32]string{
	1: "ethernet", 2: "wifi", 5: "bluetooth", 8: "modem", 10: "bond", 11: "vlan", 13: "bridge", 14: "generic",
	16: "tun", 21: "macsec", 29: "wireguard", 32: "loopback",
}

func networkDeviceState(s uint32) string {
	switch {
	case s == 10:
		return "unmanaged"
	case s == 20:
		return "unavailable"
	case s == 30:
		return "disconnected"
	case s >= 40 && s < 100:
		return "connecting"
	case s == 100:
		return "connected"
	case s == 110:
		return "disconnecting"
	case s == 120:
		return "failed"
	}
	return "unknown"
}

// NetworkInventoryOf describes the network of the node for the server.
// Profiles Bor did not create appear without their names.
func NetworkInventoryOf(deps *NetworkDeps) *pb.NetworkInventory {
	inv := &pb.NetworkInventory{}
	if deps.Backend == nil {
		return inv
	}
	version, err := deps.Backend.Version()
	if err != nil {
		return inv
	}
	inv.Available, inv.Version = true, version
	inv.VpnPlugins = NetworkVPNPlugins(deps.PluginDirs)
	st := LoadNetworkState(deps.StatePath)
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if s := LoadNetworkSuspension(deps.SuspendPath, deps.Now()); s != nil {
		inv.SuspendedUntil = s.Until.Format(time.RFC3339)
	}
	if devices, derr := deps.Backend.Devices(); derr == nil {
		for _, d := range devices {
			typ := networkDeviceTypes[d.Type]
			if typ == "" || typ == "loopback" {
				continue
			}
			inv.Devices = append(inv.Devices, &pb.NetworkDeviceInfo{
				Interface: d.Interface, Type: typ, State: networkDeviceState(d.State), Managed: d.Managed,
			})
		}
	}
	if actives, aerr := deps.Backend.ActiveConnections(); aerr == nil {
		for i := range actives {
			a := &actives[i]
			if a.Type == "loopback" {
				continue
			}
			info := &pb.NetworkActiveInfo{
				Type: a.Type, DefaultRoute: a.Default,
				Vpn: a.Type == nmTypeVPN || a.Type == nmTypeWireguard,
			}
			if ps := st.Profiles[a.UUID]; ps != nil {
				info.Managed, info.Name = true, ps.Name
			}
			inv.Active = append(inv.Active, info)
		}
	}
	if profiles, perr := deps.Backend.Profiles(); perr == nil {
		for _, p := range profiles {
			if (p.Type == nmTypeWifi || p.Type == nmTypeEthernet) && st.Profiles[p.UUID] == nil &&
				strings.HasPrefix(p.Filename, "/etc/") {
				inv.UnmanagedProfiles++
			}
		}
	}
	for _, c := range st.Certs {
		inv.Certificates = append(inv.Certificates, &pb.NetworkCertificateInfo{
			Name: c.Name, Issuer: c.Issuer, Subject: c.Subject, Serial: c.Serial,
			NotAfter: c.NotAfter.UTC().Format(time.RFC3339), Key: c.Key,
		})
	}
	for _, w := range st.Wireguard {
		inv.Wireguard = append(inv.Wireguard, &pb.NetworkWireguardInfo{
			Connection: w.Connection, PublicKey: w.PublicKey, Addresses: w.Addresses,
		})
	}
	sort.Slice(inv.Devices, func(i, j int) bool { return inv.Devices[i].Interface < inv.Devices[j].Interface })
	sort.Slice(inv.Active, func(i, j int) bool {
		return inv.Active[i].Type+inv.Active[i].Name < inv.Active[j].Type+inv.Active[j].Name
	})
	sort.Slice(inv.Certificates, func(i, j int) bool { return inv.Certificates[i].Name < inv.Certificates[j].Name })
	sort.Slice(inv.Wireguard, func(i, j int) bool { return inv.Wireguard[i].Connection < inv.Wireguard[j].Connection })
	return inv
}

func networkAppendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// NetworkDrifted reports whether a profile Bor created was removed or
// its file changed since the agent last wrote it.
func NetworkDrifted(deps *NetworkDeps) bool {
	for _, ps := range LoadNetworkState(deps.StatePath).Profiles {
		if ps.File == "" || ps.StaleSince != nil {
			continue
		}
		if networkFileHash(ps.File) != ps.FileHash {
			return true
		}
	}
	return false
}
