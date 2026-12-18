// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package policyclient provides the gRPC client for agent-server communication.
package policyclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"math"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/tlsprofile"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Client wraps the gRPC PolicyService client.
type Client struct {
	conn     *grpc.ClientConn
	client   pb.PolicyServiceClient
	clientID string
	// target and dialOpts open further connections to the same server.
	target   string
	dialOpts []grpc.DialOption
	facts    factsState
	// complianceOverride, when set, is asked before every compliance
	// report; see SetComplianceOverride.
	complianceOverride func(policyID string) (message string, override bool)
}

// SetComplianceOverride installs a function that can turn any compliance
// report for a policy into an error with its own message. The agent uses
// it for policies whose content the server did not send, so that the
// result of enforcing earlier content is not taken for the result of the
// current version. Call it before the client is used.
func (c *Client) SetComplianceOverride(f func(policyID string) (message string, override bool)) {
	c.complianceOverride = f
}

// New creates a gRPC client connection to the given server address.
// caCertPath specifies the CA certificate to verify the server.
// clientCertPath and clientKeyPath specify the mTLS client certificate
// and private key. If insecureSkipVerify is true, server cert verification
// is skipped.
func New(serverAddr, clientID, caCertPath, clientCertPath, clientKeyPath string, insecureSkipVerify bool) (*Client, error) {
	// After enrollment the agent has a client cert — refuse to operate
	// without proper CA verification in that case.
	enrolled := clientCertPath != "" && clientKeyPath != ""
	if enrolled && insecureSkipVerify && caCertPath == "" {
		return nil, fmt.Errorf("agent is enrolled but no CA certificate configured; " +
			"insecure_skip_verify is not allowed post-enrollment — set ca_cert_path")
	}

	// TLS 1.3 minimum: this client connects to the agent-only mTLS port (8444).
	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: tlsprofile.AgentCurves(), // ML-KEM-1024 hybrid, P-384 fallback
	}

	switch {
	case caCertPath != "":
		// Fail early on an unusable file. The roots themselves are read
		// again for every handshake (see trustFileCredentials), because
		// the server can replace the agent's CA certificates while the
		// agent runs.
		if _, err := loadTrustPool(caCertPath); err != nil {
			return nil, err
		}
	case insecureSkipVerify:
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // G402: controlled by admin config, only during enrollment bootstrap
		log.Println("WARNING: server certificate verification is disabled (insecure_skip_verify)")
	default:
		return nil, fmt.Errorf("no CA certificate configured and insecure_skip_verify is false – cannot connect securely; enroll first or set insecure_skip_verify")
	}

	// Load client certificate for mTLS if present
	if clientCertPath != "" && clientKeyPath != "" {
		if _, err := tls.LoadX509KeyPair(clientCertPath, clientKeyPath); err != nil {
			return nil, fmt.Errorf("failed to load client certificate: %w", err)
		}
		// Read the certificate for every handshake, so a renewed
		// certificate is used from the next connection on.
		tlsCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := tls.LoadX509KeyPair(clientCertPath, clientKeyPath)
			if err != nil {
				return nil, fmt.Errorf("failed to load client certificate: %w", err)
			}
			return &cert, nil
		}
	}

	creds := credentials.NewTLS(tlsCfg)
	if caCertPath != "" {
		creds = &trustFileCredentials{TransportCredentials: creds, config: tlsCfg, caCertPath: caCertPath}
	}
	dialOpts := []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		// HTTP/2 pings so a dead connection is noticed within about a
		// minute. After a suspend, a NAT reset or a server restart the TCP
		// socket can stay established on the node while the server has
		// dropped it; without pings the policy stream would wait forever
		// and never see new bindings. The server permits pings every 10 s.
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                60 * time.Second,
			Timeout:             20 * time.Second,
			PermitWithoutStream: true,
		}),
	}
	conn, err := grpc.NewClient(serverAddr, dialOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to gRPC server %s: %w", serverAddr, err)
	}

	return &Client{
		conn:     conn,
		client:   pb.NewPolicyServiceClient(conn),
		clientID: clientID,
		target:   serverAddr,
		dialOpts: dialOpts,
	}, nil
}

// OpenRemoteShell opens the RemoteShell stream on a connection of its
// own, so a terminal session neither shares flow control with the policy
// stream nor ends when that connection is replaced. close releases the
// connection.
func (c *Client) OpenRemoteShell(ctx context.Context) (stream pb.PolicyService_RemoteShellClient, closeConn func(), err error) {
	conn, err := grpc.NewClient(c.target, c.dialOpts...)
	if err != nil {
		return nil, nil, fmt.Errorf("remote shell: connect to %s: %w", c.target, err)
	}
	stream, err = pb.NewPolicyServiceClient(conn).RemoteShell(ctx)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("RemoteShell RPC failed: %w", err)
	}
	return stream, func() { _ = conn.Close() }, nil
}

// OpenRemoteDesktop opens the RemoteDesktop stream on a connection of
// its own, for the same reasons as OpenRemoteShell. close releases the
// connection.
func (c *Client) OpenRemoteDesktop(ctx context.Context) (stream pb.PolicyService_RemoteDesktopClient, closeConn func(), err error) {
	conn, err := grpc.NewClient(c.target, c.dialOpts...)
	if err != nil {
		return nil, nil, fmt.Errorf("remote desktop: connect to %s: %w", c.target, err)
	}
	stream, err = pb.NewPolicyServiceClient(conn).RemoteDesktop(ctx)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("RemoteDesktop RPC failed: %w", err)
	}
	return stream, func() { _ = conn.Close() }, nil
}

// Close closes the gRPC connection.
func (c *Client) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// PolicyInfo holds the policy data returned from the server.
type PolicyInfo struct {
	ID       string
	Name     string
	Type     string
	Content  string // kept for compatibility / fallback
	Version  int32
	Priority int32 // max binding priority across enabled bindings for this node
	// Withheld is set when the policy arrived without any content: the
	// server could not open the secrets it refers to for this node.
	Withheld             bool
	KConfigPolicy        *pb.KConfigPolicy        // populated from typed_content for Kconfig type
	FirefoxPolicy        *pb.FirefoxPolicy        // populated from typed_content for Firefox type
	ChromePolicy         *pb.ChromePolicy         // populated from typed_content for Chrome type
	DConfPolicy          *pb.DConfPolicy          // populated from typed_content for Dconf type
	PolkitPolicy         *pb.PolkitPolicy         // populated from typed_content for Polkit type
	PackagePolicy        *pb.PackagePolicy        // populated from typed_content for Package type
	ThunderbirdPolicy    *pb.ThunderbirdPolicy    // populated from typed_content for Thunderbird type
	EdgePolicy           *pb.EdgePolicy           // populated from typed_content for Edge type
	FirewalldPolicy      *pb.FirewalldPolicy      // populated from typed_content for Firewalld type
	SessionAccessPolicy  *pb.SessionAccessPolicy  // populated from typed_content for SessionAccess type
	FlatpakPolicy        *pb.FlatpakPolicy        // populated from typed_content for Flatpak type
	DiskEncryptionPolicy *pb.DiskEncryptionPolicy // populated from typed_content for DiskEncryption type
	SystemdPolicy        *pb.SystemdPolicy        // populated from typed_content for Systemd type
	CryptoPolicy         *pb.CryptoPolicy         // populated from typed_content for CryptoPolicy type
	SSHServer            *pb.SshServerPolicy      // populated from typed_content for SshServer type
	Network              *pb.NetworkPolicy        // populated from typed_content for Network type
	SelinuxPolicy        *pb.SelinuxPolicy        // populated from typed_content for Selinux type
	ApparmorPolicy       *pb.ApparmorPolicy       // populated from typed_content for Apparmor type
	UpdatesPolicy        *pb.UpdatesPolicy        // populated from typed_content for Updates type
	PortalsPolicy        *pb.PortalsPolicy        // populated from typed_content for Portals type
	// UnitAction carries the command of a SYSTEMD_UNIT_ACTION update; the
	// other fields are empty then.
	UnitAction *pb.SystemdUnitAction
	// RemoteShellStart carries the command of a REMOTE_SHELL_START update.
	RemoteShellStart *pb.RemoteShellStart
	// RemoteShellAccess carries the command of a REMOTE_SHELL_ACCESS
	// update.
	RemoteShellAccess *pb.RemoteShellAccess
	// RemoteDesktopStart carries the command of a REMOTE_DESKTOP_START
	// update.
	RemoteDesktopStart *pb.RemoteDesktopStart
	// MacAction carries the command of a MAC_ACTION update.
	MacAction *pb.MacAction
	// UpdatesAction carries the command of an UPDATES_ACTION update.
	UpdatesAction *pb.UpdatesAction
}

// ReportCompliance sends a compliance report for a policy back to the server.
func (c *Client) ReportCompliance(ctx context.Context, policyID string, compliant bool, message string) error {
	if c.complianceOverride != nil {
		if _, override := c.complianceOverride(policyID); override {
			return c.ReportComplianceForVersion(ctx, policyID, 0, pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, message, nil)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	resp, err := c.client.ReportCompliance(ctx, &pb.ReportComplianceRequest{
		ClientId:   c.clientID,
		PolicyId:   policyID,
		Compliant:  compliant, //nolint:staticcheck // SA1019: deprecated field still populated so servers that predate the status field keep working
		Message:    message,
		ReportedAt: timestamppb.Now(),
	})
	if err != nil {
		return fmt.Errorf("ReportCompliance RPC failed: %w", err)
	}

	if !resp.GetSuccess() {
		return fmt.Errorf("server rejected compliance report for policy %s", policyID)
	}

	return nil
}

// AgentConfig holds agent configuration retrieved from the server.
type AgentConfig struct {
	NotifyUsers              bool
	NotifyCooldown           int32
	NotifyMessage            string
	NotifyMessageFirefox     string
	NotifyMessageChrome      string
	NotifyMessageThunderbird string
	NotifyMessageEdge        string
	DiskEncryptionInventory  bool
}

// GetAgentConfig fetches agent configuration (notification settings)
// from the server.
func (c *Client) GetAgentConfig(ctx context.Context) (*AgentConfig, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	resp, err := c.client.GetAgentConfig(ctx, &pb.GetAgentConfigRequest{})
	if err != nil {
		return nil, fmt.Errorf("GetAgentConfig RPC failed: %w", err)
	}

	cfg := resp.GetConfig()
	if cfg == nil {
		return &AgentConfig{}, nil
	}

	return &AgentConfig{
		NotifyUsers:              cfg.GetNotifyUsers(),
		NotifyCooldown:           cfg.GetNotifyCooldownSeconds(),
		NotifyMessage:            cfg.GetNotifyMessage(),
		NotifyMessageFirefox:     cfg.GetNotifyMessageFirefox(),
		NotifyMessageChrome:      cfg.GetNotifyMessageChrome(),
		NotifyMessageThunderbird: cfg.GetNotifyMessageThunderbird(),
		NotifyMessageEdge:        cfg.GetNotifyMessageEdge(),
		DiskEncryptionInventory:  cfg.GetDiskEncryptionInventory(),
	}, nil
}

// NodeInfo holds system metadata sent with each heartbeat.
type NodeInfo struct {
	FQDN         string
	IPAddress    string
	OSName       string
	OSVersion    string
	DesktopEnvs  []string
	AgentVersion string
	MachineID    string
	LSM          string
	LSMMode      string
}

// HeartbeatResult is what the server answered to a heartbeat.
type HeartbeatResult struct {
	// TrustBundlePEM, when not empty, is the CA certificates the agent
	// must trust from now on.
	TrustBundlePEM []byte
	// RenewCertificate asks the agent to renew its certificate now.
	RenewCertificate bool
	// RenewKeyAlgorithm is the key to renew with (a KeyAlgorithm
	// constant), "" for the type of the current key.
	RenewKeyAlgorithm string
	// Move, when set, sends the agent to another server.
	Move *MoveOrder
}

// Heartbeat sends a heartbeat with node metadata to the server.
// trustBundleSHA256 is the fingerprint of the agent's CA certificate file
// (see TrustBundleSHA256); the server answers with a new bundle when the
// agent's is out of date.
func (c *Client) Heartbeat(ctx context.Context, info *NodeInfo, trustBundleSHA256 string) (*HeartbeatResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req := &pb.HeartbeatRequest{
		ClientId:          c.clientID,
		TrustBundleSha256: trustBundleSHA256,
		SupportsMldsa:     SupportsMLDSA(),
		SupportsMove:      true,
	}
	// The node metadata travels in the system section of ReportNodeFacts;
	// it is in the heartbeat only when a caller passes it.
	if info != nil {
		req.Info = &pb.NodeInfo{
			Fqdn:         info.FQDN,
			IpAddress:    info.IPAddress,
			OsName:       info.OSName,
			OsVersion:    info.OSVersion,
			DesktopEnvs:  info.DesktopEnvs,
			AgentVersion: info.AgentVersion,
			MachineId:    info.MachineID,
			Lsm:          info.LSM,
			LsmMode:      info.LSMMode,
		}
	}

	resp, err := c.client.Heartbeat(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("Heartbeat RPC failed: %w", err)
	}
	if !resp.GetAccepted() {
		return nil, fmt.Errorf("server rejected heartbeat for client %s", c.clientID)
	}
	res := &HeartbeatResult{
		TrustBundlePEM:    resp.GetCaBundlePem(),
		RenewCertificate:  resp.GetRenewCertificate(),
		RenewKeyAlgorithm: resp.GetRenewKeyAlgorithm(),
	}
	if m := resp.GetMove(); m != nil {
		res.Move = &MoveOrder{ID: m.GetMoveId(), Address: m.GetAddress(), EnrollmentPort: int(m.GetEnrollmentPort()),
			PolicyPort: int(m.GetPolicyPort()), CABundlePEM: m.GetCaBundlePem(), Token: m.GetToken()}
	}
	return res, nil
}

// TamperProcess describes a process found holding a tampered file open.
type TamperProcess struct {
	PID  int
	Comm string
	User string
}

// ReportTamperEvent notifies the server that a managed file was externally
// modified. processes is the best-effort list of processes that had the file
// open at detection time. The server records this in the audit log.
func (c *Client) ReportTamperEvent(ctx context.Context, filePath string, processes []TamperProcess) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var pbProcs []*pb.TamperProcessInfo
	for _, p := range processes {
		pbProcs = append(pbProcs, &pb.TamperProcessInfo{
			Pid:  clampInt32(p.PID),
			Comm: p.Comm,
			User: p.User,
		})
	}

	resp, err := c.client.ReportTamperEvent(ctx, &pb.ReportTamperEventRequest{
		ClientId:   c.clientID,
		FilePath:   filePath,
		DetectedAt: timestamppb.Now(),
		Processes:  pbProcs,
	})
	if err != nil {
		return fmt.Errorf("ReportTamperEvent RPC failed: %w", err)
	}
	if !resp.GetSuccess() {
		return fmt.Errorf("server rejected tamper event report for file %s", filePath)
	}
	return nil
}

// ReportUnitTamperEvent reports a managed resource that is not a file (a
// systemd unit, "unit:<name>") found changed by hand and put back, with
// the best-effort attribution from the journal.
func (c *Client) ReportUnitTamperEvent(ctx context.Context, resource, description string, actors []TamperProcess) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var pbProcs []*pb.TamperProcessInfo
	for _, p := range actors {
		pbProcs = append(pbProcs, &pb.TamperProcessInfo{
			Pid:  clampInt32(p.PID),
			Comm: p.Comm,
			User: p.User,
		})
	}

	resp, err := c.client.ReportTamperEvent(ctx, &pb.ReportTamperEventRequest{
		ClientId:    c.clientID,
		Resource:    resource,
		Description: description,
		DetectedAt:  timestamppb.Now(),
		Processes:   pbProcs,
	})
	if err != nil {
		return fmt.Errorf("ReportTamperEvent RPC failed: %w", err)
	}
	if !resp.GetSuccess() {
		return fmt.Errorf("server rejected tamper event report for %s", resource)
	}
	return nil
}

// ReportSystemdUnitActionResult answers a SYSTEMD_UNIT_ACTION command with
// the outcome and the unit's state afterwards (unit may be nil).
func (c *Client) ReportSystemdUnitActionResult(ctx context.Context, actionID string, success bool, message string, unit *pb.SystemdUnitInfo) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	_, err := c.client.ReportSystemdUnitActionResult(ctx, &pb.ReportSystemdUnitActionResultRequest{
		ClientId: c.clientID,
		ActionId: actionID,
		Success:  success,
		Message:  message,
		Unit:     unit,
	})
	if err != nil {
		return fmt.Errorf("ReportSystemdUnitActionResult RPC failed: %w", err)
	}
	return nil
}

// ReportRemoteShellDecision tells the server what a user of the node
// answered to an access request, or why nobody could be asked yet. open
// false means the server no longer knows the request as open.
func (c *Client) ReportRemoteShellDecision(ctx context.Context, requestID string, decision pb.RemoteShellDecision, user string) (open bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := c.client.ReportRemoteShellDecision(ctx, &pb.ReportRemoteShellDecisionRequest{
		ClientId:  c.clientID,
		RequestId: requestID,
		Decision:  decision,
		User:      user,
	})
	if err != nil {
		return false, fmt.Errorf("ReportRemoteShellDecision RPC failed: %w", err)
	}
	return resp.GetOpen(), nil
}

// PolicyUpdateCallback is called for each policy update received from
// the server streaming RPC. The revision parameter is the server-side
// revision after the update; the caller should persist this value to
// resume from on reconnect.
type PolicyUpdateCallback func(updateType string, policy *PolicyInfo, revision int64, snapshotComplete bool)

// SubscribePolicyUpdates opens a server-side streaming RPC and invokes
// cb for every policy update. It blocks until the context is cancelled
// or the stream errors out.
//
// lastKnownRevision should be 0 for first-time connect, or the last
// revision value received from the server on a previous session.
func (c *Client) SubscribePolicyUpdates(ctx context.Context, lastKnownRevision int64, cb PolicyUpdateCallback) error {
	stream, err := c.client.SubscribePolicyUpdates(ctx, &pb.SubscribePolicyUpdatesRequest{
		ClientId:          c.clientID,
		LastKnownRevision: lastKnownRevision,
	})
	if err != nil {
		return fmt.Errorf("SubscribePolicyUpdates RPC failed: %w", err)
	}

	for {
		update, err := stream.Recv()
		if err != nil {
			return fmt.Errorf("stream recv error: %w", err)
		}

		var pi *PolicyInfo
		if p := update.GetPolicy(); p != nil {
			pi = &PolicyInfo{
				ID:       p.GetId(),
				Name:     p.GetName(),
				Type:     p.GetType(),
				Content:  p.GetContent(),
				Version:  p.GetVersion(),
				Priority: p.GetPriority(),
				Withheld: p.GetContent() == "" && p.GetTypedContent() == nil,
			}
			if kcp := p.GetKconfigPolicy(); kcp != nil {
				pi.KConfigPolicy = kcp
			}
			if ffp := p.GetFirefoxPolicy(); ffp != nil {
				pi.FirefoxPolicy = ffp
			}
			if chrp := p.GetChromePolicy(); chrp != nil {
				pi.ChromePolicy = chrp
			}
			if dp := p.GetDconfPolicy(); dp != nil {
				pi.DConfPolicy = dp
			}
			if pkp := p.GetPolkitPolicy(); pkp != nil {
				pi.PolkitPolicy = pkp
			}
			if pkgp := p.GetPackagePolicy(); pkgp != nil {
				pi.PackagePolicy = pkgp
			}
			if tbp := p.GetThunderbirdPolicy(); tbp != nil {
				pi.ThunderbirdPolicy = tbp
			}
			if edgep := p.GetEdgePolicy(); edgep != nil {
				pi.EdgePolicy = edgep
			}
			if fwp := p.GetFirewalldPolicy(); fwp != nil {
				pi.FirewalldPolicy = fwp
			}
			if sap := p.GetSessionAccessPolicy(); sap != nil {
				pi.SessionAccessPolicy = sap
			}
			if fpp := p.GetFlatpakPolicy(); fpp != nil {
				pi.FlatpakPolicy = fpp
			}
			if dep := p.GetDiskEncryptionPolicy(); dep != nil {
				pi.DiskEncryptionPolicy = dep
			}
			if sdp := p.GetSystemdPolicy(); sdp != nil {
				pi.SystemdPolicy = sdp
			}
			if cpp := p.GetCryptoPolicy(); cpp != nil {
				pi.CryptoPolicy = cpp
			}
			if ssp := p.GetSshServerPolicy(); ssp != nil {
				pi.SSHServer = ssp
			}
			if nwp := p.GetNetworkPolicy(); nwp != nil {
				pi.Network = nwp
			}
			if sep := p.GetSelinuxPolicy(); sep != nil {
				pi.SelinuxPolicy = sep
			}
			if aap := p.GetApparmorPolicy(); aap != nil {
				pi.ApparmorPolicy = aap
			}
			if up := p.GetUpdatesPolicy(); up != nil {
				pi.UpdatesPolicy = up
			}
			if pp := p.GetPortalsPolicy(); pp != nil {
				pi.PortalsPolicy = pp
			}
		}
		if ua := update.GetSystemdUnitAction(); ua != nil {
			if pi == nil {
				pi = &PolicyInfo{}
			}
			pi.UnitAction = ua
		}
		if ma := update.GetMacAction(); ma != nil {
			if pi == nil {
				pi = &PolicyInfo{}
			}
			pi.MacAction = ma
		}
		if rs := update.GetRemoteShellStart(); rs != nil {
			if pi == nil {
				pi = &PolicyInfo{}
			}
			pi.RemoteShellStart = rs
		}
		if ra := update.GetRemoteShellAccess(); ra != nil {
			if pi == nil {
				pi = &PolicyInfo{}
			}
			pi.RemoteShellAccess = ra
		}
		if rd := update.GetRemoteDesktopStart(); rd != nil {
			if pi == nil {
				pi = &PolicyInfo{}
			}
			pi.RemoteDesktopStart = rd
		}
		if ua := update.GetUpdatesAction(); ua != nil {
			if pi == nil {
				pi = &PolicyInfo{}
			}
			pi.UpdatesAction = ua
		}

		cb(update.GetType().String(), pi, update.GetRevision(), update.GetSnapshotComplete())
	}
}

// ReportComplianceWithStatus sends a four-state compliance report to the server.
// items may be nil for policy types that do not produce per-entry results.
func (c *Client) ReportComplianceWithStatus(ctx context.Context, policyID string, status pb.ComplianceStatus, message string, items []*pb.ComplianceItemResult) error {
	return c.ReportComplianceForVersion(ctx, policyID, 0, status, message, items)
}

// ReportComplianceForVersion reports the result of one version of a
// policy, so the server can tell it from a result of the version
// before. A version of 0 leaves it unstated.
func (c *Client) ReportComplianceForVersion(ctx context.Context, policyID string, version int32, status pb.ComplianceStatus, message string, items []*pb.ComplianceItemResult) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	if c.complianceOverride != nil {
		if msg, override := c.complianceOverride(policyID); override {
			status, message, items = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, msg, nil
		}
	}
	compliant := status == pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
	resp, err := c.client.ReportCompliance(ctx, &pb.ReportComplianceRequest{
		ClientId:   c.clientID,
		PolicyId:   policyID,
		Compliant:  compliant, //nolint:staticcheck // SA1019: deprecated field still populated so servers that predate the status field keep working
		Message:    message,
		ReportedAt: timestamppb.Now(),
		Status:     status,
		Items:      items,

		PolicyVersion: version,
	})
	if err != nil {
		return fmt.Errorf("ReportCompliance RPC failed: %w", err)
	}
	if !resp.GetSuccess() {
		return fmt.Errorf("server rejected compliance report for policy %s", policyID)
	}
	return nil
}

// ReportSchemaCatalogue sends the GSettings schema catalogue to the server.
func (c *Client) ReportSchemaCatalogue(ctx context.Context, schemas []*pb.GSettingsSchema, gnomeVersion string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	_, err := c.client.ReportSchemaCatalogue(ctx, &pb.ReportSchemaCatalogueRequest{
		ClientId:     c.clientID,
		Schemas:      schemas,
		GnomeVersion: gnomeVersion,
	})
	if err != nil {
		return fmt.Errorf("ReportSchemaCatalogue RPC failed: %w", err)
	}
	return nil
}

// ReportKConfigCatalogue sends the KDE settings catalogue (KConfigXT schema
// entries, System Settings modules and global themes installed on this
// node) to the server.
func (c *Client) ReportKConfigCatalogue(ctx context.Context, entries []*pb.KConfigCatalogueEntry, kcms []*pb.KcmModule, themes []*pb.LookAndFeelPackage, plasmaVersion string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	_, err := c.client.ReportKConfigCatalogue(ctx, &pb.ReportKConfigCatalogueRequest{
		ClientId:      c.clientID,
		Entries:       entries,
		Kcms:          kcms,
		LookAndFeel:   themes,
		PlasmaVersion: plasmaVersion,
	})
	if err != nil {
		return fmt.Errorf("ReportKConfigCatalogue RPC failed: %w", err)
	}
	return nil
}

// ReportSystemdCatalogue sends the systemd unit inventory of this node to
// the server.
func (c *Client) ReportSystemdCatalogue(ctx context.Context, units []*pb.SystemdUnitInfo, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	_, err := c.client.ReportSystemdCatalogue(ctx, &pb.ReportSystemdCatalogueRequest{
		ClientId:       c.clientID,
		Units:          units,
		SystemdVersion: version,
	})
	if err != nil {
		return fmt.Errorf("ReportSystemdCatalogue RPC failed: %w", err)
	}
	return nil
}

// ReportPolkitCatalogue sends the polkit action catalogue to the server.
func (c *Client) ReportPolkitCatalogue(ctx context.Context, actions []*pb.PolkitActionDescription) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	_, err := c.client.ReportPolkitCatalogue(ctx, &pb.ReportPolkitCatalogueRequest{
		ClientId: c.clientID,
		Actions:  actions,
	})
	if err != nil {
		return fmt.Errorf("ReportPolkitCatalogue RPC failed: %w", err)
	}
	return nil
}

// clampInt32 safely converts an int to int32, clamping to [0, MaxInt32].
func clampInt32(v int) int32 {
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	if v < 0 {
		return 0
	}
	return int32(v) //nolint:gosec // G115: bounds checked above
}

// ReportMacInventory sends the mandatory access control inventory of the
// node (status, booleans or profiles, denial summary).
// It is always sent in full: the server keeps its rows, and the time they
// were reported, in tables of their own.
func (c *Client) ReportMacInventory(ctx context.Context, req *pb.ReportMacInventoryRequest) error {
	return c.ReportFact(ctx, true, &pb.NodeFactSection{Body: &pb.NodeFactSection_Mac{Mac: req}})
}

// ReportUpdatesInventory sends the Software updates state of the node.
// It is always sent in full, like the MAC inventory.
func (c *Client) ReportUpdatesInventory(ctx context.Context, inv *pb.UpdatesInventory) error {
	return c.ReportFact(ctx, true, &pb.NodeFactSection{Body: &pb.NodeFactSection_Updates{Updates: inv}})
}

// ReportMacActionResult answers a MAC_ACTION command with the proposal
// text or the error.
func (c *Client) ReportMacActionResult(ctx context.Context, actionID string, success bool, message, text string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, err := c.client.ReportMacActionResult(ctx, &pb.ReportMacActionResultRequest{
		ClientId: c.clientID,
		ActionId: actionID,
		Success:  success,
		Message:  message,
		Text:     text,
	})
	if err != nil {
		return fmt.Errorf("ReportMacActionResult RPC failed: %w", err)
	}
	return nil
}

// ReportUpdatesActionResult answers an UPDATES_ACTION command with the
// outcome and the engine's output.
func (c *Client) ReportUpdatesActionResult(ctx context.Context, actionID string, success bool, message, text string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, err := c.client.ReportUpdatesActionResult(ctx, &pb.ReportUpdatesActionResultRequest{
		ClientId: c.clientID,
		ActionId: actionID,
		Success:  success,
		Message:  message,
		Text:     text,
	})
	if err != nil {
		return fmt.Errorf("ReportUpdatesActionResult RPC failed: %w", err)
	}
	return nil
}
