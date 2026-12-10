// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"log"
	"regexp"
	"strconv"
	"strings"

	"github.com/VuteTech/Bor/server/internal/models"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// nodeFactsRepository is the subset of database.NodeFactsRepository used
// by PolicyServer.
type nodeFactsRepository interface {
	PutNodeFact(ctx context.Context, nodeID, kind, sha256 string, data any) error
	TouchNodeFact(ctx context.Context, nodeID, kind, sha256 string) (bool, error)
}

// WithNodeFactsRepository enables the node facts report.
func (s *PolicyServer) WithNodeFactsRepository(repo nodeFactsRepository) *PolicyServer {
	s.factsRepo = repo
	return s
}

// Limits for node-reported data; agent data is untrusted input.
const (
	maxFactSections     = 16
	maxCryptoAssets     = 2000
	maxCryptoAttrs      = 16
	maxCryptoField      = 255
	maxCryptoSourceText = 1024
)

var factSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ReportNodeFacts stores each section of a node's report with the store
// of its kind, and records the section in node_facts. A failing section
// does not stop the others: its error is returned in its result.
func (s *PolicyServer) ReportNodeFacts(ctx context.Context, req *pb.ReportNodeFactsRequest) (*pb.ReportNodeFactsResponse, error) {
	node, err := s.resolveNode(ctx, req.GetClientId())
	if err != nil {
		return nil, err
	}
	if len(req.GetSections()) > maxFactSections {
		return nil, status.Errorf(codes.InvalidArgument, "too many sections")
	}
	resp := &pb.ReportNodeFactsResponse{}
	for _, sec := range req.GetSections() {
		resp.Results = append(resp.Results, s.storeFactSection(ctx, node, sec))
	}
	return resp, nil
}

// factKind returns the kind of a section's body, "" without a body.
func factKind(sec *pb.NodeFactSection) string {
	switch sec.GetBody().(type) {
	case *pb.NodeFactSection_System:
		return models.FactSystem
	case *pb.NodeFactSection_Hardware:
		return models.FactHardware
	case *pb.NodeFactSection_Mac:
		return models.FactMac
	case *pb.NodeFactSection_Updates:
		return models.FactUpdates
	case *pb.NodeFactSection_DiskEncryption:
		return models.FactDiskEncryption
	case *pb.NodeFactSection_Crypto:
		return models.FactCrypto
	case *pb.NodeFactSection_Network:
		return models.FactNetwork
	case *pb.NodeFactSection_RemoteShell:
		return models.FactRemoteShell
	case *pb.NodeFactSection_RemoteDesktop:
		return models.FactRemoteDesktop
	}
	return ""
}

func knownFactKind(kind string) bool {
	switch kind {
	case models.FactSystem, models.FactHardware, models.FactMac, models.FactUpdates,
		models.FactDiskEncryption, models.FactCrypto, models.FactNetwork, models.FactRemoteShell,
		models.FactRemoteDesktop:
		return true
	}
	return false
}

func (s *PolicyServer) storeFactSection(ctx context.Context, node *models.Node, sec *pb.NodeFactSection) *pb.NodeFactResult {
	kind := sec.GetKind()
	res := &pb.NodeFactResult{Kind: cleanString(kind, 32)}
	if !knownFactKind(kind) {
		res.Error = "unknown kind"
		return res
	}
	sha := sec.GetSha256()
	if sha != "" && !factSHA256Pattern.MatchString(sha) {
		res.Error = "sha256 is malformed"
		return res
	}
	if sec.GetUnchanged() {
		if s.factsRepo == nil {
			return res
		}
		found, err := s.factsRepo.TouchNodeFact(ctx, node.ID, kind, sha)
		if err != nil {
			log.Printf("WARNING: node facts: %v", err)
			res.Error = "failed to record the section"
		}
		res.Resend = err == nil && !found
		return res
	}
	if factKind(sec) != kind {
		res.Error = "the body does not match the kind"
		return res
	}

	// data is the body kept in node_facts for kinds without a table of
	// their own.
	var data any
	var err error
	switch body := sec.GetBody().(type) {
	case *pb.NodeFactSection_System:
		info := systemFactsInfo(body.System)
		data = info
		err = s.nodeSvc.ProcessHeartbeat(ctx, node.ID, info)
	case *pb.NodeFactSection_Hardware:
		data = sanitizeHardware(body.Hardware)
	case *pb.NodeFactSection_Crypto:
		data = sanitizeCryptoInventory(body.Crypto)
	case *pb.NodeFactSection_Network:
		data = sanitizeNetworkInventory(body.Network)
	case *pb.NodeFactSection_RemoteShell:
		data = remoteShellCapability(body.RemoteShell)
	case *pb.NodeFactSection_RemoteDesktop:
		data = remoteDesktopCapability(body.RemoteDesktop)
	case *pb.NodeFactSection_Mac:
		err = s.storeMacInventory(ctx, node, body.Mac)
	case *pb.NodeFactSection_Updates:
		err = s.storeUpdatesInventory(ctx, node, body.Updates)
	case *pb.NodeFactSection_DiskEncryption:
		data = diskEncryptionFacts(body.DiskEncryption)
		if s.diskEncSvc != nil {
			// Pending tasks are fetched with GetDiskEncryptionTasks.
			if _, perr := s.diskEncSvc.ProcessStateReport(ctx, node, body.DiskEncryption); perr != nil {
				err = diskEncError("process disk encryption state", perr)
			}
		}
	}
	if err != nil {
		res.Error = status.Convert(err).Message()
		return res
	}
	if s.factsRepo != nil {
		if perr := s.factsRepo.PutNodeFact(ctx, node.ID, kind, sha, data); perr != nil {
			log.Printf("WARNING: node facts: %v", perr)
			res.Error = "failed to record the section"
		}
	}
	return res
}

// systemFactsInfo is the node metadata of a system section, bounded like
// the heartbeat's.
func systemFactsInfo(sf *pb.SystemFacts) *models.NodeHeartbeatInfo {
	f := func(v string) string { return cleanString(v, maxCryptoField) }
	envs := make([]string, 0, len(sf.GetDesktopEnvs()))
	for i, d := range sf.GetDesktopEnvs() {
		if i >= 16 {
			break
		}
		envs = append(envs, f(d))
	}
	return &models.NodeHeartbeatInfo{
		FQDN: f(sf.GetFqdn()), IPAddress: f(sf.GetIpAddress()),
		OSName: f(sf.GetOsName()), OSVersion: f(sf.GetOsVersion()),
		DesktopEnvs: envs, AgentVersion: f(sf.GetAgentVersion()),
		MachineID: f(sf.GetMachineId()), LSM: f(sf.GetLsm()), LSMMode: f(sf.GetLsmMode()),
	}
}

func sanitizeHardware(h *pb.HardwareInfo) *models.HardwareInfo {
	f := func(s string) string { return cleanString(s, maxCryptoField) }
	return &models.HardwareInfo{
		SysVendor: f(h.GetSysVendor()), ProductName: f(h.GetProductName()),
		ProductVersion: f(h.GetProductVersion()), BIOSVendor: f(h.GetBiosVendor()),
		BIOSVersion: f(h.GetBiosVersion()), BIOSDate: f(h.GetBiosDate()),
		TPMVersion: f(h.GetTpmVersion()),
	}
}

// sanitizeCryptoInventory bounds and cleans a reported crypto section.
func sanitizeCryptoInventory(in *pb.CryptoInventory) *models.CryptoInventoryData {
	f := func(s string) string { return cleanString(s, maxCryptoField) }
	inv := &models.CryptoInventoryData{Assets: []models.CryptoAsset{}}
	for i, a := range in.GetAssets() {
		if i >= maxCryptoAssets {
			break
		}
		asset := models.CryptoAsset{
			Category: f(a.GetCategory()), Component: f(a.GetComponent()),
			Product: f(a.GetProduct()), Version: f(a.GetVersion()),
			Usage: f(a.GetUsage()), Algorithm: f(a.GetAlgorithm()),
			Parameter: f(a.GetParameter()), Source: cleanString(a.GetSource(), maxCryptoSourceText),
		}
		for k, v := range a.GetAttrs() {
			if len(asset.Attrs) >= maxCryptoAttrs {
				break
			}
			if asset.Attrs == nil {
				asset.Attrs = map[string]string{}
			}
			asset.Attrs[f(k)] = f(v)
		}
		inv.Assets = append(inv.Assets, asset)
	}
	return inv
}

// diskEncryptionFacts keeps the cryptography of a disk encryption report
// for the node's inventory.
func diskEncryptionFacts(req *pb.ReportDiskEncryptionStateRequest) *models.DiskEncryptionFacts {
	f := func(s string) string { return cleanString(s, maxCryptoField) }
	out := &models.DiskEncryptionFacts{Volumes: []models.DiskEncryptionVol{}}
	if p := req.GetPlatform(); p != nil {
		out.TPM2Present = p.GetTpm2Present()
		out.SecureBoot = strings.ToLower(strings.TrimPrefix(p.GetSecureBoot().String(), "SECURE_BOOT_STATE_"))
	}
	for i, v := range req.GetVolumes() {
		if i >= 64 {
			break
		}
		vol := models.DiskEncryptionVol{
			Mapping: f(v.GetMappingName()), IsSystem: v.GetIsSystem(),
			LUKSVersion: v.GetLuksVersion(), Cipher: f(v.GetCipher()), KeyBits: v.GetVolumeKeyBits(),
		}
		for j, m := range v.GetMountpoints() {
			if j >= 16 {
				break
			}
			vol.Mountpoints = append(vol.Mountpoints, f(m))
		}
		seen := map[string]bool{}
		tang := map[string]bool{}
		for _, ks := range v.GetKeyslots() {
			for _, u := range ks.GetTangUrls() {
				tang[u] = true
			}
			if len(ks.GetTangUrls()) == 0 && strings.Contains(ks.GetClevisPin(), "tang") {
				tang["slot "+strconv.FormatUint(uint64(ks.GetIndex()), 10)] = true
			}
			if kdf := f(ks.GetKdf()); kdf != "" && !seen[kdf] && len(vol.KDFs) < 8 {
				seen[kdf] = true
				vol.KDFs = append(vol.KDFs, kdf)
			}
		}
		vol.TangServers = min(len(tang), 64)
		out.Volumes = append(out.Volumes, vol)
	}
	for i, m := range req.GetUnencryptedSystemMounts() {
		if i >= 32 {
			break
		}
		out.UnencryptedMounts = append(out.UnencryptedMounts, f(m.GetMountpoint()))
	}
	return out
}

// recordLegacyFact records a report that came through one of the older
// per-kind calls, so node_facts covers agents older than 0.11.0 too.
func (s *PolicyServer) recordLegacyFact(ctx context.Context, node *models.Node, kind string, data any) {
	if s.factsRepo == nil {
		return
	}
	if err := s.factsRepo.PutNodeFact(ctx, node.ID, kind, "", data); err != nil {
		log.Printf("WARNING: node facts: %v", err)
	}
}
