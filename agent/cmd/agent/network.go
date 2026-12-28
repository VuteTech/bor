// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VuteTech/Bor/agent/internal/config"
	"github.com/VuteTech/Bor/agent/internal/nm"
	"github.com/VuteTech/Bor/agent/internal/policy"
	"github.com/VuteTech/Bor/agent/internal/policyclient"
	"github.com/VuteTech/Bor/agent/internal/sysinfo"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// networkCacheEntry holds a network policy alongside its binding
// priority.
type networkCacheEntry struct {
	id       string
	name     string
	priority int32
	version  int32
	policy   *pb.NetworkPolicy
}

var (
	networkCacheMu sync.Mutex
	networkCache   = make(map[string]networkCacheEntry)
)

// networkSnapshotStaging accumulates network policies during a SNAPSHOT.
var networkSnapshotStaging map[string]networkCacheEntry

// networkSyncMu serialises syncs: each one talks to NetworkManager and
// may wait for a connection to come up again.
var networkSyncMu sync.Mutex

// networkSyncTimeout bounds one sync, the commit-confirm wait included.
const networkSyncTimeout = 5 * time.Minute

// networkReconcileInterval is how often the profiles are checked again
// without an event: it removes profiles that were kept while in use and
// retries after a suspension ends.
const networkReconcileInterval = 10 * time.Minute

// networkFallbackInterval replaces it while a fallback profile is part
// of the policies: the agent has to notice that the node is offline.
const networkFallbackInterval = time.Minute

// A result the server did not receive is sent again after
// networkReportRetryDelay, at most networkReportMaxRetries times in a
// row; after that the next reconcile reports it.
const (
	networkReportRetryDelay = 20 * time.Second
	networkReportMaxRetries = 6
)

// networkReportRetries counts the retries in a row. Guarded by
// networkSyncMu.
var networkReportRetries int

// networkReconcileEvery is the interval of the running ticker. Guarded
// by networkSyncMu.
var networkReconcileEvery time.Duration

// networkSignalDebounce collects the bursts of signals NetworkManager
// sends for one change.
const networkSignalDebounce = 3 * time.Second

// networkReconcileCancel stops the reconcile ticker; nil when none
// runs. Guarded by networkSyncMu.
var networkReconcileCancel context.CancelFunc

func networkCachePut(e networkCacheEntry) {
	networkCacheMu.Lock()
	defer networkCacheMu.Unlock()
	networkCache[e.id] = e
}

func networkCacheRemove(id string) bool {
	networkCacheMu.Lock()
	defer networkCacheMu.Unlock()
	if _, ok := networkCache[id]; !ok {
		return false
	}
	delete(networkCache, id)
	return true
}

func networkCacheReplace(m map[string]networkCacheEntry) {
	networkCacheMu.Lock()
	defer networkCacheMu.Unlock()
	if m == nil {
		m = make(map[string]networkCacheEntry)
	}
	networkCache = m
}

func networkCacheEntries() []policy.NetworkEntry {
	networkCacheMu.Lock()
	defer networkCacheMu.Unlock()
	entries := make([]policy.NetworkEntry, 0, len(networkCache))
	for _, e := range networkCache {
		entries = append(entries, policy.NetworkEntry{ID: e.id, Name: e.name, Priority: e.priority, Version: e.version, Policy: e.policy})
	}
	return entries
}

// networkDeps returns the paths of the type on this node.
func networkDeps(cfg *config.Config) *policy.NetworkDeps {
	deps := policy.DefaultNetworkDeps()
	if dir := cfg.Enrollment.DataDir; dir != "" {
		deps.StatePath = filepath.Join(dir, filepath.Base(policy.NetworkStateFile))
		deps.SuspendPath = filepath.Join(dir, filepath.Base(policy.NetworkSuspendFile))
	}
	deps.NodeID = cfg.Agent.ClientID
	return deps
}

// networkServerIPs resolves the addresses of the Bor server.
func networkServerIPs(cfg *config.Config) []string {
	host := cfg.Server.Address
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return nil
	}
	return addrs
}

// connectNetworkBackend fills in what a sync and the inventory need to
// talk to NetworkManager. The returned function closes the connection.
func connectNetworkBackend(deps *policy.NetworkDeps) func() {
	backend, err := nm.Connect()
	switch {
	case err == nil:
		deps.Backend = backend
		return backend.Close
	case !errors.Is(err, nm.ErrNotRunning):
		log.Printf("network: %v", err)
	}
	return func() {}
}

// collectNetworkFacts describes the node's network for the server.
func collectNetworkFacts(cfg *config.Config) *pb.NodeFactSection {
	deps := networkDeps(cfg)
	defer connectNetworkBackend(deps)()
	return &pb.NodeFactSection{Body: &pb.NodeFactSection_Network{Network: policy.NetworkInventoryOf(deps)}}
}

// triggerNetworkSync applies the bound network policies and reports
// their compliance.
func triggerNetworkSync(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	networkSyncMu.Lock()
	defer networkSyncMu.Unlock()

	entries := networkCacheEntries()
	// The server sends a policy without content when it cannot open the
	// secrets of the policy for this node. Treating that as "no
	// connections" would remove the profiles the node is using, so the
	// network is left as it is until the content arrives.
	if withheld := networkWithheld(entries); len(withheld) > 0 {
		for _, e := range entries {
			if e.Policy != nil {
				continue
			}
			log.Printf("Network policy %q arrived without content: the server could not open its secrets for this node; the network is left unchanged", e.Name)
			if err := client.ReportComplianceForVersion(ctx, e.ID, e.Version, pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, networkWithheldMessage, nil); err != nil {
				log.Printf("Failed to report compliance for Network policy %q: %v", e.Name, err)
			}
		}
		return
	}
	deps := networkDeps(cfg)
	state := policy.LoadNetworkState(deps.StatePath)
	if len(entries) == 0 && len(state.Profiles) == 0 && len(state.Certs) == 0 {
		if _, err := os.Stat(deps.ConfDropIn); err != nil {
			stopNetworkReconcilerLocked()
			return // nothing bound and nothing left to clean up
		}
	}

	defer connectNetworkBackend(deps)()
	deps.IssueCertificate = client.IssueNetworkCertificate
	deps.ScepRelay = client.RelayScep
	deps.RegisterPeer = client.RegisterWireguardPeer
	deps.ServerIPs = func() []string { return networkServerIPs(cfg) }

	si := sysinfo.Collect()
	hostname, _ := os.Hostname()
	deps.Vars = map[string]string{
		"hostname": hostname, "fqdn": si.FQDN,
		"node_id": cfg.Agent.ClientID, "machine_id": si.MachineID,
	}
	deps.BeforeWrite = func(paths ...string) { suppressManagedWrites(cfg, paths...) }
	// The server is reachable when it answers a heartbeat. The call is
	// repeated until the deadline: the stream reconnects after the
	// connection was brought up again.
	deps.Confirm = func(cctx context.Context) error {
		var last error
		for {
			if _, last = client.Heartbeat(cctx, nil, agentCreds.trustFingerprint()); last == nil {
				return nil
			}
			select {
			case <-cctx.Done():
				return last
			case <-time.After(3 * time.Second):
			}
		}
	}

	suppressManagedWrites(cfg, policy.NetworkManagedPaths(deps)...)
	defer updateWatcher(cfg)

	syncCtx, cancel := context.WithTimeout(ctx, networkSyncTimeout)
	defer cancel()
	result := policy.SyncNetwork(syncCtx, deps, entries)
	if len(entries) == 0 && result.Changed {
		log.Println("Network policy synced (0 policies): the profiles and settings Bor created were removed")
	}
	unreported := false
	for _, e := range entries {
		r := result.Policies[e.ID]
		log.Printf("Network policy %q synced: %s - %s", e.Name, r.Status.String(), r.Message)
		if err := client.ReportComplianceForVersion(ctx, e.ID, e.Version, r.Status, r.Message, r.Items); err != nil {
			unreported = true
		}
	}
	// A change of the network resets the connection to the server, and
	// a rollback is exactly what the server has to hear about: the
	// result is reported again once the connection is back.
	if unreported && networkReportRetries < networkReportMaxRetries {
		networkReportRetries++
		time.AfterFunc(networkReportRetryDelay, func() {
			if ctx.Err() == nil {
				triggerNetworkSync(ctx, client, cfg)
			}
		})
	} else if !unreported {
		networkReportRetries = 0
	}
	reportNetworkSuspension(ctx, client, deps)
	if err := client.ReportFact(ctx, false, &pb.NodeFactSection{
		Body: &pb.NodeFactSection_Network{Network: policy.NetworkInventoryOf(deps)},
	}); err != nil {
		log.Printf("network: failed to report the inventory: %v", err)
	}

	if len(entries) > 0 || len(policy.LoadNetworkState(deps.StatePath).Profiles) > 0 {
		every := networkReconcileInterval
		if result.Fallback {
			every = networkFallbackInterval
		}
		startNetworkReconcilerLocked(ctx, client, cfg, every)
	} else {
		stopNetworkReconcilerLocked()
	}
}

// reportNetworkSuspension tells the server once that enforcement was
// suspended on the node, as an event in the node's tamper history.
func reportNetworkSuspension(ctx context.Context, client *policyclient.Client, deps *policy.NetworkDeps) {
	s := policy.LoadNetworkSuspension(deps.SuspendPath, time.Now())
	if s == nil || s.Reported {
		return
	}
	desc := "Enforcement of network policies was suspended on the node with 'bor-agent network suspend' until " + s.Until.Format(time.RFC3339)
	if err := client.ReportUnitTamperEvent(ctx, "network:suspend", desc, nil); err != nil {
		log.Printf("network: failed to report the suspension: %v", err)
		return
	}
	s.Reported = true
	if err := policy.SaveNetworkSuspension(deps.SuspendPath, *s); err != nil {
		log.Printf("network: failed to record that the suspension was reported: %v", err)
	}
}

// startNetworkReconcilerLocked starts the periodic check; the caller
// holds networkSyncMu.
func startNetworkReconcilerLocked(ctx context.Context, client *policyclient.Client, cfg *config.Config, every time.Duration) {
	if networkReconcileCancel != nil {
		if networkReconcileEvery == every {
			return
		}
		networkReconcileCancel()
	}
	// The check runs syncs, and a sync that finds another interval gets
	// here with the context of the check that started it. The new check
	// must not hang on that context: it is cancelled two lines above, and
	// the new check would end before its first run, for good. The checks
	// end through stopNetworkReconciler.
	base := context.WithoutCancel(ctx)
	tickCtx, cancel := context.WithCancel(base)
	networkReconcileCancel, networkReconcileEvery = cancel, every

	// NetworkManager says when a profile changes; that catches changes
	// that never touch a file the agent watches. The agent's own writes
	// send the same signals, and the sync they cause finds nothing to do.
	signals := make(chan struct{}, 1)
	if err := nm.WatchProfiles(tickCtx, func() {
		select {
		case signals <- struct{}{}:
		default:
		}
	}); err != nil && !errors.Is(err, nm.ErrNotRunning) {
		log.Printf("network: cannot follow the changes NetworkManager reports: %v", err)
	}
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-tickCtx.Done():
				return
			case <-ticker.C:
				// With base: a sync that replaces this check finishes
				// its reports.
				triggerNetworkSync(base, client, cfg)
			case <-signals:
				// Wait for the burst to end, and for a sync that is
				// running to finish, before looking.
				select {
				case <-tickCtx.Done():
					return
				case <-time.After(networkSignalDebounce):
				}
				select {
				case <-signals:
				default:
				}
				if networkDrifted(cfg) {
					triggerNetworkSync(base, client, cfg)
				}
			}
		}
	}()
}

func stopNetworkReconcilerLocked() {
	if networkReconcileCancel != nil {
		networkReconcileCancel()
		networkReconcileCancel = nil
	}
}

func stopNetworkReconciler() {
	networkSyncMu.Lock()
	defer networkSyncMu.Unlock()
	stopNetworkReconcilerLocked()
}

// networkManagedPaths returns the files the watcher guards for this
// type.
func networkManagedPaths(cfg *config.Config) []string {
	return policy.NetworkManagedPaths(networkDeps(cfg))
}

// isNetworkManagedPath reports whether a tampered path belongs to this
// type.
func isNetworkManagedPath(cfg *config.Config, path string) bool {
	return policy.IsNetworkManagedPath(networkDeps(cfg), path)
}

// runNetworkCommand implements `bor-agent network status|suspend|resume`.
// It runs before the daemon start-up path and exits the process.
func runNetworkCommand(args []string, configPath string) {
	fs := flag.NewFlagSet("network", flag.ExitOnError)
	duration := fs.Duration("for", time.Hour, "how long enforcement stays suspended (at most 24h)")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: bor-agent network <command> [options]

Commands:
  status    Show the profiles Bor manages on this node and any suspension.
  suspend   Pause the enforcement of network policies for a limited time,
            to repair the network by hand. The server is told about it.
  resume    End a suspension now.

Options:
`)
		fs.PrintDefaults()
	}
	if len(args) == 0 {
		fs.Usage()
		os.Exit(2)
	}
	command := args[0]
	_ = fs.Parse(args[1:])

	cfg, err := config.Load(configPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	deps := networkDeps(cfg)

	switch command {
	case "status":
		state := policy.LoadNetworkState(deps.StatePath)
		if len(state.Profiles) == 0 {
			fmt.Println("Bor manages no network profiles on this node.")
		}
		for uuid, p := range state.Profiles {
			fmt.Printf("%s  %s  %s\n", uuid, p.Name, p.File)
			if p.FailedReason != "" {
				fmt.Printf("    last change rolled back: %s\n", p.FailedReason)
			}
		}
		if s := policy.LoadNetworkSuspension(deps.SuspendPath, time.Now()); s != nil {
			fmt.Printf("Enforcement is suspended until %s.\n", s.Until.Format(time.RFC3339))
		}
	case "suspend":
		if os.Geteuid() != 0 {
			log.Fatal("bor-agent network suspend must be run as root")
		}
		if *duration <= 0 || *duration > 24*time.Hour {
			log.Fatal("--for must be between 1s and 24h")
		}
		until := time.Now().Add(*duration).Truncate(time.Second)
		if err := policy.SaveNetworkSuspension(deps.SuspendPath, policy.NetworkSuspension{Until: until}); err != nil {
			log.Fatalf("Failed to suspend: %v", err)
		}
		fmt.Printf("Network policies are not enforced until %s.\n", until.Format(time.RFC3339))
		fmt.Println("Changes made by hand are overwritten afterwards. The Bor server records this suspension.")
	case "resume":
		if os.Geteuid() != 0 {
			log.Fatal("bor-agent network resume must be run as root")
		}
		if err := policy.SaveNetworkSuspension(deps.SuspendPath, policy.NetworkSuspension{}); err != nil {
			log.Fatalf("Failed to resume: %v", err)
		}
		fmt.Println("Network policies are enforced again within a few minutes, or at once after: systemctl restart bor-agent")
	default:
		fs.Usage()
		os.Exit(2)
	}
}

// networkDrifted reports whether a profile Bor created is gone or its
// file differs from what the agent wrote. It reads the state without
// changing anything, so the agent's own writes do not start a sync.
func networkDrifted(cfg *config.Config) bool {
	networkSyncMu.Lock()
	defer networkSyncMu.Unlock()
	deps := networkDeps(cfg)
	return policy.NetworkDrifted(deps)
}

// networkFactsCfg is the configuration the periodic network inventory
// uses; set when the agent connects.
var networkFactsCfg atomic.Pointer[config.Config]

func networkFactsConfig() *config.Config {
	if cfg := networkFactsCfg.Load(); cfg != nil {
		return cfg
	}
	return &config.Config{}
}

const networkWithheldMessage = "The server did not send the content of this policy: its secrets could not be opened for this node. The network settings are left unchanged."

// networkWithheld returns the ids of the policies that arrived without
// content.
func networkWithheld(entries []policy.NetworkEntry) []string {
	var out []string
	for _, e := range entries {
		if e.Policy == nil {
			out = append(out, e.ID)
		}
	}
	return out
}
