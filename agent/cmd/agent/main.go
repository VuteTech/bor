// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package main is the entry point for the Bor agent daemon.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/VuteTech/Bor/agent/internal/config"
	"github.com/VuteTech/Bor/agent/internal/filewatcher"
	"github.com/VuteTech/Bor/agent/internal/logind"
	"github.com/VuteTech/Bor/agent/internal/luks"
	"github.com/VuteTech/Bor/agent/internal/notify"
	"github.com/VuteTech/Bor/agent/internal/policy"
	"github.com/VuteTech/Bor/agent/internal/policyclient"
	"github.com/VuteTech/Bor/agent/internal/procinfo"
	"github.com/VuteTech/Bor/agent/internal/sessionaccess"
	"github.com/VuteTech/Bor/agent/internal/sysinfo"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
	"github.com/godbus/dbus/v5"
	"google.golang.org/protobuf/proto"
)

const defaultConfigPath = "/etc/bor/config.yaml"

// Version is set at build time via -ldflags "-X main.Version=x.y.z".
var Version = "dev"

// kconfigCacheEntry is one active KDE Plasma policy with its binding priority.
type kconfigCacheEntry struct {
	id       string
	name     string
	priority int32
	policy   *pb.KConfigPolicy
}

// kconfigCache maps policy ID -> KConfig policy + priority for all active Kconfig policies.
// It is maintained across streaming events so that a full re-merge and
// sync can be performed whenever any single policy changes or is deleted.
var kconfigCache policyCache[kconfigCacheEntry]

// kconfigSnapshotStaging accumulates KConfig policies during a SNAPSHOT.
// It is nil when not inside a snapshot sequence.
var kconfigSnapshotStaging map[string]kconfigCacheEntry

// kconfigCatalogueReported is set once this node's KDE settings catalogue
// (KConfigXT schemas and System Settings modules) reached the server.
var kconfigCatalogueReported bool

// kdeNotifier handles desktop notifications and app reconfigure via D-Bus.
var kdeNotifier = notify.New()

// notifyConfig holds the current server-provided notification settings.
// It is refreshed on each stream connect.
var notifyConfig = notify.Config{
	Enabled:  true,
	Cooldown: 5 * time.Minute,
	Message:  "Desktop policies have been updated. Please log out and log back in for all changes to take effect.",
}

// firefoxCache maps policy ID -> proto policy for all active Firefox policies.
var firefoxCache policyCache[*pb.FirefoxPolicy]

// firefoxSnapshotStaging accumulates Firefox proto policies during a SNAPSHOT.
var firefoxSnapshotStaging map[string]*pb.FirefoxPolicy

// firefoxNotifier handles desktop notifications for Firefox policy changes.
var firefoxNotifier = notify.New()

// firefoxNotifyConfig holds Firefox-specific notification settings.
var firefoxNotifyConfig = notify.Config{
	Enabled:  true,
	Cooldown: 5 * time.Minute,
	Message:  "Firefox policies have been updated. Please restart Firefox for all changes to take effect.",
}

// thunderbirdCache maps policy ID -> proto policy for all active Thunderbird policies.
var thunderbirdCache policyCache[*pb.ThunderbirdPolicy]

// thunderbirdSnapshotStaging accumulates Thunderbird proto policies during a SNAPSHOT.
var thunderbirdSnapshotStaging map[string]*pb.ThunderbirdPolicy

// thunderbirdNotifier handles desktop notifications for Thunderbird policy changes.
var thunderbirdNotifier = notify.New()

// thunderbirdNotifyConfig holds Thunderbird-specific notification settings.
var thunderbirdNotifyConfig = notify.Config{
	Enabled:  true,
	Cooldown: 5 * time.Minute,
	Message:  "Thunderbird policies have been updated. Please restart Thunderbird for all changes to take effect.",
}

// chromeCache maps policy ID -> proto policy for all active Chrome policies.
var chromeCache policyCache[*pb.ChromePolicy]

// chromeSnapshotStaging accumulates Chrome proto policies during a SNAPSHOT.
// It is nil when not inside a snapshot sequence.
var chromeSnapshotStaging map[string]*pb.ChromePolicy

// chromeNotifier handles desktop notifications for Chrome policy changes.
var chromeNotifier = notify.New()

// chromeNotifyConfig holds Chrome-specific notification settings.
var chromeNotifyConfig = notify.Config{
	Enabled:  true,
	Cooldown: 5 * time.Minute,
	Message:  "Chrome/Chromium policies have been updated. Please restart your browser for all changes to take effect.",
}

// edgeCache maps policy ID -> proto policy for all active Edge policies.
var edgeCache policyCache[*pb.EdgePolicy]

// edgeSnapshotStaging accumulates Edge proto policies during a SNAPSHOT.
// It is nil when not inside a snapshot sequence.
var edgeSnapshotStaging map[string]*pb.EdgePolicy

// edgeNotifier handles desktop notifications for Edge policy changes.
var edgeNotifier = notify.New()

// edgeNotifyConfig holds Edge-specific notification settings.
var edgeNotifyConfig = notify.Config{
	Enabled:  true,
	Cooldown: 5 * time.Minute,
	Message:  "Microsoft Edge policies have been updated. Please restart Edge for all changes to take effect.",
}

// dconfCacheEntry holds a DConf policy alongside its binding priority and name.
type dconfCacheEntry struct {
	id       string
	name     string
	priority int32
	policy   *pb.DConfPolicy
}

// dconfCache maps policy ID -> DConf policy + priority for all active Dconf policies.
var dconfCache policyCache[dconfCacheEntry]

// dconfSnapshotStaging accumulates DConf policies during a SNAPSHOT.
var dconfSnapshotStaging map[string]dconfCacheEntry

// dconfSchemaIndex caches the set of schema IDs available on this node.
// Built once at startup by ScanGSettingsSchemas and used for compliance checks.
var dconfSchemaIndex map[string]struct{}

// polkitCacheEntry holds a Polkit policy alongside its binding priority and name.
type polkitCacheEntry struct {
	id       string
	name     string
	priority int32
	policy   *pb.PolkitPolicy
}

// polkitCache maps policy ID -> Polkit policy + priority for all active Polkit policies.
var polkitCache policyCache[polkitCacheEntry]

// polkitSnapshotStaging accumulates Polkit policies during a SNAPSHOT.
var polkitSnapshotStaging map[string]polkitCacheEntry

// firewalldCacheEntry holds a Firewalld policy alongside its binding priority and name.
type firewalldCacheEntry struct {
	id       string
	name     string
	priority int32
	policy   *pb.FirewalldPolicy
}

// firewalldCache maps policy ID -> Firewalld policy + priority for all active Firewalld policies.
var firewalldCache policyCache[firewalldCacheEntry]

// firewalldSnapshotStaging accumulates Firewalld policies during a SNAPSHOT.
var firewalldSnapshotStaging map[string]firewalldCacheEntry

// flatpakCacheEntry holds a Flatpak policy alongside its binding priority and name.
type flatpakCacheEntry struct {
	id       string
	name     string
	priority int32
	policy   *pb.FlatpakPolicy
}

// flatpakCache maps policy ID -> Flatpak policy + priority for all active Flatpak policies.
var flatpakCache policyCache[flatpakCacheEntry]

// flatpakSnapshotStaging accumulates Flatpak policies during a SNAPSHOT.
var flatpakSnapshotStaging map[string]flatpakCacheEntry

// flatpakSyncMu ensures only one Flatpak sync (which may download and install
// applications for minutes) runs at a time. Syncs are always go-dispatched so
// they never block the gRPC stream goroutine; the auto-update ticker takes the
// same mutex.
var flatpakSyncMu sync.Mutex

// flatpakLastDesired / flatpakLastIDs hold the merged desired state and the
// policy IDs computed by the most recent sync. The auto-update ticker uses
// them (under flatpakSyncMu) instead of touching the stream-owned cache.
var (
	flatpakLastDesired policy.FlatpakDesired
	flatpakLastIDs     []string
)

// flatpakUpdaterCancel stops the auto-update ticker goroutine; nil when no
// ticker is running. flatpakUpdaterInterval is the interval it was started
// with, so a changed interval restarts it. Both are guarded by flatpakSyncMu.
var (
	flatpakUpdaterCancel   context.CancelFunc
	flatpakUpdaterInterval time.Duration
)

// polkitActionsReported tracks whether the polkit action catalogue has been
// reported to the server in this agent session.
var polkitActionsReported bool

// sessionAccessCacheEntry holds a SessionAccess policy with its binding
// priority and name.
type sessionAccessCacheEntry struct {
	id       string
	name     string
	priority int32
	policy   *pb.SessionAccessPolicy
}

// sessionAccessCache maps policy ID -> SessionAccess policy for all active
// SessionAccess policies.
var sessionAccessCache = make(map[string]sessionAccessCacheEntry)

// sessionAccessSnapshotStaging accumulates SessionAccess policies during a SNAPSHOT.
var sessionAccessSnapshotStaging map[string]sessionAccessCacheEntry

// sessionLogind wraps loginctl for session enumeration and lock/terminate.
var sessionLogind = logind.New()

// sessionEnforcer runs the Layer-1 session access enforcement loop. Started
// once in main(); rules are refreshed by syncAllSessionAccess.
var sessionEnforcer = sessionaccess.New(sessionLogind, sessionaccess.NewNotifyAlerter())

// sessionPamManaged tracks whether Bor currently owns a pam_time managed block
// in /etc/security/time.conf, so the file watcher watches it only while it is
// under management.
var sessionPamManaged bool

// sessionAccessMu serialises everything that touches SessionAccess state:
// sessionAccessCache, sessionPamManaged, the time.conf write and the enforcer
// rule swap. syncAllSessionAccess is reached from both the policy-stream
// goroutine and the file watcher's tamper goroutine, so without this the cache
// could be iterated and written concurrently.
var sessionAccessMu sync.Mutex

// sessionAccessPut stores a policy in the cache under sessionAccessMu.
func sessionAccessPut(e sessionAccessCacheEntry) {
	sessionAccessMu.Lock()
	defer sessionAccessMu.Unlock()
	sessionAccessCache[e.id] = e
}

// sessionAccessRemove deletes a policy from the cache under sessionAccessMu and
// reports whether it was present.
func sessionAccessRemove(id string) bool {
	sessionAccessMu.Lock()
	defer sessionAccessMu.Unlock()
	if _, ok := sessionAccessCache[id]; !ok {
		return false
	}
	delete(sessionAccessCache, id)
	return true
}

// sessionAccessReplace swaps the whole cache (snapshot completion) under
// sessionAccessMu; a nil map installs an empty cache.
func sessionAccessReplace(m map[string]sessionAccessCacheEntry) {
	sessionAccessMu.Lock()
	defer sessionAccessMu.Unlock()
	if m == nil {
		m = make(map[string]sessionAccessCacheEntry)
	}
	sessionAccessCache = m
}

// packageNotifier handles desktop notifications for Package policy changes.
var packageNotifier = notify.New()

// packageNotifyConfig holds Package-specific notification settings.
var packageNotifyConfig = notify.Config{
	Enabled:  true,
	Cooldown: 5 * time.Minute,
	Message:  "Package policies have been updated. Some system packages may have been installed, removed, or updated.",
}

// packageCacheEntry holds a PackagePolicy alongside its binding priority and name.
type packageCacheEntry struct {
	id       string
	name     string
	priority int32
	policy   *pb.PackagePolicy
}

// packageCache maps policy ID -> PackagePolicy + priority for all active Package policies.
var packageCache policyCache[packageCacheEntry]

// packageSnapshotStaging accumulates Package policies during a SNAPSHOT.
var packageSnapshotStaging map[string]packageCacheEntry

// pkgSyncMu ensures only one package sync (which may invoke PackageKit installs)
// runs at a time. Package operations can take minutes; we must not block the
// gRPC stream goroutine.
var pkgSyncMu sync.Mutex

// pkDBusConn is the system D-Bus connection used for all PackageKit calls.
// Opened once at startup; nil when D-Bus is not available.
var pkDBusConn *dbus.Conn

// repoFormat is the detected package manager's repository file format.
// Detected once at startup from /etc/os-release + binary presence.
var repoFormat policy.RepoFormat

// fileWatcher monitors Bor-managed files and restores them when modified externally.
var fileWatcher *filewatcher.FileWatcher

// resolveEnrollToken returns the enrollment token from the most secure
// available source: --token-file > BOR_ENROLLMENT_TOKEN > --token.
func resolveEnrollToken(cliToken, tokenFilePath string) string {
	if tokenFilePath != "" {
		data, err := os.ReadFile(tokenFilePath) //nolint:gosec // G304: path from trusted CLI flag
		if err != nil {
			log.Fatalf("Failed to read token file %s: %v", tokenFilePath, err)
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			log.Fatalf("Token file %s is empty", tokenFilePath)
		}
		return token
	}
	if envToken := os.Getenv("BOR_ENROLLMENT_TOKEN"); envToken != "" {
		return envToken
	}
	if cliToken != "" {
		log.Println("WARNING: passing enrollment token via --token CLI flag exposes it in process listings; prefer --token-file or BOR_ENROLLMENT_TOKEN")
	}
	return cliToken
}

func main() {
	configPath := flag.String("config", defaultConfigPath, "path to configuration file")
	enrollToken := flag.String("token", "", "one-time enrollment token (deprecated: use --token-file or BOR_ENROLLMENT_TOKEN)")
	enrollTokenFile := flag.String("token-file", "", "path to file containing the enrollment token (one line, trimmed)")
	flag.Parse()

	// Subcommands run before the daemon start-up path.
	if flag.Arg(0) == desktopHelperCommand {
		// Started by the agent as the user of a desktop session; it
		// reads no configuration and holds no credentials of the node.
		runDesktopHelper()
		return
	}
	if flag.Arg(0) == "luks" {
		runLuksCommand(flag.Args()[1:], *configPath)
		return
	}
	if flag.Arg(0) == "network" {
		runNetworkCommand(flag.Args()[1:], *configPath)
		return
	}

	// Resolve enrollment token: --token-file > BOR_ENROLLMENT_TOKEN > --token
	resolvedToken := resolveEnrollToken(*enrollToken, *enrollTokenFile)

	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("Bor Agent starting")

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// A token says where to enroll: the server of the configuration file,
	// also for an agent that was moved to another one.
	if resolvedToken != "" && cfg.Site != nil {
		log.Printf("Enrollment token provided for an agent that was moved to %s - the configuration file counts again", cfg.Site.Address)
		if removeErr := config.RemoveSite(cfg.Enrollment.DataDir); removeErr != nil {
			log.Fatalf("Failed to remove the state of the move: %v", removeErr)
		}
		if cfg, err = config.Load(*configPath); err != nil {
			log.Fatalf("Failed to load configuration: %v", err)
		}
	}
	if cfg.Site != nil {
		log.Printf("This node was moved to %s on %s; the server in the configuration file is not used", cfg.Site.Address, cfg.Site.MovedAt.Format("2006-01-02"))
	}

	log.Printf("Server enrollment: %s  policy: %s", cfg.Server.EnrollmentAddr(), cfg.Server.PolicyAddr())
	log.Printf("Client ID: %s", cfg.Agent.ClientID)

	// ─── Enrollment / mTLS bootstrap ──────────────────────────────────
	paths := policyclient.DefaultPaths(cfg.CredentialsDir())

	// If a token is supplied and the agent is already enrolled, remove the
	// existing certificates so that re-enrollment proceeds cleanly. This
	// covers intentional re-enrollment (moving a node to a different group,
	// CA rotation, etc.).
	policyclient.RecoverCredentials(paths)
	// The old credentials are set aside, not deleted: they come back when
	// the new enrollment fails, so that a refused token or a server that
	// cannot be reached does not leave a working agent without any.
	restoreOldCreds, discardOldCreds := func() {}, func() {}
	if resolvedToken != "" && policyclient.IsEnrolled(paths) {
		log.Println("Enrollment token provided for an already-enrolled agent - setting the old certificates aside for re-enrollment")
		var asideErr error
		if restoreOldCreds, discardOldCreds, asideErr = policyclient.SetAsideEnrollmentCerts(paths); asideErr != nil {
			log.Fatalf("Failed to set the old enrollment certificates aside: %v", asideErr)
		}
	}

	if !policyclient.IsEnrolled(paths) {
		enrolled := false

		// ── Kerberos enrollment (token-free, domain-joined hosts) ─────────────
		// Attempt Kerberos enrollment when enabled and the machine keytab exists.
		// This covers FreeIPA and Active Directory (Samba AD) joined hosts.
		if cfg.Kerberos.Enabled && cfg.Kerberos.KeytabFile != "" && cfg.Kerberos.ServicePrincipal != "" {
			if _, statErr := os.Stat(cfg.Kerberos.KeytabFile); statErr == nil {
				log.Printf("Kerberos keytab found at %s - attempting Kerberos enrollment", cfg.Kerberos.KeytabFile)
				krbErr := policyclient.EnrollWithKerberos(
					cfg.Server.EnrollmentAddr(),
					cfg.Kerberos.KeytabFile,
					cfg.Kerberos.ServicePrincipal,
					cfg.Kerberos.KDC,
					cfg.Kerberos.MachinePrincipal,
					cfg.Agent.ClientID,
					cfg.Server.InsecureSkipVerify,
					paths,
				)
				if krbErr != nil {
					log.Printf("Kerberos enrollment failed: %v - falling back to token-based enrollment", krbErr)
				} else {
					enrolled = true
				}
			} else {
				log.Printf("Kerberos enrollment configured but keytab not found at %s - skipping", cfg.Kerberos.KeytabFile)
			}
		}

		// ── Token-based enrollment (fallback or primary) ──────────────────────
		if !enrolled {
			if resolvedToken == "" {
				log.Fatal("Agent is not enrolled and no enrollment token was provided.\n" +
					"Provide a token via: --token-file <PATH>, BOR_ENROLLMENT_TOKEN env var, or --token <TOKEN>\n" +
					"Generate a token from the Node Groups page in the Bor web UI.\n" +
					"Alternatively, configure Kerberos enrollment in /etc/bor/config.yaml.")
			}
			log.Println("Not yet enrolled - starting token-based enrollment...")
			if enrollErr := policyclient.Enroll(
				cfg.Server.EnrollmentAddr(),
				resolvedToken,
				cfg.Agent.ClientID,
				cfg.Server.InsecureSkipVerify,
				paths,
			); enrollErr != nil {
				restoreOldCreds()
				log.Fatalf("Enrollment failed: %v", enrollErr)
			}
		}

		fmt.Printf(`
Enrollment successful. Certificates stored in %s

To enable and start the Bor agent service, run:

    sudo systemctl enable --now bor-agent

To check the agent status:

    sudo systemctl status bor-agent

To follow the agent logs:

    sudo journalctl -u bor-agent -f

`, cfg.Enrollment.DataDir)
		os.Exit(0)
	}
	discardOldCreds()
	log.Println("Agent is enrolled - using mTLS credentials")

	agentAddr := cfg.Server.PolicyAddr()

	// ─── Certificate renewal check ────────────────────────────────────
	// Renew the agent certificate if it expires within
	// enrollment.renew_before; a running agent checks again periodically
	// (watchCertExpiry below).
	agentCreds = &agentCredentials{serverAddr: agentAddr, paths: paths, renewBefore: cfg.Enrollment.RenewBefore}
	agentCreds.renewIfExpiring()
	mover = newNodeMover(cfg)

	// ─── Connect with mTLS credentials ────────────────────────────────
	client, err := policyclient.New(
		agentAddr,
		cfg.Agent.ClientID,
		paths.CACert,   // CA cert received during enrollment
		paths.CertFile, // agent client cert signed by CA
		paths.KeyFile,  // agent private key
		false,          // never skip verify after enrollment - we have the CA cert
	)
	if err != nil {
		log.Fatalf("Failed to create policy client: %v", err)
	}
	defer func() { _ = client.Close() }()
	// A policy whose content the server withheld is reported as an error,
	// whatever enforcing its earlier content finds.
	client.SetComplianceOverride(withheldReport)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle OS signals for graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		sig := <-sigCh
		log.Printf("Received signal %s, shutting down...", sig)
		cancel()
	}()

	go agentCreds.watchCertExpiry(ctx)

	// Start the file watcher to restore managed files if tampered externally.
	var watcherErr error
	fileWatcher, watcherErr = filewatcher.New(func(path string) {
		onTamperedFile(ctx, client, cfg, path)
	})
	if watcherErr != nil {
		log.Printf("Warning: failed to create file watcher (tamper protection disabled): %v", watcherErr)
	} else {
		defer func() { _ = fileWatcher.Close() }()
		go fileWatcher.Run(ctx)
		log.Println("File watcher started")
	}

	// Start the session access enforcement loop (Layer 1: logind actions,
	// warnings, re-lock watchdog). It idles until SessionAccess policies
	// arrive and refresh its rules via syncAllSessionAccess.
	if sessionLogind.Available() {
		go sessionEnforcer.Run(ctx)
		// Event-driven re-lock: kick the enforcer the instant a session is
		// unlocked so a denied session is re-locked within milliseconds
		// instead of at the next poll. Polling remains the backstop.
		go logind.WatchLockChanges(ctx, sessionEnforcer.Kick)
	} else {
		log.Println("Warning: loginctl not available; SessionAccess policies will report an error and cannot be enforced")
	}

	// Detect package manager repo format once at startup.
	repoFormat = policy.DetectRepoFormat()
	if repoFormat == policy.RepoFormatUnknown {
		log.Println("Warning: no supported package manager detected; Package policies will be INAPPLICABLE on this node")
	}

	// Open D-Bus system connection for PackageKit operations.
	var dbusErr error
	pkDBusConn, dbusErr = dbus.ConnectSystemBus()
	if dbusErr != nil {
		log.Printf("Warning: failed to connect to D-Bus system bus (%v); Package policies will be INAPPLICABLE", dbusErr)
	} else {
		defer func() { _ = pkDBusConn.Close() }()
		if !policy.IsPackageKitAvailable(pkDBusConn) {
			log.Println("Warning: PackageKit service not available on D-Bus; Package policies will be INAPPLICABLE")
		} else {
			log.Println("PackageKit available on D-Bus")
		}
	}

	// Probe flatpak once at startup so the journal explains INAPPLICABLE results.
	if !policy.FlatpakAvailable(cfg.Flatpak.Binary) {
		log.Println("Warning: flatpak not installed; Flatpak policies will be INAPPLICABLE on this node")
	} else if ver, verr := flatpakProbeVersion(ctx, cfg); verr != nil {
		log.Printf("Warning: flatpak is installed but unusable (%v); Flatpak policies will report ERROR", verr)
	} else {
		log.Printf("flatpak %s available", ver)
	}
	defer stopFlatpakUpdater()

	// Probe the disk-encryption tooling once at startup.
	logDiskEncryptionProbe(ctx, cfg)
	defer stopDiskEncTicker()

	// Connect to systemd once so the journal explains INAPPLICABLE results;
	// the sync reconnects on demand if the connection is lost.
	if mgr := systemdManager(cfg); mgr == nil {
		log.Println("Warning: systemd is not reachable on the system bus; Systemd policies will report INAPPLICABLE or ERROR on this node")
	} else {
		if ver, verr := mgr.Version(ctx); verr == nil {
			log.Printf("systemd %s available", ver)
		}
		// Event-driven drift detection: a managed unit stopped, started,
		// enabled or disabled by hand is reconciled within seconds. The
		// reconcile ticker remains the backstop.
		if cfg.Systemd.WatchSignals {
			startSystemdWatcher(ctx, client, cfg)
		}
	}
	defer stopSystemdReconciler()
	defer closeSystemdManager()
	defer closeSystemdUserManagers()

	// Mandatory access control: log what the node runs, follow the audit
	// log for manual changes while policies apply.
	if lsm, mode := macLSM(); lsm != "none" {
		log.Printf("mandatory access control: %s (%s)", lsm, mode)
	} else {
		log.Println("mandatory access control: none; SELinux and AppArmor policies will report INAPPLICABLE on this node")
	}
	if cfg.Selinux.FollowAudit || cfg.Apparmor.FollowAudit {
		go macAuditFollower(ctx, client, cfg)
	}
	defer stopSelinuxReconciler()
	defer stopApparmorReconciler()
	defer stopMacInventoryTicker()
	setUpdatesEngineOverride(cfg.Updates.Engine)
	if p := updatesPlatformCached(); p.Engine != "none" {
		log.Printf("software updates: engine %s (installed=%v)", p.Engine, p.Installed)
	} else {
		log.Println("software updates: no known engine; Software updates policies will report INAPPLICABLE on this node")
	}
	defer stopUpdatesReconciler()
	defer stopPortals()
	defer stopNetworkReconciler()
	defer stopUpdatesInventoryTicker()
	defer stopFactsTicker()

	// Run the policy enforcement loop - prefer streaming, fall back to polling.
	runStreamingLoop(ctx, client, cfg)

	log.Println("Bor Agent stopped")
}

// stableStreamDuration is how long a policy stream must stay up for its end
// to reset the reconnect backoff.
const stableStreamDuration = time.Minute

// runStreamingLoop connects to the server's SubscribePolicyUpdates
// stream and applies policies as they arrive. On stream failure it
// reconnects with exponential backoff. The last known revision is
// sent on each reconnect so the server can send a delta or snapshot.
func runStreamingLoop(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	var lastRevision int64
	backoff := time.Second

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		log.Printf("Connecting to policy stream (last_known_revision=%d)...", lastRevision)

		// Fetch notification settings from the server on each connect.
		if agentCfg, err := client.GetAgentConfig(ctx); err != nil {
			log.Printf("Failed to fetch agent config (using defaults): %v", err)
		} else {
			notifyConfig = notify.Config{
				Enabled:  agentCfg.NotifyUsers,
				Cooldown: time.Duration(agentCfg.NotifyCooldown) * time.Second,
				Message:  agentCfg.NotifyMessage,
			}
			log.Printf("Agent notification config: enabled=%v cooldown=%v", notifyConfig.Enabled, notifyConfig.Cooldown)
			firefoxNotifyConfig = notify.Config{
				Enabled:  agentCfg.NotifyUsers,
				Cooldown: time.Duration(agentCfg.NotifyCooldown) * time.Second,
				Message:  agentCfg.NotifyMessageFirefox,
			}
			chromeNotifyConfig = notify.Config{
				Enabled:  agentCfg.NotifyUsers,
				Cooldown: time.Duration(agentCfg.NotifyCooldown) * time.Second,
				Message:  agentCfg.NotifyMessageChrome,
			}
			thunderbirdNotifyConfig = notify.Config{
				Enabled:  agentCfg.NotifyUsers,
				Cooldown: time.Duration(agentCfg.NotifyCooldown) * time.Second,
				Message:  agentCfg.NotifyMessageThunderbird,
			}
			edgeNotifyConfig = notify.Config{
				Enabled:  agentCfg.NotifyUsers,
				Cooldown: time.Duration(agentCfg.NotifyCooldown) * time.Second,
				Message:  agentCfg.NotifyMessageEdge,
			}
			packageNotifyConfig = notify.Config{
				Enabled:  agentCfg.NotifyUsers,
				Cooldown: time.Duration(agentCfg.NotifyCooldown) * time.Second,
				Message:  packageNotifyConfig.Message,
			}
			diskEncInventoryEnabled = agentCfg.DiskEncryptionInventory
		}

		// Report the LUKS inventory on connect (read-only; works without a
		// DiskEncryption policy when the server setting allows it).
		go reportDiskEncryptionInventory(ctx, client, cfg)

		// Send heartbeat on connect to report current metadata.
		go sendHeartbeat(ctx, client)
		go mover.confirm(ctx, client)

		// Scan GSettings schemas and report the catalogue on first connect.
		// This is best-effort; errors are logged but do not block policy streaming.
		if dconfSchemaIndex == nil {
			go func() {
				schemas, err := policy.ScanGSettingsSchemas()
				if err != nil {
					log.Printf("dconf: schema scan failed (non-fatal): %v", err)
					return
				}
				// Build local schema index for compliance checks.
				idx := make(map[string]struct{}, len(schemas))
				for _, s := range schemas {
					idx[s.GetSchemaId()] = struct{}{}
				}
				dconfSchemaIndex = idx

				gnomeVer := detectGNOMEVersion()
				if err := client.ReportSchemaCatalogue(ctx, schemas, gnomeVer); err != nil {
					log.Printf("dconf: ReportSchemaCatalogue failed (non-fatal): %v", err)
				} else {
					log.Printf("dconf: reported %d schemas to server", len(schemas))
				}
			}()
		}

		// Scan KConfigXT schemas and System Settings modules and report the
		// KDE settings catalogue on first connect. Best-effort: nodes without
		// KDE report nothing.
		if !kconfigCatalogueReported {
			go func() {
				entries, err := policy.ScanKConfigSchemas()
				if err != nil {
					log.Printf("kconfig: schema scan failed (non-fatal): %v", err)
					return
				}
				kcms := policy.InstalledKCMModules()
				themes := policy.InstalledLookAndFeelPackages()
				if len(entries) == 0 && len(kcms) == 0 && len(themes) == 0 {
					return
				}
				if err := client.ReportKConfigCatalogue(ctx, entries, kcms, themes, sysinfo.PlasmaVersion()); err != nil {
					log.Printf("kconfig: ReportKConfigCatalogue failed (non-fatal): %v", err)
				} else {
					log.Printf("kconfig: reported %d settings, %d System Settings modules and %d global themes to server", len(entries), len(kcms), len(themes))
					kconfigCatalogueReported = true
				}
			}()
		}

		// Discover polkit actions and report the catalogue on first connect.
		// Best-effort: pkaction may not be installed on all nodes.
		if !polkitActionsReported {
			go func() {
				actions, err := policy.DiscoverPolkitActions()
				if err != nil {
					log.Printf("polkit: action discovery failed (non-fatal): %v", err)
					return
				}
				if err := client.ReportPolkitCatalogue(ctx, actions); err != nil {
					log.Printf("polkit: ReportPolkitCatalogue failed (non-fatal): %v", err)
				} else {
					log.Printf("polkit: reported %d actions to server", len(actions))
					polkitActionsReported = true
				}
			}()
		}

		// Report the systemd unit inventory on first connect; later syncs
		// that change unit states refresh it.
		if !systemdCatalogueReported {
			go func() {
				if reportSystemdCatalogue(ctx, client, cfg) {
					systemdCatalogueReported = true
				}
			}()
		}

		// Report the mandatory access control inventory on first connect;
		// a ticker refreshes it (and the denial summary) afterwards.
		if !macInventoryReported {
			go func() {
				if reportMacInventory(ctx, client, cfg) {
					macInventoryReported = true
				}
			}()
		}
		startMacInventoryTicker(ctx, client, cfg)
		startUpdatesInventoryTicker(ctx, client, cfg)
		startPortals(ctx, client, cfg)
		networkFactsCfg.Store(cfg)
		initRemoteShell(ctx, client, cfg)
		startFactsTicker(ctx, client)

		var postInitialSync bool
		streamStart := time.Now()
		err := client.SubscribePolicyUpdates(ctx, lastRevision,
			func(updateType string, pi *policyclient.PolicyInfo, revision int64, snapshotComplete bool) {
				// Don't let targeted server-to-agent commands overwrite the
				// last known revision.
				if updateType != "METADATA_REQUEST" && updateType != "DISK_ENCRYPTION_TASK" && updateType != "SYSTEMD_UNIT_ACTION" && updateType != "MAC_ACTION" && updateType != "UPDATES_ACTION" && updateType != "REMOTE_SHELL_START" && updateType != "REMOTE_SHELL_ACCESS" {
					lastRevision = revision
				}
				handlePolicyUpdate(ctx, client, cfg, updateType, pi, snapshotComplete, &postInitialSync)
			},
		)

		if ctx.Err() != nil {
			return // parent context cancelled - shutting down
		}

		// A stream that stayed up for a while ended normally (the server
		// closes connections daily); reconnect quickly.
		if time.Since(streamStart) >= stableStreamDuration {
			backoff = time.Second
		}
		log.Printf("Policy stream disconnected: %v - reconnecting in %v", err, backoff)

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}

		// Exponential backoff capped at 60 s.
		backoff *= 2
		if backoff > 60*time.Second {
			backoff = 60 * time.Second
		}
	}
}

// handlePolicyUpdate processes a single event from the streaming RPC.
// postInitialSync tracks whether the first SNAPSHOT for this connection has
// already completed; subsequent SNAPSHOTs are server-side resyncs triggered
// by admin changes and should produce notifications if the content changed.
func handlePolicyUpdate(ctx context.Context, client *policyclient.Client, cfg *config.Config, updateType string, pi *policyclient.PolicyInfo, snapshotComplete bool, postInitialSync *bool) {
	switch updateType {
	case "METADATA_REQUEST":
		// Server is requesting fresh system metadata, including the unit
		// inventory the node page shows.
		go sendHeartbeat(ctx, client)
		go reportDiskEncryptionInventory(ctx, client, cfg)
		go reportSystemdCatalogue(ctx, client, cfg)
		go reportMacInventory(ctx, client, cfg)
		go reportUpdatesInventory(ctx, client, cfg)
		go reportAllFacts(ctx, client, true)
		return

	case "DISK_ENCRYPTION_TASK":
		// Server pushed a disk-encryption task (e.g. a recovery-key
		// rotation); fetch and run it via a full sync.
		go triggerDiskEncryptionSync(ctx, client, cfg)
		return

	case "SYSTEMD_UNIT_ACTION":
		// An operator asked for a start, stop or restart of one unit from
		// the node page; the result goes back over its own RPC.
		if pi != nil && pi.UnitAction != nil {
			go runSystemdUnitAction(ctx, client, cfg, pi.UnitAction)
		}
		return

	case "REMOTE_SHELL_START":
		// An operator opened a terminal on this node from its page; the
		// session runs over a stream of its own.
		if pi != nil && pi.RemoteShellStart != nil {
			go runRemoteShell(ctx, client, cfg, pi.RemoteShellStart)
		}
		return

	case "REMOTE_DESKTOP_START":
		// An operator asks to see the screen of the user who allowed it;
		// the session runs over a stream of its own.
		if pi != nil && pi.RemoteDesktopStart != nil {
			go runRemoteDesktop(ctx, client, pi.RemoteDesktopStart)
		}
		return

	case "REMOTE_SHELL_ACCESS":
		// An operator asks a user of this node to allow a terminal
		// session, or takes the request back.
		if pi != nil && pi.RemoteShellAccess != nil {
			handleRemoteShellAccess(pi.RemoteShellAccess)
		}
		return

	case "MAC_ACTION":
		// An operator asked for a mandatory access control proposal built
		// from this node's recent denials.
		if pi != nil && pi.MacAction != nil {
			go runMacAction(ctx, client, cfg, pi.MacAction)
		}
		return

	case "UPDATES_ACTION":
		// An operator asked for a metadata refresh, an engine run or a
		// reboot from the node page.
		if pi != nil && pi.UpdatesAction != nil {
			go runUpdatesAction(ctx, client, cfg, pi.UpdatesAction)
		}
		return

	case "SNAPSHOT":
		if pi == nil {
			if snapshotComplete {
				log.Println("Received empty snapshot (no policies assigned)")
				snapshotReceived()
				firefoxChanged := firefoxCache.Len() > 0
				thunderbirdChanged := thunderbirdCache.Len() > 0
				hadKconfigPolicies := kconfigCache.Len() > 0
				chromeChanged := chromeCache.Len() > 0
				edgeChanged := edgeCache.Len() > 0
				kconfigCache.Replace(nil)
				kconfigSnapshotStaging = nil
				firefoxCache.Replace(nil)
				firefoxSnapshotStaging = nil
				thunderbirdCache.Replace(nil)
				thunderbirdSnapshotStaging = nil
				chromeCache.Replace(nil)
				chromeSnapshotStaging = nil
				edgeCache.Replace(nil)
				edgeSnapshotStaging = nil
				dconfCache.Replace(nil)
				dconfSnapshotStaging = nil
				polkitCache.Replace(nil)
				polkitSnapshotStaging = nil
				packageCache.Replace(nil)
				packageSnapshotStaging = nil
				firewalldCache.Replace(nil)
				firewalldSnapshotStaging = nil
				flatpakCache.Replace(nil)
				flatpakSnapshotStaging = nil
				diskEncCache.Replace(nil)
				diskEncSnapshotStaging = nil
				systemdCacheReplace(nil)
				systemdSnapshotStaging = nil
				selinuxCacheReplace(nil)
				selinuxSnapshotStaging = nil
				cryptoPolicyCacheReplace(nil)
				cryptoPolicySnapshotStaging = nil
				sshServerCacheReplace(nil)
				sshServerSnapshotStaging = nil
				networkCacheReplace(nil)
				networkSnapshotStaging = nil
				apparmorCacheReplace(nil)
				apparmorSnapshotStaging = nil
				updatesCacheReplace(nil)
				updatesSnapshotStaging = nil
				portalsCacheReplace(nil)
				portalsSnapshotStaging = nil
				sessionAccessReplace(nil)
				sessionAccessSnapshotStaging = nil
				syncAllKConfig(ctx, client, cfg)
				syncAllFirefox(ctx, client, cfg)
				syncAllThunderbird(ctx, client, cfg)
				syncAllChrome(ctx, client, cfg)
				syncAllEdge(ctx, client, cfg)
				syncAllDConf(ctx, client, cfg)
				syncAllPolkit(ctx, client, cfg)
				syncAllFirewalld(ctx, client, cfg)
				syncAllSessionAccess(ctx, client, cfg)
				go triggerPackageSync(ctx, client, cfg)
				go triggerFlatpakSync(ctx, client, cfg)
				go triggerDiskEncryptionSync(ctx, client, cfg)
				go triggerSystemdSync(ctx, client, cfg)
				go triggerSelinuxSync(ctx, client, cfg)
				go triggerCryptoPolicySync(ctx, client, cfg)
				go triggerSSHServerSync(ctx, client, cfg)
				go triggerNetworkSync(ctx, client, cfg)
				go triggerApparmorSync(ctx, client, cfg)
				go triggerUpdatesSync(ctx, client, cfg)
				go triggerPortalsSync(ctx, client, cfg)
				if *postInitialSync {
					if hadKconfigPolicies {
						kdeNotifier.ScheduleNotification(notifyConfig, map[string]bool{"kwinrc": true, "kdeglobals": true})
					}
					if firefoxChanged {
						firefoxNotifier.ScheduleNotification(firefoxNotifyConfig, map[string]bool{"policies.json": true})
					}
					if thunderbirdChanged {
						thunderbirdNotifier.ScheduleNotification(thunderbirdNotifyConfig, map[string]bool{"policies.json": true})
					}
					if chromeChanged {
						chromeNotifier.ScheduleNotification(chromeNotifyConfig, map[string]bool{"bor_managed.json": true})
					}
					if edgeChanged {
						edgeNotifier.ScheduleNotification(edgeNotifyConfig, map[string]bool{"bor_managed.json": true})
					}
				}
				*postInitialSync = true
			}
			return
		}

		log.Printf("Policy update: type=%s id=%s name=%s version=%d",
			updateType, pi.ID, pi.Name, pi.Version)

		// A policy that came without content is staged with the content
		// received earlier, or not at all.
		stageType := pi.Type
		if apply, ok := admitPolicy(pi, true); ok {
			if pi.Withheld {
				defer reportWithheld(ctx, client, pi)
			}
			pi = apply
			rememberPolicySource(pi)
		} else {
			defer reportWithheld(ctx, client, pi)
			stageType = policyNotStaged
		}

		switch stageType {
		case policyNotStaged:
		case "Firefox":
			if firefoxSnapshotStaging == nil {
				firefoxSnapshotStaging = make(map[string]*pb.FirefoxPolicy)
			}
			firefoxSnapshotStaging[pi.ID] = pi.FirefoxPolicy
		case "Thunderbird":
			if thunderbirdSnapshotStaging == nil {
				thunderbirdSnapshotStaging = make(map[string]*pb.ThunderbirdPolicy)
			}
			thunderbirdSnapshotStaging[pi.ID] = pi.ThunderbirdPolicy
		case "Chrome":
			if chromeSnapshotStaging == nil {
				chromeSnapshotStaging = make(map[string]*pb.ChromePolicy)
			}
			chromeSnapshotStaging[pi.ID] = pi.ChromePolicy
		case "Edge":
			if edgeSnapshotStaging == nil {
				edgeSnapshotStaging = make(map[string]*pb.EdgePolicy)
			}
			edgeSnapshotStaging[pi.ID] = pi.EdgePolicy
		case "Kconfig":
			if kconfigSnapshotStaging == nil {
				kconfigSnapshotStaging = make(map[string]kconfigCacheEntry)
			}
			kconfigSnapshotStaging[pi.ID] = kconfigCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.KConfigPolicy}
		case "Dconf":
			if dconfSnapshotStaging == nil {
				dconfSnapshotStaging = make(map[string]dconfCacheEntry)
			}
			dconfSnapshotStaging[pi.ID] = dconfCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.DConfPolicy}
		case "Polkit":
			if polkitSnapshotStaging == nil {
				polkitSnapshotStaging = make(map[string]polkitCacheEntry)
			}
			polkitSnapshotStaging[pi.ID] = polkitCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.PolkitPolicy}
		case "Package":
			if packageSnapshotStaging == nil {
				packageSnapshotStaging = make(map[string]packageCacheEntry)
			}
			packageSnapshotStaging[pi.ID] = packageCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.PackagePolicy}
		case "Firewalld":
			if firewalldSnapshotStaging == nil {
				firewalldSnapshotStaging = make(map[string]firewalldCacheEntry)
			}
			firewalldSnapshotStaging[pi.ID] = firewalldCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.FirewalldPolicy}
		case "SessionAccess":
			if sessionAccessSnapshotStaging == nil {
				sessionAccessSnapshotStaging = make(map[string]sessionAccessCacheEntry)
			}
			sessionAccessSnapshotStaging[pi.ID] = sessionAccessCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.SessionAccessPolicy}
		case "Flatpak":
			if flatpakSnapshotStaging == nil {
				flatpakSnapshotStaging = make(map[string]flatpakCacheEntry)
			}
			flatpakSnapshotStaging[pi.ID] = flatpakCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.FlatpakPolicy}
		case "DiskEncryption":
			if diskEncSnapshotStaging == nil {
				diskEncSnapshotStaging = make(map[string]diskEncCacheEntry)
			}
			diskEncSnapshotStaging[pi.ID] = diskEncCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.DiskEncryptionPolicy}
		case "Systemd":
			if systemdSnapshotStaging == nil {
				systemdSnapshotStaging = make(map[string]systemdCacheEntry)
			}
			systemdSnapshotStaging[pi.ID] = systemdCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.SystemdPolicy}
		case "CryptoPolicy":
			if cryptoPolicySnapshotStaging == nil {
				cryptoPolicySnapshotStaging = make(map[string]cryptoPolicyCacheEntry)
			}
			cryptoPolicySnapshotStaging[pi.ID] = cryptoPolicyCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.CryptoPolicy}
		case "SshServer":
			if sshServerSnapshotStaging == nil {
				sshServerSnapshotStaging = make(map[string]sshServerCacheEntry)
			}
			sshServerSnapshotStaging[pi.ID] = sshServerCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.SSHServer}
		case "Network":
			if networkSnapshotStaging == nil {
				networkSnapshotStaging = make(map[string]networkCacheEntry)
			}
			networkSnapshotStaging[pi.ID] = networkCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, version: pi.Version, policy: pi.Network}
		case "Selinux":
			if selinuxSnapshotStaging == nil {
				selinuxSnapshotStaging = make(map[string]selinuxCacheEntry)
			}
			selinuxSnapshotStaging[pi.ID] = selinuxCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.SelinuxPolicy}
		case "Apparmor":
			if apparmorSnapshotStaging == nil {
				apparmorSnapshotStaging = make(map[string]apparmorCacheEntry)
			}
			apparmorSnapshotStaging[pi.ID] = apparmorCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.ApparmorPolicy}
		case "Updates":
			if updatesSnapshotStaging == nil {
				updatesSnapshotStaging = make(map[string]updatesCacheEntry)
			}
			updatesSnapshotStaging[pi.ID] = updatesCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.UpdatesPolicy}
		case "Portals":
			if portalsSnapshotStaging == nil {
				portalsSnapshotStaging = make(map[string]portalsCacheEntry)
			}
			portalsSnapshotStaging[pi.ID] = portalsCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.PortalsPolicy}
		default:
			log.Printf("Unknown policy type %q for policy %s, skipping", pi.Type, pi.Name)
			_ = client.ReportCompliance(ctx, pi.ID, false,
				"unsupported policy type: "+pi.Type)
		}

		if snapshotComplete {
			// Compare Firefox, Thunderbird, Chrome and Edge content before swapping to detect changes.
			firefoxChanged := !firefoxCachesEqual(firefoxCache.Snapshot(), firefoxSnapshotStaging)
			thunderbirdChanged := !thunderbirdCachesEqual(thunderbirdCache.Snapshot(), thunderbirdSnapshotStaging)
			chromeChanged := !chromeCachesEqual(chromeCache.Snapshot(), chromeSnapshotStaging)
			edgeChanged := !edgeCachesEqual(edgeCache.Snapshot(), edgeSnapshotStaging)

			// Swap KConfig staging into cache.
			if kconfigSnapshotStaging != nil {
				kconfigCache.Replace(kconfigSnapshotStaging)
			} else {
				kconfigCache.Replace(nil)
			}
			kconfigSnapshotStaging = nil

			// Swap Firefox staging into cache.
			if firefoxSnapshotStaging != nil {
				firefoxCache.Replace(firefoxSnapshotStaging)
			} else {
				firefoxCache.Replace(nil)
			}
			firefoxSnapshotStaging = nil

			// Swap Thunderbird staging into cache.
			if thunderbirdSnapshotStaging != nil {
				thunderbirdCache.Replace(thunderbirdSnapshotStaging)
			} else {
				thunderbirdCache.Replace(nil)
			}
			thunderbirdSnapshotStaging = nil

			// Swap Chrome staging into cache.
			if chromeSnapshotStaging != nil {
				chromeCache.Replace(chromeSnapshotStaging)
			} else {
				chromeCache.Replace(nil)
			}
			chromeSnapshotStaging = nil

			// Swap Edge staging into cache.
			if edgeSnapshotStaging != nil {
				edgeCache.Replace(edgeSnapshotStaging)
			} else {
				edgeCache.Replace(nil)
			}
			edgeSnapshotStaging = nil

			// Swap DConf staging into cache.
			if dconfSnapshotStaging != nil {
				dconfCache.Replace(dconfSnapshotStaging)
			} else {
				dconfCache.Replace(nil)
			}
			dconfSnapshotStaging = nil

			// Swap Polkit staging into cache.
			if polkitSnapshotStaging != nil {
				polkitCache.Replace(polkitSnapshotStaging)
			} else {
				polkitCache.Replace(nil)
			}
			polkitSnapshotStaging = nil

			// Swap Package staging into cache.
			if packageSnapshotStaging != nil {
				packageCache.Replace(packageSnapshotStaging)
			} else {
				packageCache.Replace(nil)
			}
			packageSnapshotStaging = nil

			// Swap Firewalld staging into cache.
			if firewalldSnapshotStaging != nil {
				firewalldCache.Replace(firewalldSnapshotStaging)
			} else {
				firewalldCache.Replace(nil)
			}
			firewalldSnapshotStaging = nil

			// Swap Flatpak staging into cache.
			if flatpakSnapshotStaging != nil {
				flatpakCache.Replace(flatpakSnapshotStaging)
			} else {
				flatpakCache.Replace(nil)
			}
			flatpakSnapshotStaging = nil

			// Swap DiskEncryption staging into cache.
			if diskEncSnapshotStaging != nil {
				diskEncCache.Replace(diskEncSnapshotStaging)
			} else {
				diskEncCache.Replace(nil)
			}
			diskEncSnapshotStaging = nil

			// Swap Systemd staging into cache.
			systemdCacheReplace(systemdSnapshotStaging)
			systemdSnapshotStaging = nil

			// Swap SELinux and AppArmor staging into their caches.
			selinuxCacheReplace(selinuxSnapshotStaging)
			selinuxSnapshotStaging = nil
			cryptoPolicyCacheReplace(cryptoPolicySnapshotStaging)
			cryptoPolicySnapshotStaging = nil
			sshServerCacheReplace(sshServerSnapshotStaging)
			sshServerSnapshotStaging = nil
			networkCacheReplace(networkSnapshotStaging)
			networkSnapshotStaging = nil
			apparmorCacheReplace(apparmorSnapshotStaging)
			apparmorSnapshotStaging = nil
			updatesCacheReplace(updatesSnapshotStaging)
			updatesSnapshotStaging = nil
			portalsCacheReplace(portalsSnapshotStaging)
			portalsSnapshotStaging = nil

			// Swap SessionAccess staging into cache.
			sessionAccessReplace(sessionAccessSnapshotStaging)
			sessionAccessSnapshotStaging = nil

			snapshotReceived()
			kconfigChanged := syncAllKConfig(ctx, client, cfg)
			syncAllFirefox(ctx, client, cfg)
			syncAllThunderbird(ctx, client, cfg)
			syncAllChrome(ctx, client, cfg)
			syncAllEdge(ctx, client, cfg)
			syncAllDConf(ctx, client, cfg)
			syncAllPolkit(ctx, client, cfg)
			syncAllFirewalld(ctx, client, cfg)
			syncAllSessionAccess(ctx, client, cfg)
			go triggerPackageSync(ctx, client, cfg)
			go triggerFlatpakSync(ctx, client, cfg)
			go triggerDiskEncryptionSync(ctx, client, cfg)
			go triggerSystemdSync(ctx, client, cfg)
			go triggerSelinuxSync(ctx, client, cfg)
			go triggerCryptoPolicySync(ctx, client, cfg)
			go triggerSSHServerSync(ctx, client, cfg)
			go triggerNetworkSync(ctx, client, cfg)
			go triggerApparmorSync(ctx, client, cfg)
			go triggerUpdatesSync(ctx, client, cfg)
			go triggerPortalsSync(ctx, client, cfg)

			if *postInitialSync {
				// Resync from a live admin change - notify if content changed.
				if len(kconfigChanged) > 0 {
					kdeNotifier.ScheduleNotification(notifyConfig, kconfigChanged)
				}
				if firefoxChanged {
					firefoxNotifier.ScheduleNotification(firefoxNotifyConfig, map[string]bool{"policies.json": true})
				}
				if thunderbirdChanged {
					thunderbirdNotifier.ScheduleNotification(thunderbirdNotifyConfig, map[string]bool{"policies.json": true})
				}
				if chromeChanged {
					chromeNotifier.ScheduleNotification(chromeNotifyConfig, map[string]bool{"bor_managed.json": true})
				}
				if edgeChanged {
					edgeNotifier.ScheduleNotification(edgeNotifyConfig, map[string]bool{"bor_managed.json": true})
				}
			}
			*postInitialSync = true
		}

	case "CREATED", "UPDATED":
		if pi == nil {
			return
		}
		log.Printf("Policy update: type=%s id=%s name=%s version=%d",
			updateType, pi.ID, pi.Name, pi.Version)

		// A policy that came without content is applied with the content
		// received earlier, or not at all.
		apply, ok := admitPolicy(pi, false)
		if pi.Withheld {
			defer reportWithheld(ctx, client, pi)
		}
		if !ok {
			return
		}
		pi = apply
		rememberPolicySource(pi)

		switch pi.Type {
		case "Firefox":
			firefoxCache.Put(pi.ID, pi.FirefoxPolicy)
			if syncAllFirefox(ctx, client, cfg) {
				firefoxNotifier.ScheduleNotification(firefoxNotifyConfig, map[string]bool{"policies.json": true})
			}
		case "Thunderbird":
			thunderbirdCache.Put(pi.ID, pi.ThunderbirdPolicy)
			if syncAllThunderbird(ctx, client, cfg) {
				thunderbirdNotifier.ScheduleNotification(thunderbirdNotifyConfig, map[string]bool{"policies.json": true})
			}
		case "Chrome":
			chromeCache.Put(pi.ID, pi.ChromePolicy)
			if syncAllChrome(ctx, client, cfg) {
				chromeNotifier.ScheduleNotification(chromeNotifyConfig, map[string]bool{"bor_managed.json": true})
			}
		case "Edge":
			edgeCache.Put(pi.ID, pi.EdgePolicy)
			if syncAllEdge(ctx, client, cfg) {
				edgeNotifier.ScheduleNotification(edgeNotifyConfig, map[string]bool{"bor_managed.json": true})
			}
		case "Kconfig":
			kconfigCache.Put(pi.ID, kconfigCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.KConfigPolicy})
			if changed := syncAllKConfig(ctx, client, cfg); len(changed) > 0 {
				kdeNotifier.ScheduleNotification(notifyConfig, changed)
			}
		case "Dconf":
			dconfCache.Put(pi.ID, dconfCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.DConfPolicy})
			syncAllDConf(ctx, client, cfg)
		case "Polkit":
			polkitCache.Put(pi.ID, polkitCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.PolkitPolicy})
			syncAllPolkit(ctx, client, cfg)
		case "Package":
			packageCache.Put(pi.ID, packageCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.PackagePolicy})
			go triggerPackageSync(ctx, client, cfg)
		case "Firewalld":
			firewalldCache.Put(pi.ID, firewalldCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.FirewalldPolicy})
			syncAllFirewalld(ctx, client, cfg)
		case "SessionAccess":
			sessionAccessPut(sessionAccessCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.SessionAccessPolicy})
			syncAllSessionAccess(ctx, client, cfg)
		case "Flatpak":
			flatpakCache.Put(pi.ID, flatpakCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.FlatpakPolicy})
			go triggerFlatpakSync(ctx, client, cfg)
		case "DiskEncryption":
			diskEncCache.Put(pi.ID, diskEncCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.DiskEncryptionPolicy})
			go triggerDiskEncryptionSync(ctx, client, cfg)
		case "Systemd":
			systemdCachePut(systemdCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.SystemdPolicy})
			go triggerSystemdSync(ctx, client, cfg)
		case "CryptoPolicy":
			cryptoPolicyCachePut(cryptoPolicyCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.CryptoPolicy})
			go triggerCryptoPolicySync(ctx, client, cfg)
		case "SshServer":
			sshServerCachePut(sshServerCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.SSHServer})
			go triggerSSHServerSync(ctx, client, cfg)
		case "Network":
			networkCachePut(networkCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, version: pi.Version, policy: pi.Network})
			go triggerNetworkSync(ctx, client, cfg)
		case "Selinux":
			selinuxCachePut(selinuxCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.SelinuxPolicy})
			go triggerSelinuxSync(ctx, client, cfg)
		case "Apparmor":
			apparmorCachePut(apparmorCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.ApparmorPolicy})
			go triggerApparmorSync(ctx, client, cfg)
		case "Updates":
			updatesCachePut(updatesCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.UpdatesPolicy})
			go triggerUpdatesSync(ctx, client, cfg)
		case "Portals":
			portalsCachePut(portalsCacheEntry{id: pi.ID, name: pi.Name, priority: pi.Priority, policy: pi.PortalsPolicy})
			go triggerPortalsSync(ctx, client, cfg)
		default:
			log.Printf("Unknown policy type %q for policy %s, skipping", pi.Type, pi.Name)
			_ = client.ReportCompliance(ctx, pi.ID, false,
				"unsupported policy type: "+pi.Type)
		}

	case "DELETED":
		if pi == nil {
			return
		}
		log.Printf("Policy update: type=%s id=%s name=%s version=%d",
			updateType, pi.ID, pi.Name, pi.Version)

		thawed := forgetPolicy(pi.ID)
		defer forgetPolicySource(pi.ID)
		switch {
		case kconfigCache.Remove(pi.ID):
			if changed := syncAllKConfig(ctx, client, cfg); len(changed) > 0 {
				kdeNotifier.ScheduleNotification(notifyConfig, changed)
			}
		case firefoxCache.Remove(pi.ID):
			if syncAllFirefox(ctx, client, cfg) {
				firefoxNotifier.ScheduleNotification(firefoxNotifyConfig, map[string]bool{"policies.json": true})
			}
		case thunderbirdCache.Remove(pi.ID):
			if syncAllThunderbird(ctx, client, cfg) {
				thunderbirdNotifier.ScheduleNotification(thunderbirdNotifyConfig, map[string]bool{"policies.json": true})
			}
		case chromeCache.Remove(pi.ID):
			if syncAllChrome(ctx, client, cfg) {
				chromeNotifier.ScheduleNotification(chromeNotifyConfig, map[string]bool{"bor_managed.json": true})
			}
		case edgeCache.Remove(pi.ID):
			if syncAllEdge(ctx, client, cfg) {
				edgeNotifier.ScheduleNotification(edgeNotifyConfig, map[string]bool{"bor_managed.json": true})
			}
		case dconfCache.Remove(pi.ID):
			syncAllDConf(ctx, client, cfg)
		case polkitCache.Remove(pi.ID):
			syncAllPolkit(ctx, client, cfg)
		case packageCache.Remove(pi.ID):
			go triggerPackageSync(ctx, client, cfg)
		case firewalldCache.Remove(pi.ID):
			syncAllFirewalld(ctx, client, cfg)
		case flatpakCache.Remove(pi.ID):
			go triggerFlatpakSync(ctx, client, cfg)
		case diskEncCache.Remove(pi.ID):
			go triggerDiskEncryptionSync(ctx, client, cfg)
		default:
			switch {
			case systemdCacheRemove(pi.ID):
				go triggerSystemdSync(ctx, client, cfg)
			case selinuxCacheRemove(pi.ID):
				go triggerSelinuxSync(ctx, client, cfg)
			case cryptoPolicyCacheRemove(pi.ID):
				go triggerCryptoPolicySync(ctx, client, cfg)
			case sshServerCacheRemove(pi.ID):
				go triggerSSHServerSync(ctx, client, cfg)
			case networkCacheRemove(pi.ID):
				go triggerNetworkSync(ctx, client, cfg)
			case apparmorCacheRemove(pi.ID):
				go triggerApparmorSync(ctx, client, cfg)
			case updatesCacheRemove(pi.ID):
				go triggerUpdatesSync(ctx, client, cfg)
			case portalsCacheRemove(pi.ID):
				go triggerPortalsSync(ctx, client, cfg)
			case sessionAccessRemove(pi.ID):
				syncAllSessionAccess(ctx, client, cfg)
			default:
				log.Printf("Policy %s deleted (not in any policy cache)", pi.ID)
			}
		}
		if thawed != "" && !policyTypeFrozen(thawed) {
			// The settings of the type were held back because of this
			// policy: apply what the remaining policies ask for.
			log.Printf("Policy %s is gone: %s settings are applied again", pi.ID, thawed)
			syncPolicyType(ctx, client, cfg, thawed)
		}
	}
}

// policyNotStaged stands for the type of a policy that is left out of
// the caches because it came without content.
const policyNotStaged = ""

// syncPolicyType applies the cached policies of one type.
func syncPolicyType(ctx context.Context, client *policyclient.Client, cfg *config.Config, typ string) {
	switch typ {
	case "Firefox":
		syncAllFirefox(ctx, client, cfg)
	case "Thunderbird":
		syncAllThunderbird(ctx, client, cfg)
	case "Chrome":
		syncAllChrome(ctx, client, cfg)
	case "Edge":
		syncAllEdge(ctx, client, cfg)
	case "Kconfig":
		syncAllKConfig(ctx, client, cfg)
	case "Dconf":
		syncAllDConf(ctx, client, cfg)
	case "Polkit":
		syncAllPolkit(ctx, client, cfg)
	case "Firewalld":
		syncAllFirewalld(ctx, client, cfg)
	case "SessionAccess":
		syncAllSessionAccess(ctx, client, cfg)
	case "Package":
		go triggerPackageSync(ctx, client, cfg)
	case "Flatpak":
		go triggerFlatpakSync(ctx, client, cfg)
	case "DiskEncryption":
		go triggerDiskEncryptionSync(ctx, client, cfg)
	case "Systemd":
		go triggerSystemdSync(ctx, client, cfg)
	case "Selinux":
		go triggerSelinuxSync(ctx, client, cfg)
	case "CryptoPolicy":
		go triggerCryptoPolicySync(ctx, client, cfg)
	case "SshServer":
		go triggerSSHServerSync(ctx, client, cfg)
	case "Network":
		go triggerNetworkSync(ctx, client, cfg)
	case "Apparmor":
		go triggerApparmorSync(ctx, client, cfg)
	case "Updates":
		go triggerUpdatesSync(ctx, client, cfg)
	case "Portals":
		go triggerPortalsSync(ctx, client, cfg)
	}
}

// firefoxCachesEqual returns true when two Firefox policy caches contain
// identical policy IDs and proto content. Used to detect whether a
// SNAPSHOT resync actually changed the Firefox policy set.
func firefoxCachesEqual(a, b map[string]*pb.FirefoxPolicy) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok {
			return false
		}
		if !proto.Equal(va, vb) {
			return false
		}
	}
	return true
}

// chromeCachesEqual returns true when two Chrome policy caches contain
// identical policy IDs and proto content. Used to detect whether a
// SNAPSHOT resync actually changed the Chrome policy set.
func chromeCachesEqual(a, b map[string]*pb.ChromePolicy) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok {
			return false
		}
		if !proto.Equal(va, vb) {
			return false
		}
	}
	return true
}

// edgeCachesEqual returns true when two Edge policy caches contain
// identical policy IDs and proto content.
func edgeCachesEqual(a, b map[string]*pb.EdgePolicy) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok {
			return false
		}
		if !proto.Equal(va, vb) {
			return false
		}
	}
	return true
}

// syncAllEdge re-merges all cached Edge proto policies and syncs
// bor_managed.json to the configured Edge policy directory.
// Returns true when the sync succeeded (for notification scheduling).
func syncAllEdge(ctx context.Context, client *policyclient.Client, cfg *config.Config) bool {
	if policyTypeFrozen("Edge") {
		return false // a policy came without content: nothing is changed
	}
	policies, ids := browserEntries(edgeCache.Snapshot())

	dir := cfg.Edge.EdgePoliciesPath
	var managedFiles []string
	if dir != "" {
		managedFiles = append(managedFiles, filepath.Join(dir, policy.EdgeManagedFilename))
	}
	suppressManagedWrites(cfg, managedFiles...)
	defer updateWatcher(cfg)

	var dirPaths []string
	if dir != "" {
		dirPaths = []string{dir}
	}
	conflicts, err := policy.SyncEdgeFromProto(policies, dirPaths)
	if err != nil {
		log.Printf("Error syncing Edge policies: %v", err)
		for _, id := range ids {
			_ = client.ReportCompliance(ctx, id, false, "failed to sync Edge policies: "+err.Error())
		}
		return false
	}

	log.Printf("Edge policies synced (%d policies, %d conflicts)", len(ids), len(conflicts))
	reportDeployed(ctx, client, ids, conflicts)
	return true
}

// syncAllFirewalld re-merges all cached Firewalld policies and renders the
// managed firewalld zone files, then validates and reloads firewalld. Each
// policy's four-state compliance is reported back to the server.
func syncAllFirewalld(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	if policyTypeFrozen("Firewalld") {
		return // a policy came without content: nothing is changed
	}
	entries := make([]policy.FirewalldEntry, 0, firewalldCache.Len())
	ids := make([]string, 0, firewalldCache.Len())
	for _, e := range firewalldCache.Snapshot() {
		entries = append(entries, policy.FirewalldEntry{ID: e.id, Name: e.name, Priority: e.priority, Policy: e.policy})
		ids = append(ids, e.id)
	}

	// A policy may ask for firewalld to be enabled and running before its
	// rules apply; the systemd manager of the Services & timers type does
	// it. Without the request an inactive firewalld keeps the policy
	// INAPPLICABLE.
	if len(entries) > 0 && firewalldEnsureEnabledRequested(entries) && policy.FirewalldAvailable() && !policy.FirewalldActive() {
		ensureFirewalldRunning(ctx, cfg)
	}

	// Suppress the watcher for currently-managed zone files plus the files this
	// sync is about to write (resolved target zones), so our own writes don't
	// trigger a tamper restore.
	toSuppress, _ := policy.ListBorManagedFirewalldFiles(cfg.Firewalld.ZonesDir)
	// A zone target that policies of the same priority set differently
	// is not written; those policies report the conflict.
	var conflicts []prioritymerge.Conflict
	if len(entries) > 0 && policy.FirewalldAvailable() && policy.FirewalldActive() {
		if dz, err := policy.FirewalldDefaultZone(); err == nil {
			conflicts = policy.FirewalldConflicts(entries, dz)
			for _, zone := range policy.FirewalldTargetZones(entries, dz) {
				toSuppress = append(toSuppress, filepath.Join(cfg.Firewalld.ZonesDir, zone+".xml"))
			}
		}
	}
	suppressManagedWrites(cfg, toSuppress...)
	defer updateWatcher(cfg)

	result := policy.SyncFirewalldFromProto(entries, cfg.Firewalld.ZonesDir)
	log.Printf("Firewalld policies synced (%d policies): %s - %s",
		len(ids), result.Status.String(), result.Message)
	for _, id := range ids {
		reportWithConflicts(ctx, client, id, result.Status, result.Message, nil, conflicts)
	}
}

// firewalldEnsureEnabledRequested reports whether any bound Firewalld
// policy asks the agent to enable and start firewalld.
func firewalldEnsureEnabledRequested(entries []policy.FirewalldEntry) bool {
	for _, e := range entries {
		if e.Policy.GetEnsureEnabled() {
			return true
		}
	}
	return false
}

// ensureFirewalldRunning enables and starts firewalld.service through the
// shared systemd manager and logs the outcome; the Firewalld sync that
// follows reports the result through its own state check.
func ensureFirewalldRunning(ctx context.Context, cfg *config.Config) {
	const unit = "firewalld.service"
	mgr := systemdManager(cfg)
	if mgr == nil {
		log.Println("Warning: firewalld: ensure_enabled requested but systemd is not reachable")
		return
	}
	st, err := mgr.Status(ctx, unit)
	if err != nil || !st.Exists() {
		log.Printf("Warning: firewalld: ensure_enabled requested but %s is not installed", unit)
		return
	}
	if st.UnitFileState == "disabled" || st.UnitFileState == "masked" {
		if st.IsMasked() {
			if err := mgr.Unmask(ctx, []string{unit}); err != nil {
				log.Printf("Warning: firewalld: unmask %s: %v", unit, err)
				return
			}
			_ = mgr.Reload(ctx)
		}
		if err := mgr.Enable(ctx, []string{unit}); err != nil {
			log.Printf("Warning: firewalld: enable %s: %v", unit, err)
		} else {
			log.Printf("firewalld: enabled %s (ensure_enabled)", unit)
		}
	}
	if !st.IsActive() {
		if r, err := mgr.Start(ctx, unit); err != nil {
			log.Printf("Warning: firewalld: start %s: %v", unit, err)
		} else {
			log.Printf("firewalld: start %s: %s (ensure_enabled)", unit, r)
		}
	}
}

// syncAllSessionAccess recompiles all cached SessionAccess policies, refreshes
// the Layer-1 enforcer's rule set, applies the Layer-2 pam_time managed block,
// and reports per-policy compliance. Enforcement actions (locks/logoffs/
// warnings) happen asynchronously in the enforcer loop and go to the log, not
// compliance - compliance reflects enforcement *state* (tooling present,
// config valid), not events.
func syncAllSessionAccess(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	if policyTypeFrozen("SessionAccess") {
		return // a policy came without content: nothing is changed
	}
	sessionAccessMu.Lock()
	defer sessionAccessMu.Unlock()

	sources := make([]policy.SessionPolicySource, 0, len(sessionAccessCache))
	ids := make([]string, 0, len(sessionAccessCache))
	for _, e := range sessionAccessCache {
		sources = append(sources, policy.SessionPolicySource{Name: e.name, Policy: e.policy})
		ids = append(ids, e.id)
	}

	rules, warnings := policy.CompileSessionAccess(sources)
	sessionEnforcer.SetRules(rules)

	pam := applySessionPam(cfg, sources)

	status, message := sessionAccessCompliance(rules, warnings, &pam)
	log.Printf("SessionAccess policies synced (%d policies, %d rules): %s - %s",
		len(ids), len(rules), status.String(), message)
	for _, id := range ids {
		_ = client.ReportComplianceWithStatus(ctx, id, status, message, nil)
	}
}

// sessionPamResult describes the outcome of applying the Layer-2 pam_time
// layer, feeding both logging and compliance.
type sessionPamResult struct {
	anyEnforcePam   bool
	manager         policy.PamManager
	moduleAvailable bool
	lineCount       int
	warnings        []string
	// state is a short label for compliance: "disabled" | "applied" |
	// "missing: pam_time" | "unsupported: authselect" |
	// "unsupported: unknown pam stack" | "error: …".
	state string
	err   error
}

// applySessionPam reconciles /etc/security/time.conf and the PAM account stack
// with the current SessionAccess policies. The managed block encodes the full
// weekly schedule, so enforcement stays correct even while the agent is not
// running. When no policy requests PAM, or the module/stack is unmanageable,
// it tears any prior Bor artifacts down (fail open) rather than leaving stale
// denials.
func applySessionPam(cfg *config.Config, sources []policy.SessionPolicySource) sessionPamResult {
	res := sessionPamResult{}
	for _, s := range sources {
		if s.Policy != nil && (s.Policy.EnforcePam == nil || s.Policy.GetEnforcePam()) {
			res.anyEnforcePam = true
			break
		}
	}

	if !res.anyEnforcePam {
		teardownSessionPam(cfg)
		res.state = "disabled"
		return res
	}

	lines, warns := policy.RenderTimeConfLines(sources, policy.SystemGroupMembers)
	res.lineCount = len(lines)
	res.warnings = warns
	res.moduleAvailable = policy.PamTimeModuleAvailable()
	res.manager = policy.DetectPamManager()

	if !res.moduleAvailable {
		teardownSessionPam(cfg)
		res.state = "missing: pam_time"
		return res
	}

	switch res.manager {
	case policy.PamManagerDebian:
		suppressManagedWrites(cfg, policy.TimeConfPath)
		defer updateWatcher(cfg)
		if len(lines) == 0 {
			// PAM requested but no restricted users -> nothing to enforce.
			teardownSessionPam(cfg)
			res.state = "applied (no restricted users)"
			return res
		}
		if err := policy.EnablePamTimeDebian(); err != nil {
			res.err = err
			res.state = "error: " + err.Error()
			return res
		}
		if err := policy.WriteTimeConf(lines); err != nil {
			res.err = err
			res.state = "error: " + err.Error()
			return res
		}
		sessionPamManaged = true
		res.state = "applied"
	case policy.PamManagerAuthselect:
		// v1 does not edit system-auth behind authselect's back; Layer 1 still
		// enforces. Leave the account stack untouched and do not write inert
		// time.conf rules.
		teardownSessionPam(cfg)
		res.state = "unsupported: authselect"
	default:
		teardownSessionPam(cfg)
		res.state = "unsupported: unknown pam stack"
	}
	return res
}

// teardownSessionPam removes any Bor pam_time artifacts, in fail-open order:
// strip the time.conf denials first, then remove pam_time from the stack.
func teardownSessionPam(cfg *config.Config) {
	suppressManagedWrites(cfg, policy.TimeConfPath)
	defer updateWatcher(cfg)
	if err := policy.WriteTimeConf(nil); err != nil {
		log.Printf("session access: failed to strip time.conf managed block: %v", err)
	}
	if policy.DetectPamManager() == policy.PamManagerDebian {
		if err := policy.DisablePamTimeDebian(); err != nil {
			log.Printf("session access: failed to disable pam_time: %v", err)
		}
	}
	sessionPamManaged = false
}

// sessionAccessCompliance derives the compliance status shared by all bound
// SessionAccess policies from the enforcement tooling and config health.
func sessionAccessCompliance(rules []policy.SessionRule, warnings []string, pam *sessionPamResult) (status pb.ComplianceStatus, message string) {
	pamMsg := "PAM " + pam.state
	base := fmt.Sprintf("layer 1 (logind) enforcing %d rule(s); %s", len(rules), pamMsg)

	allWarnings := append(append([]string(nil), warnings...), pam.warnings...)

	switch {
	case !sessionLogind.Available():
		return pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
			"logind (loginctl) unavailable: SessionAccess cannot be enforced on this node"
	case pam.err != nil:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, base
	case pam.anyEnforcePam && !pam.moduleAvailable:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
			base + "; pam_time module not installed but PAM enforcement is enabled"
	case pam.anyEnforcePam && (pam.manager == policy.PamManagerAuthselect || pam.manager == policy.PamManagerUnknown):
		return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
			base + "; PAM layer requires a one-time admin step on this node (Layer 1 still enforced)"
	case len(allWarnings) > 0:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
			fmt.Sprintf("%s; %d configuration issue(s): %s", base, len(allWarnings), strings.Join(allWarnings, "; "))
	default:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, base
	}
}

// kconfigSyncMu serialises KConfig syncs; kconfigGroupRetryPending (guarded
// by it) says whether a retry for unknown Unix groups is already scheduled.
var (
	kconfigSyncMu            sync.Mutex
	kconfigGroupRetryPending bool
)

// kconfigGroupRetryInterval is how long the agent waits before looking up
// Unix groups it could not resolve again.
const kconfigGroupRetryInterval = 10 * time.Minute

// syncAllKConfig re-merges all cached KDE Plasma policies by binding
// priority and syncs the resulting files to the XDG overlay. Control
// module restrictions live in kdeglobals like every other restriction and
// are mirrored into /etc/kde5rc only when kconfig.write_kde5rc is set.
// When the cache is empty, every managed file is restored from its backup.
// Compliance is reported per policy with one item per setting; settings
// overridden by a higher-priority policy are reported as inapplicable.
//
// Returns the set of written file basenames (nil when nothing was
// written). The caller decides whether to schedule a notification.
func syncAllKConfig(ctx context.Context, client *policyclient.Client, cfg *config.Config) map[string]bool {
	if policyTypeFrozen("Kconfig") {
		return nil // a policy came without content: nothing is changed
	}
	// Syncs come from the policy stream, the file watcher and the group
	// retry timer; one at a time keeps the files and the watcher consistent.
	kconfigSyncMu.Lock()
	defer kconfigSyncMu.Unlock()

	sources := make([]policy.KConfigPolicySource, 0, kconfigCache.Len())
	for _, e := range kconfigCache.Snapshot() {
		sources = append(sources, policy.KConfigPolicySource{ID: e.id, Name: e.name, Priority: e.priority, Policy: e.policy, Groups: e.policy.GetUnixGroups()})
	}

	reportError := func(msg string) {
		for _, s := range sources {
			_ = client.ReportComplianceWithStatus(ctx, s.ID, pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, msg, nil)
		}
	}

	// Show-only module lists need the node's installed modules.
	var installedKCMs []string
	for _, s := range sources {
		if s.Policy.GetKcmMode() == pb.KcmRestrictionMode_KCM_SHOW_ONLY_LISTED {
			installedKCMs = policy.InstalledKCMs()
			break
		}
	}

	merged, err := policy.MergeKConfigPolicies(sources, installedKCMs)
	if err != nil {
		log.Printf("Error merging KConfig policies: %v", err)
		reportError("failed to merge policies: " + err.Error())
		return nil
	}

	// Optional mirror of the control-module restrictions for /etc/kde5rc.
	var kde5rcContent []byte
	if cfg.KConfig.WriteKde5rc {
		if kcmEntries := policy.KCMRestrictionsForKde5rc(merged.Entries); len(kcmEntries) > 0 {
			kcmFiles, err := policy.MergeKConfigEntries(kcmEntries)
			if err != nil {
				log.Printf("Error rendering %s: %v", policy.Kde5rcPath(), err)
				reportError("failed to render " + policy.Kde5rcPath() + ": " + err.Error())
				return nil
			}
			kde5rcContent = kcmFiles["kde5rc"]
		}
	}

	// Data directory (first in XDG_DATA_DIRS): the look-and-feel package
	// and update script of the desktop layout, plus the application files
	// (Konsole profile, hidden desktop entries) node-wide and per group.
	dataFiles := make(map[string][]byte)
	renderLayout := func(sel *policy.KConfigLayoutSelection, prefix string) {
		// A base theme set in the layout policy must exist on this node;
		// otherwise the package falls back to Breeze and the policy says so.
		var base *policy.LookAndFeelBase
		if sel.BaseTheme != "" {
			if b, ok := policy.LoadLookAndFeelBase(sel.BaseTheme); ok {
				base = b
			} else {
				merged.Items[sel.PolicyID] = append(merged.Items[sel.PolicyID], &pb.ComplianceItemResult{
					SchemaId: prefix + "layout",
					Key:      "base theme",
					Status:   pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
					Message:  fmt.Sprintf("Base theme %q is not installed on this node; the generated look uses KDE's Breeze defaults", sel.BaseTheme),
				})
			}
		}
		// The wallpaper has to be a file every user can read; a missing or
		// private file leaves the desktop unchanged without any message
		// from Plasma, so the policy says so.
		if err := policy.CheckWallpaperFile(policy.WallpaperPath(sel.Layout.GetWallpaperImage())); err != nil {
			merged.Items[sel.PolicyID] = append(merged.Items[sel.PolicyID], &pb.ComplianceItemResult{
				SchemaId: prefix + "layout",
				Key:      "wallpaper",
				Status:   pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				Message:  err.Error(),
			})
		}
		for rel, data := range policy.RenderLayoutFilesFor(sel, base) {
			dataFiles[prefix+rel] = data
		}
	}
	if sel := merged.NodeLayout(); sel != nil {
		renderLayout(sel, "")
	}
	for slug, sel := range merged.GroupLayouts {
		renderLayout(sel, policy.GroupDataPrefix(slug))
	}
	for rel, data := range policy.RenderAppFiles(merged.Apps, policy.InstalledDesktopFile) {
		dataFiles[rel] = data
	}
	for slug, apps := range merged.GroupApps {
		for rel, data := range policy.RenderAppFiles(apps, policy.InstalledDesktopFile) {
			dataFiles[policy.GroupDataPrefix(slug)+rel] = data
		}
	}

	// Suppress watcher events for everything about to be written: overlay
	// files, data files (current and new), the /etc rc mirror (and its
	// legacy sibling) and the hook scripts.
	incomingPaths := make([]string, 0, len(merged.Files)+len(dataFiles)+4)
	for name := range merged.Files {
		incomingPaths = append(incomingPaths, filepath.Join(cfg.KConfig.ConfigPath, name))
	}
	for rel := range dataFiles {
		incomingPaths = append(incomingPaths, filepath.Join(cfg.KConfig.DataPath, rel))
	}
	for slug, files := range merged.GroupFiles {
		for name := range files {
			incomingPaths = append(incomingPaths, filepath.Join(policy.GroupOverlayRoot(cfg.KConfig.ConfigPath), slug, name))
		}
	}
	incomingPaths = append(incomingPaths, policy.ListDataFiles(cfg.KConfig.DataPath)...)
	incomingPaths = append(incomingPaths, policy.ListGroupOverlayFiles(cfg.KConfig.ConfigPath)...)
	incomingPaths = append(incomingPaths, policy.Kde5rcPath(), policy.LegacyKde6rcPath())
	incomingPaths = append(incomingPaths, policy.EnvScriptPaths()...)
	suppressManagedWrites(cfg, incomingPaths...)
	defer updateWatcher(cfg)

	// Group scopes: resolve the group names on this node so the hook can
	// match members by numeric GID. Unknown groups get their files written
	// but not activated, and say so.
	groupDirs, unresolved := policy.ResolveGroupDirs(cfg.KConfig.ConfigPath, cfg.KConfig.DataPath, merged.Groups, policy.LookupGroupGID)
	for _, g := range unresolved {
		for _, pid := range g.PolicyIDs {
			merged.Items[pid] = append(merged.Items[pid], &pb.ComplianceItemResult{
				SchemaId: policy.GroupOverlayDir + "/" + g.Slug,
				Key:      "unix group",
				Status:   pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				Message:  fmt.Sprintf("Group %q is not known on this node; its settings are written but not activated", g.Name),
			})
		}
	}
	// Groups appear later (created by an admin, or an identity service that
	// starts after the agent): look them up again without waiting for a
	// policy change. One timer at a time; the lock above is held here.
	if len(unresolved) > 0 && !kconfigGroupRetryPending {
		kconfigGroupRetryPending = true
		log.Printf("KConfig: %d Unix group(s) unknown on this node; retrying the lookup in %s", len(unresolved), kconfigGroupRetryInterval)
		time.AfterFunc(kconfigGroupRetryInterval, func() {
			kconfigSyncMu.Lock()
			kconfigGroupRetryPending = false
			kconfigSyncMu.Unlock()
			if ctx.Err() == nil {
				syncAllKConfig(ctx, client, cfg)
			}
		})
	}

	// Enforced desktop layouts are applied again at every login: the hook
	// gets the update script of each one (node-wide and per group).
	hook := policy.EnvHook{ConfigPath: cfg.KConfig.ConfigPath, DataPath: cfg.KConfig.DataPath, Groups: groupDirs}
	if sel := merged.NodeLayout(); sel != nil && sel.Enforced {
		if rel := sel.UpdateScriptPath(); rel != "" {
			hook.Reapply = filepath.Join(cfg.KConfig.DataPath, rel)
		}
	}
	gidBySlug := make(map[string]uint32, len(groupDirs))
	for i, g := range hook.Groups {
		gidBySlug[g.Slug] = g.GID
		sel := merged.GroupLayouts[g.Slug]
		hook.Groups[i].Layout = sel != nil
		if sel != nil && sel.Enforced {
			if rel := sel.UpdateScriptPath(); rel != "" {
				hook.Groups[i].Reapply = filepath.Join(cfg.KConfig.DataPath, policy.GroupDataPrefix(g.Slug), rel)
			}
		}
	}
	if err := policy.EnsureEnvScripts(hook); err != nil {
		log.Printf("Warning: failed to ensure XDG hook scripts: %v", err)
	}

	if err := policy.SyncKConfigFiles(cfg.KConfig.ConfigPath, merged.Files); err != nil {
		log.Printf("Error syncing KConfig files: %v", err)
		reportError("failed to sync KConfig files: " + err.Error())
		return nil
	}

	if _, err := policy.SyncGroupOverlays(cfg.KConfig.ConfigPath, merged.GroupFiles); err != nil {
		log.Printf("Error syncing KConfig group overlays: %v", err)
		reportError("failed to sync KConfig group overlays: " + err.Error())
		return nil
	}

	// Flatpak: expose the config directory to sandboxed KDE applications
	// while policies apply; remove the override when none remain.
	if policy.FlatpakAvailable(cfg.Flatpak.Binary) {
		run := func(args ...string) (string, error) {
			fctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			out, err := exec.CommandContext(fctx, cfg.Flatpak.Binary, args...).CombinedOutput() //nolint:gosec // G204: binary from agent config, fixed arguments
			return string(out), err
		}
		// The desktop portals type may manage denials in the same global
		// override file; this write is the agent's own.
		suppressManagedWrites(cfg, filepath.Join(policy.PortalsOverridesDir, policy.PortalsGlobalOverride))
		changed, err := policy.EnsureFlatpakOverride(run, cfg.KConfig.ConfigPath, cfg.KConfig.FlatpakOverride && len(sources) > 0)
		switch {
		case err != nil:
			log.Printf("Warning: Flatpak override for KDE settings: %v", err)
		case changed:
			log.Printf("Flatpak override for %s updated", cfg.KConfig.ConfigPath)
		}
	}

	changedData, dataErr := policy.SyncDataFiles(cfg.KConfig.DataPath, dataFiles)
	if dataErr != nil {
		log.Printf("Error syncing KDE data files: %v", dataErr)
		reportError("failed to sync KDE data files: " + dataErr.Error())
		return nil
	}
	// Live wallpaper: the node-wide look goes to every logged-in user who
	// is not covered by a group layout; a group's look to its members. An
	// unresolved group has no members on this node yet.
	liveWallpaper := func(sel *policy.KConfigLayoutSelection, prefix string, allow func(uid uint32, user string) bool) {
		if sel == nil || !sel.Layout.GetApplyLive() || sel.Layout.GetWallpaperImage() == "" || !policy.LayoutFilesChanged(cfg.KConfig.DataPath, prefix, changedData) {
			return
		}
		notify.ApplyWallpaperToSessionsIf(policy.WallpaperPath(sel.Layout.GetWallpaperImage()), policy.WallpaperFillModeName(sel.Layout.GetWallpaperFillMode()), allow)
	}
	liveWallpaper(merged.NodeLayout(), "", func(_ uint32, user string) bool {
		for slug := range merged.GroupLayouts {
			if gid, ok := gidBySlug[slug]; ok && policy.UserInGroup(user, gid) {
				return false
			}
		}
		return true
	})
	for slug, sel := range merged.GroupLayouts {
		gid, ok := gidBySlug[slug]
		if !ok {
			continue
		}
		liveWallpaper(sel, policy.GroupDataPrefix(slug), func(_ uint32, user string) bool { return policy.UserInGroup(user, gid) })
	}
	if policy.AppFilesChanged(changedData) {
		// Logged-in sessions see hidden or restored desktop entries once
		// their application cache is rebuilt; new logins rebuild it anyway.
		notify.RebuildSycocaInSessions()
	}

	if err := policy.SyncKde5rc(kde5rcContent); err != nil {
		log.Printf("Error syncing %s: %v", policy.Kde5rcPath(), err)
		reportError("failed to sync " + policy.Kde5rcPath() + ": " + err.Error())
		return nil
	}

	if cfg.KConfig.ProbeEffective {
		probeKConfigSession(cfg, merged)
	}

	log.Printf("KConfig policies synced to %s (%d policies, %d files)", cfg.KConfig.ConfigPath, len(sources), len(merged.Files))
	if kde5rcContent != nil {
		log.Printf("KCM restrictions mirrored to %s", policy.Kde5rcPath())
	}

	for _, s := range sources {
		items := merged.Items[s.ID]
		if len(items) == 0 {
			// Only legacy resource restrictions, which no supported Plasma reads.
			_ = client.ReportComplianceWithStatus(ctx, s.ID, pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
				"No effective settings: the policy only contains legacy resource restrictions, which KDE Plasma 5 and 6 ignore", nil)
			continue
		}
		status, msg := rollupProtoItems(items, pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, "Deployed")
		_ = client.ReportComplianceWithStatus(ctx, s.ID, status, msg, items)
	}

	if len(merged.Files) == 0 {
		return nil
	}
	changedFiles := make(map[string]bool, len(merged.Files))
	for name := range merged.Files {
		changedFiles[name] = true
	}
	return changedFiles
}

// probeKConfigSession reads the written KDE settings back with kreadconfig
// in a logged-in user's session and downgrades the items whose effective
// value differs: a user setting overriding a non-enforced default. It also
// checks that the running Plasma session sees the managed directory.
// Best-effort: without a graphical session or kreadconfig it does nothing.
func probeKConfigSession(cfg *config.Config, merged *policy.KConfigMergeResult) {
	uid, ok := notify.FirstGraphicalSessionUID()
	if !ok {
		return
	}
	tool := policy.KConfigReadTool(exec.LookPath)
	// A UTF-8 locale keeps kreadconfig from warning about the C locale on
	// every call; the values it prints are ASCII either way.
	env := []string{"XDG_CONFIG_DIRS=" + cfg.KConfig.ConfigPath + ":/etc/xdg", "LANG=C.UTF-8", "LC_ALL=C.UTF-8"}
	run := func(name string, args ...string) (string, error) {
		return notify.RunAsSessionUser(uid, env, name, args...)
	}

	mismatches := make(map[string]policy.KConfigProbeResult)
	for _, r := range policy.ProbeKConfigEffective(merged.Entries, run, tool) {
		if r.Mismatch {
			mismatches[r.File+"\x00"+r.ItemKey] = r
		}
	}
	for _, items := range merged.Items {
		for _, it := range items {
			if it.Status != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT || it.Message != "Deployed" {
				continue
			}
			if r, found := mismatches[it.SchemaId+"\x00"+it.Key]; found {
				it.Status = pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT
				it.Message = fmt.Sprintf("Effective value for the logged-in user is %q, policy value is %q: a user setting overrides this default; enforce it to fix", r.Actual, r.Expected)
			}
		}
	}

	if found, running := policy.SessionSeesConfigDir(uid, cfg.KConfig.ConfigPath); running && !found {
		for id, items := range merged.Items {
			if len(items) == 0 {
				continue
			}
			merged.Items[id] = append(items, &pb.ComplianceItemResult{
				SchemaId: "session",
				Key:      "XDG_CONFIG_DIRS",
				Status:   pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
				Message:  "The running Plasma session does not have " + cfg.KConfig.ConfigPath + " in XDG_CONFIG_DIRS; the user must log out and back in",
			})
		}
	}
}

// syncAllFirefox re-merges all cached Firefox proto policies and syncs
// the resulting policies.json to disk. When the cache is empty,
// SyncFirefoxPoliciesFromProto restores the original file from backup.
//
// Returns true when the sync succeeded (for notification scheduling).
func syncAllFirefox(ctx context.Context, client *policyclient.Client, cfg *config.Config) bool {
	if policyTypeFrozen("Firefox") {
		return false // a policy came without content: nothing is changed
	}
	policies, ids := browserEntries(firefoxCache.Snapshot())

	suppressManagedWrites(cfg, cfg.Firefox.PoliciesPath, cfg.Firefox.FlatpakPoliciesPath)
	defer updateWatcher(cfg)

	conflicts, err := policy.SyncFirefoxPoliciesFromProto(cfg.Firefox.PoliciesPath, policies)
	if err != nil {
		log.Printf("Error syncing Firefox policies: %v", err)
		for _, id := range ids {
			_ = client.ReportCompliance(ctx, id, false, "failed to sync Firefox policies: "+err.Error())
		}
		return false
	}

	// Flatpak Firefox: write to the system-wide extension directory.
	// This is best-effort - Flatpak Firefox may not be installed.
	if cfg.Firefox.FlatpakPoliciesPath != "" {
		if err := policy.SyncFirefoxFlatpakPoliciesFromProto(cfg.Firefox.FlatpakPoliciesPath, policies); err != nil {
			log.Printf("Warning: failed to sync Flatpak Firefox policies: %v", err)
		} else {
			log.Printf("Flatpak Firefox policies synced to %s", cfg.Firefox.FlatpakPoliciesPath)
		}
	}

	log.Printf("Firefox policies synced to %s (%d policies, %d conflicts)", cfg.Firefox.PoliciesPath, len(ids), len(conflicts))
	reportDeployed(ctx, client, ids, conflicts)
	// The policies can turn the browser's post-quantum key agreement on
	// or off, which the cryptography inventory reports.
	go reportFacts(ctx, client, false, factCollectors...)
	return true
}

// thunderbirdCachesEqual returns true when two Thunderbird policy caches contain
// identical policy IDs and proto content. Used to detect whether a SNAPSHOT
// resync actually changed the Thunderbird policy set.
func thunderbirdCachesEqual(a, b map[string]*pb.ThunderbirdPolicy) bool {
	if len(a) != len(b) {
		return false
	}
	for id, pa := range a {
		pb2, ok := b[id]
		if !ok {
			return false
		}
		if !proto.Equal(pa, pb2) {
			return false
		}
	}
	return true
}

// syncAllThunderbird re-merges all cached Thunderbird proto policies and syncs
// the resulting policies.json to disk. When the cache is empty,
// SyncThunderbirdPoliciesFromProto restores the original file from backup.
//
// Returns true when the sync succeeded (for notification scheduling).
func syncAllThunderbird(ctx context.Context, client *policyclient.Client, cfg *config.Config) bool {
	if policyTypeFrozen("Thunderbird") {
		return false // a policy came without content: nothing is changed
	}
	policies, ids := browserEntries(thunderbirdCache.Snapshot())

	suppressManagedWrites(cfg, cfg.Thunderbird.PoliciesPath, cfg.Thunderbird.FlatpakPoliciesPath)
	defer updateWatcher(cfg)

	conflicts, err := policy.SyncThunderbirdPoliciesFromProto(cfg.Thunderbird.PoliciesPath, policies)
	if err != nil {
		log.Printf("Error syncing Thunderbird policies: %v", err)
		for _, id := range ids {
			_ = client.ReportCompliance(ctx, id, false, "failed to sync Thunderbird policies: "+err.Error())
		}
		return false
	}

	// Flatpak Thunderbird: write to the system-wide extension directory.
	// This is best-effort - Flatpak Thunderbird may not be installed.
	if cfg.Thunderbird.FlatpakPoliciesPath != "" {
		if err := policy.SyncThunderbirdFlatpakPoliciesFromProto(cfg.Thunderbird.FlatpakPoliciesPath, policies); err != nil {
			log.Printf("Warning: failed to sync Flatpak Thunderbird policies: %v", err)
		} else {
			log.Printf("Flatpak Thunderbird policies synced to %s", cfg.Thunderbird.FlatpakPoliciesPath)
		}
	}

	log.Printf("Thunderbird policies synced to %s (%d policies, %d conflicts)", cfg.Thunderbird.PoliciesPath, len(ids), len(conflicts))
	reportDeployed(ctx, client, ids, conflicts)
	return true
}

// sendHeartbeat tells the server the agent is alive and keeps its CA
// trust current; the node metadata goes with the system facts.
func sendHeartbeat(ctx context.Context, client *policyclient.Client) {
	res, err := client.Heartbeat(ctx, nil, agentCreds.trustFingerprint())
	if err != nil {
		log.Printf("Heartbeat failed: %v", err)
		return
	}
	log.Printf("Heartbeat sent")
	if agentCreds.apply(res) {
		// Tell the server that the new CA certificates are in place; it
		// waits for every agent before it starts to use a new CA.
		if confirm, confirmErr := client.Heartbeat(ctx, nil, agentCreds.trustFingerprint()); confirmErr != nil {
			log.Printf("Heartbeat failed: %v", confirmErr)
		} else {
			agentCreds.apply(confirm)
		}
	}
	reportFacts(ctx, client, false, systemFacts)
	if res.Move != nil {
		mover.handle(ctx, client, res.Move)
	}
}

// syncAllChrome re-merges all cached Chrome proto policies and syncs
// bor_managed.json to each configured Chrome/Chromium policy directory.
// Returns true when the sync succeeded (for notification scheduling).
func syncAllChrome(ctx context.Context, client *policyclient.Client, cfg *config.Config) bool {
	if policyTypeFrozen("Chrome") {
		return false // a policy came without content: nothing is changed
	}
	policies, ids := browserEntries(chromeCache.Snapshot())

	// Collect active (non-empty) Chrome/Chromium paths.
	chromePaths := []string{
		cfg.Chrome.ChromePoliciesPath,
		cfg.Chrome.ChromiumPoliciesPath,
		cfg.Chrome.ChromiumBrowserPoliciesPath,
	}
	var activePaths []string
	for _, p := range chromePaths {
		if p != "" {
			activePaths = append(activePaths, p)
		}
	}

	// Suppress watcher events for all Chrome managed files about to be written.
	var chromeManagedFiles []string
	for _, dir := range append(activePaths, cfg.Chrome.FlatpakChromiumPoliciesPath) {
		if dir != "" {
			chromeManagedFiles = append(chromeManagedFiles, filepath.Join(dir, policy.ChromeManagedFilename))
		}
	}
	suppressManagedWrites(cfg, chromeManagedFiles...)
	defer updateWatcher(cfg)

	conflicts, err := policy.SyncChromeFromProto(policies, activePaths)
	if err != nil {
		log.Printf("Error syncing Chrome policies: %v", err)
		for _, id := range ids {
			_ = client.ReportCompliance(ctx, id, false, "failed to sync Chrome policies: "+err.Error())
		}
		return false
	}

	// Flatpak Chromium is best-effort - log warning but don't fail.
	if cfg.Chrome.FlatpakChromiumPoliciesPath != "" {
		if _, err := policy.SyncChromeFromProto(policies, []string{cfg.Chrome.FlatpakChromiumPoliciesPath}); err != nil {
			log.Printf("Warning: failed to sync Flatpak Chromium policies: %v", err)
		} else if len(policies) > 0 {
			log.Printf("Flatpak Chromium policies synced to %s", cfg.Chrome.FlatpakChromiumPoliciesPath)
		}
	}

	log.Printf("Chrome policies synced (%d policies, %d conflicts)", len(ids), len(conflicts))
	reportDeployed(ctx, client, ids, conflicts)
	return true
}

// syncAllDConf re-merges all cached DConf policies, writes the keyfile and
// locks file under /etc/dconf/db/<dbName>.d/, and runs dconf update.
// Reports compliance back to the server for each affected policy ID.
func syncAllDConf(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	if policyTypeFrozen("Dconf") {
		return // a policy came without content: nothing is changed
	}
	entries := make([]dconfCacheEntry, 0, dconfCache.Len())
	for _, e := range dconfCache.Snapshot() {
		entries = append(entries, e)
	}
	sources := make([]policy.DConfPolicySource, 0, len(entries))
	for _, e := range entries {
		sources = append(sources, policy.DConfPolicySource{
			Source: prioritymerge.Source{ID: e.id, Name: e.name, Priority: e.priority},
			Policy: e.policy,
		})
	}

	// The highest priority wins a key; keys that policies of the same
	// priority disagree about are left out and reported on those policies.
	merged, conflicts := policy.MergeDConfPolicies(sources)
	keyfile, locksfile := policy.DConfPolicyToFiles(merged)

	dbName := merged.GetDbName()
	if dbName == "" {
		dbName = "local"
	}

	keyfilePath, locksPath := policy.DConfFilePaths(dbName)
	involved := []string{keyfilePath, locksPath, policy.DConfProfilePath}
	for _, db := range policy.ListBorDConfDatabases() {
		k, l := policy.DConfFilePaths(db)
		involved = append(involved, k, l)
	}
	suppressManagedWrites(cfg, involved...)
	defer updateWatcher(cfg)

	// Files of a database no policy names any more: the settings and
	// locks in them would stay in force.
	keep := dbName
	if len(entries) == 0 {
		keep = ""
	}
	removed, rmErr := policy.RemoveBorDConfFiles(keep)
	if rmErr != nil {
		log.Printf("Error removing old dconf files: %v", rmErr)
	}
	if len(entries) == 0 {
		// No policy: nothing is written. What was removed takes effect
		// once the databases are compiled.
		if removed {
			if err := policy.DConfUpdate(); err != nil {
				log.Printf("Error after removing the dconf files: %v", err)
			} else {
				log.Printf("dconf policies removed")
			}
		}
		return
	}

	if err := policy.SyncDConfFiles(dbName, keyfile, locksfile); err != nil {
		log.Printf("Error syncing dconf files: %v", err)
		for _, e := range entries {
			_ = client.ReportComplianceWithStatus(ctx, e.id,
				pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				"failed to sync dconf files: "+err.Error(), nil)
		}
		return
	}

	log.Printf("dconf policies synced (db=%s, %d policies)", dbName, len(entries))

	// Compliance check uses the locally cached schema index.
	idx := dconfSchemaIndex
	if idx == nil {
		idx = make(map[string]struct{})
	}
	results := policy.CheckDConfCompliance(merged, idx)
	overallStatus, msg := policy.RollupDConfCompliance(results)

	// Build a lookup of the merged value for each (schema_id, key) so we
	// can detect keys that were overridden by a higher-priority policy.
	// Path is intentionally excluded: gsettings compliance uses schema_id+key,
	// and the path stored in entries may differ (e.g. "/org/gnome/…/" vs "").
	type entryKey struct{ schemaID, key string }
	mergedValue := make(map[entryKey]string, len(merged.GetEntries()))
	for _, e := range merged.GetEntries() {
		mergedValue[entryKey{e.GetSchemaId(), e.GetKey()}] = e.GetValue()
	}

	// Build base proto items from the merged compliance check.
	baseItems := make([]*pb.ComplianceItemResult, 0, len(results))
	for _, r := range results {
		baseItems = append(baseItems, &pb.ComplianceItemResult{
			SchemaId: r.SchemaID,
			Key:      r.Key,
			Status:   r.Status,
			Message:  r.Message,
		})
	}

	// Report per-policy: annotate items whose key was overridden by a
	// higher-priority policy, then compute a per-policy rollup status.
	for _, e := range entries {
		items := make([]*pb.ComplianceItemResult, 0, len(baseItems))
		// Index this policy's own intended values.
		ownValue := make(map[entryKey]string, len(e.policy.GetEntries()))
		for _, pe := range e.policy.GetEntries() {
			ownValue[entryKey{pe.GetSchemaId(), pe.GetKey()}] = pe.GetValue()
		}
		for _, item := range baseItems {
			k := entryKey{item.SchemaId, item.Key}
			own, hasOwn := ownValue[k]
			winner := mergedValue[k]
			if hasOwn && policy.NormalizeGVariant(own) != policy.NormalizeGVariant(winner) {
				// This key exists in the policy but was overridden in the merge.
				items = append(items, &pb.ComplianceItemResult{
					SchemaId: item.SchemaId,
					Key:      item.Key,
					Status:   pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
					Message:  fmt.Sprintf("Overridden by a higher-priority policy; applied value: %s", winner),
				})
			} else {
				items = append(items, item)
			}
		}

		// Compute this policy's overall status from its own items rather than
		// using the merged-policy rollup (which is always COMPLIANT when the
		// highest-priority policy is correctly enforced).
		policyStatus, policyMsg := rollupProtoItems(items, overallStatus, msg)
		reportWithConflicts(ctx, client, e.id, policyStatus, policyMsg, items, conflicts)
	}
}

// syncAllPolkit writes one rules file per active Polkit policy under
// /etc/polkit-1/rules.d/. Each file is named <priority>-bor-<shortID>.rules
// so that polkitd's alphabetical load order matches the intended evaluation
// priority (lower number = evaluated first = wins in first-match-wins).
//
// Stale bor-managed files left behind by deleted policies or priority changes
// are removed. The file watcher is suppressed around all writes and refreshed
// afterwards so that the agent's own writes do not trigger a tamper restore.
func syncAllPolkit(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	if policyTypeFrozen("Polkit") {
		return // a policy came without content: nothing is changed
	}
	entries := make([]polkitCacheEntry, 0, polkitCache.Len())
	for _, e := range polkitCache.Snapshot() {
		entries = append(entries, e)
	}

	// Build the set of desired file paths.
	desiredPaths := make(map[string]bool, len(entries))
	for _, e := range entries {
		desiredPaths[policy.PolkitRulesPath(e.priority, e.id)] = true
	}

	// Discover existing bor-managed polkit files.
	existingFiles, err := policy.ListBorManagedPolkitFiles()
	if err != nil {
		log.Printf("polkit: failed to list managed files: %v", err)
	}

	// Suppress watcher events for all paths involved in this sync.
	allPaths := make([]string, 0, len(desiredPaths)+len(existingFiles))
	for p := range desiredPaths {
		allPaths = append(allPaths, p)
	}
	allPaths = append(allPaths, existingFiles...)
	suppressManagedWrites(cfg, allPaths...)
	defer updateWatcher(cfg)

	// Remove stale files (deleted policies or priority changes that left old files).
	for _, path := range existingFiles {
		if !desiredPaths[path] {
			if err := policy.RemovePolkitRules(path); err != nil {
				log.Printf("polkit: failed to remove stale file %s: %v", path, err)
			} else {
				log.Printf("polkit: removed stale rules file %s", path)
			}
		}
	}

	if len(entries) == 0 {
		return
	}

	// Actions that policies of the same priority decide differently are
	// reported on those policies; the files are written all the same.
	sources := make([]policy.PolkitPolicySource, 0, len(entries))
	for _, e := range entries {
		sources = append(sources, policy.PolkitPolicySource{
			Source: prioritymerge.Source{ID: e.id, Name: e.name, Priority: e.priority},
			Policy: e.policy,
		})
	}
	conflicts := policy.PolkitConflicts(sources)

	// Write one file per policy and report compliance independently.
	for _, e := range entries {
		rulesPath := policy.PolkitRulesPath(e.priority, e.id)

		js, err := policy.PolkitPoliciesToJS(e.policy)
		if err != nil {
			log.Printf("polkit: failed to generate JS for policy %q: %v", e.name, err)
			_ = client.ReportComplianceWithStatus(ctx, e.id,
				pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				"failed to generate rules file: "+err.Error(), nil)
			continue
		}

		if err := policy.SyncPolkitRules(rulesPath, js); err != nil {
			log.Printf("polkit: failed to sync %s: %v", rulesPath, err)
			_ = client.ReportComplianceWithStatus(ctx, e.id,
				pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				"failed to write rules file: "+err.Error(), nil)
			continue
		}

		log.Printf("polkit: wrote %s for policy %q (%d rules)", rulesPath, e.name, len(e.policy.GetRules()))

		results := policy.CheckPolkitCompliance(e.policy, rulesPath)
		policyStatus, policyMsg := policy.RollupPolkitCompliance(results)

		items := make([]*pb.ComplianceItemResult, 0, len(results))
		for _, r := range results {
			items = append(items, &pb.ComplianceItemResult{
				SchemaId: "polkit:" + polkitRuleKey(r.Description),
				Key:      fmt.Sprintf("rule_%d", r.RuleIndex),
				Status:   r.Status,
				Message:  r.Message,
			})
		}

		reportWithConflicts(ctx, client, e.id, policyStatus, policyMsg, items, conflicts)
	}
}

// triggerPackageSync serialises concurrent package sync requests. Because
// package operations (installs/removals) can take minutes, they must not
// block the gRPC stream goroutine. Multiple concurrent triggers are coalesced:
// if a sync is already running, the mutex will queue the next caller, and
// that caller will pick up the latest cache state when it acquires the lock.
func triggerPackageSync(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	pkgSyncMu.Lock()
	defer pkgSyncMu.Unlock()
	syncAllPackages(ctx, client, cfg)
}

// syncAllPackages enforces all active PackagePolicy entries in two phases:
//  1. Repository files (fast, file I/O) - written and compliance-reported immediately.
//  2. Package state via PackageKit D-Bus (slow) - reported after operations complete.
func syncAllPackages(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	if policyTypeFrozen("Package") {
		return // a policy came without content: nothing is changed
	}
	// Snapshot the cache under a short-lived read - the global maps are only
	// mutated by the stream goroutine, which never blocks on pkgSyncMu.
	entries := make([]packageCacheEntry, 0, packageCache.Len())
	for _, e := range packageCache.Snapshot() {
		entries = append(entries, e)
	}
	sources := make([]policy.PackagePolicySource, 0, len(entries))
	for _, e := range entries {
		sources = append(sources, policy.PackagePolicySource{
			Source: prioritymerge.Source{ID: e.id, Name: e.name, Priority: e.priority},
			Policy: e.policy,
		})
	}
	updateCache, pkgOpts := policy.MergePackageOptions(sources)

	// ── Phase 1: Repositories ────────────────────────────────────────────
	// The highest priority wins a repository or a package; what policies
	// of the same priority define differently is left out and reported
	// on those policies.
	repoEntries, conflicts := policy.MergePackageRepos(sources)
	existingRepoPaths, _ := policy.ListBorManagedRepoFiles(repoFormat)
	desiredRepoPaths := policy.DesiredRepoPaths(repoFormat, repoEntries)

	allRepoPaths := append(desiredRepoPaths, existingRepoPaths...) //nolint:gocritic // append to new slice is correct
	suppressManagedWrites(cfg, allRepoPaths...)
	defer updateWatcher(cfg)

	_, repoItems, repoErr := policy.SyncAllRepos(ctx, pkDBusConn, repoFormat, repoEntries, updateCache)

	// Report repo compliance immediately (packages may take a while).
	repoProtoItems := packageItemsToProto(repoItems)
	repoStatus, repoMsg := policy.RollupPackageCompliance(repoItems)
	if repoErr != nil {
		repoStatus = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
		repoMsg = repoErr.Error()
	}
	for _, e := range entries {
		reportWithConflicts(ctx, client, e.id, repoStatus, repoMsg, repoProtoItems, conflicts)
	}

	// ── Phase 2: Packages via PackageKit ─────────────────────────────────
	if pkDBusConn == nil || !policy.IsPackageKitAvailable(pkDBusConn) {
		msg := "PackageKit service not available on this node"
		pkgItems := []*pb.ComplianceItemResult{{
			SchemaId: "package:packagekit",
			Key:      "availability",
			Status:   pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
			Message:  msg,
		}}
		_, pkgConflicts := policy.MergePackageEntries(sources)
		conflicts = append(conflicts, pkgConflicts...)
		for _, e := range entries {
			reportWithConflicts(ctx, client, e.id,
				pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE, msg, pkgItems, conflicts)
		}
		return
	}

	pkgEntries, pkgConflicts := policy.MergePackageEntries(sources)
	conflicts = append(conflicts, pkgConflicts...)

	pkgCtx, pkgCancel := context.WithTimeout(ctx, 10*time.Minute)
	defer pkgCancel()
	pkgItems := policy.ApplyPackages(pkgCtx, pkDBusConn, pkgEntries, pkgOpts)

	// Combine repo + package items for the final compliance report.
	allItems := make([]policy.ComplianceItem, 0, len(repoItems)+len(pkgItems))
	allItems = append(allItems, repoItems...)
	allItems = append(allItems, pkgItems...)
	allProtoItems := packageItemsToProto(allItems)
	overallStatus, overallMsg := policy.RollupPackageCompliance(allItems)
	log.Printf("Package policies synced (%d policies, %d repos, %d packages)", len(entries), len(repoEntries), len(pkgEntries))
	for _, e := range entries {
		reportWithConflicts(ctx, client, e.id, overallStatus, overallMsg, allProtoItems, conflicts)
	}

	if len(entries) > 0 {
		packageNotifier.ScheduleNotification(packageNotifyConfig, map[string]bool{"packages": true})
	}
}

// packageItemsToProto converts ComplianceItem slice to proto ComplianceItemResult slice.
func packageItemsToProto(items []policy.ComplianceItem) []*pb.ComplianceItemResult {
	result := make([]*pb.ComplianceItemResult, 0, len(items))
	for _, it := range items {
		result = append(result, &pb.ComplianceItemResult{
			SchemaId: it.Key,
			Key:      it.Key,
			Status:   it.Status,
			Message:  it.Message,
		})
	}
	return result
}

// flatpakOptions builds the policy.FlatpakOptions for this node from the
// agent configuration and the merged desired state.
func flatpakOptions(cfg *config.Config, desired *policy.FlatpakDesired) policy.FlatpakOptions {
	return policy.FlatpakOptions{
		Binary:           cfg.Flatpak.Binary,
		StateDir:         cfg.Flatpak.StateDir,
		StateFile:        cfg.Flatpak.StateFile,
		ProxyURL:         cfg.Flatpak.ProxyURL,
		Installation:     desired.Installation,
		OperationTimeout: desired.OperationTimeout,
	}
}

// flatpakProbeVersion runs `flatpak --version` with the node defaults (used
// by the startup probe).
func flatpakProbeVersion(ctx context.Context, cfg *config.Config) (string, error) {
	opts := flatpakOptions(cfg, &policy.FlatpakDesired{})
	return policy.FlatpakVersion(ctx, &opts)
}

// triggerFlatpakSync serialises concurrent Flatpak sync requests. Installs
// can take minutes, so every dispatch site calls this with `go`; concurrent
// triggers queue on flatpakSyncMu and the next runner picks up the latest
// cache state.
func triggerFlatpakSync(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	flatpakSyncMu.Lock()
	defer flatpakSyncMu.Unlock()
	syncAllFlatpak(ctx, client, cfg)
}

// syncAllFlatpak enforces all active Flatpak policies in two phases:
//  1. Remotes (fast: managed files + remote-add/remote-modify) - reported immediately.
//  2. Applications (slow: downloads) - reported when every operation finished.
//
// Must be called with flatpakSyncMu held.
func syncAllFlatpak(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	if policyTypeFrozen("Flatpak") {
		return // a policy came without content: nothing is changed
	}
	entries := make([]policy.FlatpakEntry, 0, flatpakCache.Len())
	ids := make([]string, 0, flatpakCache.Len())
	for _, e := range flatpakCache.Snapshot() {
		entries = append(entries, policy.FlatpakEntry{ID: e.id, Name: e.name, Priority: e.priority, Policy: e.policy})
		ids = append(ids, e.id)
	}
	desired := policy.MergeFlatpakEntries(entries)
	opts := flatpakOptions(cfg, &desired)
	flatpakLastDesired = desired
	flatpakLastIDs = ids

	// Suppress the watcher for the files this sync writes or removes.
	existing, _ := policy.ListBorManagedFlatpakFiles(opts.StateDir)
	toSuppress := policy.FlatpakDesiredFiles(&opts, &desired)
	toSuppress = append(toSuppress, existing...)
	suppressManagedWrites(cfg, toSuppress...)
	defer updateWatcher(cfg)

	if len(entries) == 0 {
		stopFlatpakUpdaterLocked()
		policy.CleanupFlatpak(ctx, &opts)
		log.Println("Flatpak policies synced (0 policies): managed remotes and files removed")
		return
	}

	// What policies of the same priority define differently is left out
	// of the desired state and reported on those policies.
	report := func(status pb.ComplianceStatus, msg string, items []*pb.ComplianceItemResult) {
		for _, id := range ids {
			reportWithConflicts(ctx, client, id, status, msg, items, desired.Conflicts)
		}
	}

	if !policy.FlatpakAvailable(opts.Binary) {
		stopFlatpakUpdaterLocked()
		msg := "flatpak is not installed on this node"
		log.Printf("Flatpak policies synced (%d policies): INAPPLICABLE - %s", len(ids), msg)
		report(pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE, msg, nil)
		return
	}
	if _, err := policy.FlatpakVersion(ctx, &opts); err != nil {
		stopFlatpakUpdaterLocked()
		msg := "flatpak is installed but unusable: " + err.Error()
		log.Printf("Flatpak policies synced (%d policies): ERROR - %s", len(ids), msg)
		report(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, msg, nil)
		return
	}

	// ── Phase 1: remotes ─────────────────────────────────────────────────
	remoteItems, err := policy.SyncFlatpakRemotes(ctx, &opts, &desired)
	if err != nil {
		stopFlatpakUpdaterLocked()
		status := pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
		var inapp *policy.FlatpakInapplicableError
		if errors.As(err, &inapp) {
			status = pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE
		}
		log.Printf("Flatpak policies synced (%d policies): %s - %v", len(ids), status.String(), err)
		report(status, err.Error(), nil)
		return
	}
	remoteStatus, remoteMsg := policy.RollupFlatpakCompliance(remoteItems)
	if len(desired.Apps) > 0 && remoteStatus == pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
		remoteMsg = "remotes configured; applying applications"
	}
	report(remoteStatus, remoteMsg, flatpakItemsToProto(remoteItems))

	// ── Phase 2: applications ────────────────────────────────────────────
	appItems, err := policy.SyncFlatpakApps(ctx, &opts, &desired)
	if err != nil {
		var inapp *policy.FlatpakInapplicableError
		if errors.As(err, &inapp) {
			appItems = []policy.ComplianceItem{{Key: "app:installation", Status: pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE, Message: err.Error()}}
		} else {
			appItems = []policy.ComplianceItem{{Key: "app:installation", Status: pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, Message: err.Error()}}
		}
	}
	allItems := make([]policy.ComplianceItem, 0, len(remoteItems)+len(appItems))
	allItems = append(allItems, remoteItems...)
	allItems = append(allItems, appItems...)
	status, msg := policy.RollupFlatpakCompliance(allItems)
	log.Printf("Flatpak policies synced (%d policies, %d remotes, %d apps): %s - %s",
		len(ids), len(desired.Remotes), len(desired.Apps), status.String(), msg)
	report(status, msg, flatpakItemsToProto(allItems))

	ensureFlatpakUpdaterLocked(ctx, client, cfg, &desired)
}

// flatpakItemsToProto converts Flatpak ComplianceItems ("remote:<name>",
// "app:<id>") to proto results with schema_id "flatpak:remote" / "flatpak:app".
func flatpakItemsToProto(items []policy.ComplianceItem) []*pb.ComplianceItemResult {
	result := make([]*pb.ComplianceItemResult, 0, len(items))
	for _, it := range items {
		schemaID, key := policy.SplitFlatpakItemKey(it.Key)
		result = append(result, &pb.ComplianceItemResult{
			SchemaId: schemaID,
			Key:      key,
			Status:   it.Status,
			Message:  it.Message,
		})
	}
	return result
}

// ensureFlatpakUpdaterLocked starts, restarts or stops the auto-update ticker
// to match the merged desired state. Must be called with flatpakSyncMu held.
func ensureFlatpakUpdaterLocked(ctx context.Context, client *policyclient.Client, cfg *config.Config, desired *policy.FlatpakDesired) {
	if !desired.AutoUpdate {
		stopFlatpakUpdaterLocked()
		return
	}
	if flatpakUpdaterCancel != nil && flatpakUpdaterInterval == desired.AutoUpdateInterval {
		return
	}
	stopFlatpakUpdaterLocked()
	tickCtx, cancel := context.WithCancel(ctx)
	flatpakUpdaterCancel = cancel
	flatpakUpdaterInterval = desired.AutoUpdateInterval
	log.Printf("Flatpak auto-update enabled (every %v)", desired.AutoUpdateInterval)
	go runFlatpakUpdater(tickCtx, client, cfg, desired.AutoUpdateInterval)
}

// stopFlatpakUpdaterLocked cancels the ticker. Must be called with flatpakSyncMu held.
func stopFlatpakUpdaterLocked() {
	if flatpakUpdaterCancel != nil {
		flatpakUpdaterCancel()
		flatpakUpdaterCancel = nil
		flatpakUpdaterInterval = 0
		log.Println("Flatpak auto-update stopped")
	}
}

// stopFlatpakUpdater cancels the ticker (agent shutdown).
func stopFlatpakUpdater() {
	flatpakSyncMu.Lock()
	defer flatpakSyncMu.Unlock()
	stopFlatpakUpdaterLocked()
}

// runFlatpakUpdater is the auto-update ticker goroutine.
func runFlatpakUpdater(ctx context.Context, client *policyclient.Client, cfg *config.Config, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			flatpakUpdateTick(ctx, client, cfg)
		}
	}
}

// flatpakUpdateTick runs `flatpak update` (and --unused when enabled) under
// flatpakSyncMu, then re-verifies the desired apps and re-reports compliance.
func flatpakUpdateTick(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	flatpakSyncMu.Lock()
	defer flatpakSyncMu.Unlock()
	if ctx.Err() != nil || len(flatpakLastIDs) == 0 {
		return
	}
	desired := flatpakLastDesired
	opts := flatpakOptions(cfg, &desired)
	if !policy.FlatpakAvailable(opts.Binary) {
		return
	}
	suppressManagedWrites(cfg)
	defer updateWatcher(cfg)

	var items []policy.ComplianceItem
	if err := policy.FlatpakUpdateAll(ctx, &opts, desired.UninstallUnused); err != nil {
		log.Printf("Flatpak auto-update failed: %v", err)
		items = append(items, policy.ComplianceItem{Key: "app:auto-update", Status: pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, Message: err.Error()})
	} else {
		log.Println("Flatpak auto-update completed")
	}
	appItems, err := policy.CheckFlatpakApps(ctx, &opts, &desired)
	if err != nil {
		items = append(items, policy.ComplianceItem{Key: "app:installation", Status: pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, Message: err.Error()})
	}
	items = append(items, appItems...)
	status, msg := policy.RollupFlatpakCompliance(items)
	for _, id := range flatpakLastIDs {
		reportWithConflicts(ctx, client, id, status, msg, flatpakItemsToProto(items), flatpakLastDesired.Conflicts)
	}
}

// polkitRuleKey returns a short, stable key for a rule description
// suitable for use in the schema_id field of a ComplianceItemResult.
func polkitRuleKey(desc string) string {
	if desc == "" {
		return "rule"
	}
	if len(desc) > 40 {
		return desc[:40]
	}
	return desc
}

// rollupProtoItems derives an overall ComplianceStatus and message from a
// slice of per-item proto results. If items is empty, the caller-supplied
// fallback values are returned unchanged.
func rollupProtoItems(items []*pb.ComplianceItemResult, fallbackStatus pb.ComplianceStatus, fallbackMsg string) (status pb.ComplianceStatus, message string) {
	if len(items) == 0 {
		return fallbackStatus, fallbackMsg
	}

	allInapplicable := true
	var msgs []string
	var hasError, hasNonCompliant bool

	for _, it := range items {
		switch it.GetStatus() {
		case pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE:
			// stays inapplicable
		case pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR:
			allInapplicable = false
			hasError = true
			msgs = append(msgs, fmt.Sprintf("%s/%s: %s", it.GetSchemaId(), it.GetKey(), it.GetMessage()))
		case pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT:
			allInapplicable = false
			hasNonCompliant = true
			msgs = append(msgs, fmt.Sprintf("%s/%s: %s", it.GetSchemaId(), it.GetKey(), it.GetMessage()))
		default:
			allInapplicable = false
		}
	}

	switch {
	case allInapplicable:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE, "all entries overridden or schema not available"
	case hasError:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, strings.Join(msgs, "; ")
	case hasNonCompliant:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, strings.Join(msgs, "; ")
	default:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, ""
	}
}

// isBorManagedRepoPath returns true when path is a Bor-managed repository or
// GPG key file in one of the known package manager directories.
func isBorManagedRepoPath(path string) bool {
	base := filepath.Base(path)
	if !strings.HasPrefix(base, "bor-") {
		return false
	}
	dir := filepath.Dir(path)
	switch dir {
	case "/etc/apt/sources.list.d",
		"/etc/apt/keyrings",
		"/etc/apt/trusted.gpg.d",
		"/etc/yum.repos.d",
		"/etc/zypp/repos.d",
		"/etc/pki/rpm-gpg":
		return true
	}
	return false
}

// detectGNOMEVersion tries to determine the installed GNOME version.
// Returns an empty string if not detectable.
func detectGNOMEVersion() string {
	data, err := os.ReadFile("/usr/share/gnome/gnome-version.xml")
	if err == nil {
		// Very rough extraction: look for the platform/minor/micro tags.
		// Good enough for informational reporting.
		content := string(data)
		start := len("<platform>")
		if idx := lastIndex(content, "<platform>"); idx >= 0 {
			si := idx + start
			ei := si
			for ei < len(content) && content[ei] != '<' {
				ei++
			}
			return content[si:ei]
		}
	}
	// Fall back to gnome-shell --version
	if out, err := exec.Command("gnome-shell", "--version").Output(); err == nil {
		ver := strings.TrimPrefix(strings.TrimSpace(string(out)), "GNOME Shell ")
		if ver != "" {
			return ver
		}
	}
	return ""
}

func lastIndex(s, substr string) int {
	idx := -1
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			idx = i
		}
	}
	return idx
}

// getManagedPaths returns the absolute paths of all files currently managed
// by Bor, based on the active policy caches and on-disk backup sentinels.
// This is used to keep the file watcher's watch list up to date.
func getManagedPaths(cfg *config.Config) []string {
	var paths []string

	// Firefox.
	if firefoxCache.Len() > 0 {
		if cfg.Firefox.PoliciesPath != "" {
			paths = append(paths, cfg.Firefox.PoliciesPath)
		}
		if cfg.Firefox.FlatpakPoliciesPath != "" {
			paths = append(paths, cfg.Firefox.FlatpakPoliciesPath)
		}
	}

	// Thunderbird.
	if thunderbirdCache.Len() > 0 {
		if cfg.Thunderbird.PoliciesPath != "" {
			paths = append(paths, cfg.Thunderbird.PoliciesPath)
		}
		if cfg.Thunderbird.FlatpakPoliciesPath != "" {
			paths = append(paths, cfg.Thunderbird.FlatpakPoliciesPath)
		}
	}

	// Chrome.
	if chromeCache.Len() > 0 {
		for _, dir := range []string{
			cfg.Chrome.ChromePoliciesPath,
			cfg.Chrome.ChromiumPoliciesPath,
			cfg.Chrome.ChromiumBrowserPoliciesPath,
			cfg.Chrome.FlatpakChromiumPoliciesPath,
		} {
			if dir != "" {
				paths = append(paths, filepath.Join(dir, policy.ChromeManagedFilename))
			}
		}
	}

	// Edge.
	if edgeCache.Len() > 0 && cfg.Edge.EdgePoliciesPath != "" {
		paths = append(paths, filepath.Join(cfg.Edge.EdgePoliciesPath, policy.EdgeManagedFilename))
	}

	// KConfig: discover currently managed files from .bor-backup sentinels.
	if managed, err := policy.ManagedFiles(cfg.KConfig.ConfigPath); err == nil {
		for _, name := range managed {
			paths = append(paths, filepath.Join(cfg.KConfig.ConfigPath, name))
		}
	}
	// Hook scripts, generated data files and the optional /etc/kde5rc
	// mirror, while policies apply.
	if kconfigCache.Len() > 0 {
		paths = append(paths, policy.EnvScriptPaths()...)
		paths = append(paths, policy.ListDataFiles(cfg.KConfig.DataPath)...)
		paths = append(paths, policy.ListGroupOverlayFiles(cfg.KConfig.ConfigPath)...)
		if cfg.KConfig.WriteKde5rc {
			for _, e := range kconfigCache.Snapshot() {
				if len(e.policy.GetKcmRestrictions()) > 0 {
					paths = append(paths, policy.Kde5rcPath())
					break
				}
			}
		}
	}

	// DConf: keyfile and locks file for each active db name.
	// Multiple policies may target different db names; collect the unique set.
	dconfDBs := make(map[string]bool)
	for _, e := range dconfCache.Snapshot() {
		db := e.policy.GetDbName()
		if db == "" {
			db = "local"
		}
		dconfDBs[db] = true
	}
	for db := range dconfDBs {
		keyfile, locks := policy.DConfFilePaths(db)
		paths = append(paths, keyfile, locks)
	}
	if len(dconfDBs) > 0 {
		// Without its line in the profile the database is not read.
		paths = append(paths, policy.DConfProfilePath)
	}

	// Polkit: all bor-managed rules files under /etc/polkit-1/rules.d/.
	if polkitFiles, err := policy.ListBorManagedPolkitFiles(); err == nil {
		paths = append(paths, polkitFiles...)
	}

	// Package repos: all bor-* files in the package manager's repo directories.
	if repoPaths, err := policy.ListBorManagedRepoFiles(repoFormat); err == nil {
		paths = append(paths, repoPaths...)
	}

	// Firewalld: all bor-managed zone files under /etc/firewalld/zones/.
	if zoneFiles, err := policy.ListBorManagedFirewalldFiles(cfg.Firewalld.ZonesDir); err == nil {
		paths = append(paths, zoneFiles...)
	}

	// Flatpak: rendered remote definitions under /etc/bor/flatpak/, watched
	// only while Flatpak policies are active.
	if flatpakCache.Len() > 0 {
		if fpFiles, err := policy.ListBorManagedFlatpakFiles(cfg.Flatpak.StateDir); err == nil {
			paths = append(paths, fpFiles...)
		}
	}

	// SessionAccess Layer 2: the pam_time managed block, watched only while a
	// managed block is present on this node.
	if sessionPamManaged {
		paths = append(paths, policy.TimeConfPath)
	}

	// Disk encryption MANAGE mode: the dracut drop-in and crypttab.
	paths = append(paths, diskEncManagedPaths()...)

	// Systemd: Bor's drop-ins and the record of original unit states,
	// watched while Systemd policies apply or the record exists.
	paths = append(paths, systemdManagedPaths(cfg)...)

	// SELinux and AppArmor: Bor's module sources and profiles, the files
	// they edit and their state records.
	paths = append(paths, selinuxManagedPaths(cfg)...)
	paths = append(paths, cryptoPolicyManagedPaths()...)
	paths = append(paths, sshServerManagedPaths()...)

	// Network: the profile files NetworkManager stores for Bor's
	// profiles, their CA bundles, the drop-in and the state record.
	paths = append(paths, networkManagedPaths(cfg)...)
	paths = append(paths, apparmorManagedPaths(cfg)...)

	// Software updates: the engine configuration, the timer drop-in and the
	// state record.
	paths = append(paths, updatesManagedPaths(cfg)...)

	// Desktop portals: the Flatpak overrides and portal configuration it
	// edited, the pinned configuration, the lockdown files and the state
	// record. The per-user permission stores are not files of the agent;
	// their change signal is watched instead.
	paths = append(paths, portalsManagedPaths(cfg)...)

	return paths
}

// updateWatcher synchronises the file watcher's managed-file set with the
// current policy state. Call after every sync operation.
func updateWatcher(cfg *config.Config) {
	if fileWatcher == nil {
		return
	}
	fileWatcher.SetManaged(getManagedPaths(cfg))
}

// suppressManagedWrites suppresses file watcher events for all currently
// managed paths plus any additional paths about to be written. Call before
// any Bor-initiated file write to avoid self-triggering restores.
func suppressManagedWrites(cfg *config.Config, extra ...string) {
	if fileWatcher == nil {
		return
	}
	suppressManagedWritesFor(cfg, 2*time.Second, extra...)
}

// suppressManagedWritesFor is suppressManagedWrites with a caller-chosen
// window for the caller's own files (extra), for syncs whose tools run
// longer than the default two seconds (a policy store rebuild, a reload of
// every AppArmor profile). The other managed files get the usual two
// seconds: they stay protected while the long sync runs. Callers shorten
// their window again when the sync is done.
func suppressManagedWritesFor(cfg *config.Config, d time.Duration, extra ...string) {
	if fileWatcher == nil {
		return
	}
	fileWatcher.Suppress(getManagedPaths(cfg), 2*time.Second)
	fileWatcher.Suppress(extra, d)
}

// resetManagedWriteWindow ends a long suppression window opened with
// suppressManagedWritesFor: the caller's paths fall back to the usual two
// seconds from now, so an edit after the sync is caught again. Only the
// given paths are reset: another type's sync may still be inside its own
// long window on its files, and that window must not be cut short.
func resetManagedWriteWindow(_ *config.Config, paths ...string) {
	if fileWatcher == nil || len(paths) == 0 {
		return
	}
	fileWatcher.SuppressReset(paths, 2*time.Second)
}

// onTamperedFile is called by the file watcher when a managed file is modified
// or removed externally. It re-applies the appropriate policy to restore the
// file to the Bor-managed state and reports the event to the server.
func onTamperedFile(ctx context.Context, client *policyclient.Client, cfg *config.Config, path string) {
	log.Printf("Tamper protection: restoring %s", path)

	// Collect process info before restoring - the modifying process may still
	// hold the file open (e.g. an editor), giving us user/comm attribution.
	holders := procinfo.FindFileHolders(path)
	procs := make([]policyclient.TamperProcess, len(holders))
	for i, h := range holders {
		procs[i] = policyclient.TamperProcess{PID: h.PID, Comm: h.Comm, User: h.User}
		log.Printf("Tamper protection: file held by pid=%d comm=%s user=%s", h.PID, h.Comm, h.User)
	}

	switch {
	case strings.HasPrefix(path, cfg.KConfig.ConfigPath+string(filepath.Separator)) ||
		strings.HasPrefix(path, cfg.KConfig.DataPath+string(filepath.Separator)) ||
		path == policy.Kde5rcPath() || slices.Contains(policy.EnvScriptPaths(), path):
		syncAllKConfig(ctx, client, cfg)
	case path == cfg.Firefox.PoliciesPath || path == cfg.Firefox.FlatpakPoliciesPath:
		syncAllFirefox(ctx, client, cfg)
	case path == cfg.Thunderbird.PoliciesPath || path == cfg.Thunderbird.FlatpakPoliciesPath:
		syncAllThunderbird(ctx, client, cfg)
	case strings.HasPrefix(path, "/etc/dconf/") && !isPortalsManagedPath(cfg, path):
		// The lockdown files of the desktop portals type are under the
		// same directory and belong to its own sync, below.
		syncAllDConf(ctx, client, cfg)
	case strings.HasPrefix(path, policy.PolkitRulesDir+string(filepath.Separator)):
		syncAllPolkit(ctx, client, cfg)
	case path == filepath.Join(cfg.Chrome.ChromePoliciesPath, policy.ChromeManagedFilename) ||
		path == filepath.Join(cfg.Chrome.ChromiumPoliciesPath, policy.ChromeManagedFilename) ||
		path == filepath.Join(cfg.Chrome.ChromiumBrowserPoliciesPath, policy.ChromeManagedFilename) ||
		path == filepath.Join(cfg.Chrome.FlatpakChromiumPoliciesPath, policy.ChromeManagedFilename):
		syncAllChrome(ctx, client, cfg)
	case cfg.Edge.EdgePoliciesPath != "" && path == filepath.Join(cfg.Edge.EdgePoliciesPath, policy.EdgeManagedFilename):
		syncAllEdge(ctx, client, cfg)
	case strings.HasPrefix(path, cfg.Firewalld.ZonesDir+string(filepath.Separator)):
		syncAllFirewalld(ctx, client, cfg)
	case cfg.Flatpak.StateDir != "" && strings.HasPrefix(path, cfg.Flatpak.StateDir+string(filepath.Separator)):
		go triggerFlatpakSync(ctx, client, cfg)
	case path == policy.TimeConfPath:
		syncAllSessionAccess(ctx, client, cfg)
	case path == luks.DracutDropInPath || path == luks.CrypttabPath:
		// The restore re-applies Bor's drop-in and crypttab option tokens;
		// the rebuild rate limit keeps a tamper loop from becoming a
		// rebuild storm.
		go triggerDiskEncryptionSync(ctx, client, cfg)
	case isBorManagedRepoPath(path):
		go triggerPackageSync(ctx, client, cfg)
	case isSystemdManagedPath(cfg, path):
		go triggerSystemdSync(ctx, client, cfg)
	case isSelinuxManagedPath(cfg, path):
		go triggerSelinuxSync(ctx, client, cfg)
	case isCryptoPolicyManagedPath(path):
		go triggerCryptoPolicySync(ctx, client, cfg)
	case isSSHServerManagedPath(path):
		go triggerSSHServerSync(ctx, client, cfg)
	case isNetworkManagedPath(cfg, path):
		go triggerNetworkSync(ctx, client, cfg)
	case isApparmorManagedPath(cfg, path):
		go triggerApparmorSync(ctx, client, cfg)
	case isUpdatesManagedPath(cfg, path):
		go triggerUpdatesSync(ctx, client, cfg)
	case isPortalsManagedPath(cfg, path):
		portalsNoteWatcherEvent(path)
		go triggerPortalsSync(ctx, client, cfg)
	default:
		log.Printf("Tamper protection: unrecognised managed path %s - no restore action taken", path)
	}

	if err := client.ReportTamperEvent(ctx, path, procs); err != nil {
		log.Printf("Failed to report tamper event to server: %v", err)
	}
}
