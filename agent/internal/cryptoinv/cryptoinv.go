// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package cryptoinv collects the cryptography a node uses: the system
// crypto policy, TLS libraries, OpenSSH, package signing keys, VPN and
// Wi-Fi profiles, Secure Boot trust anchors,
// Kerberos encryption types, browsers and the hardware identity. It reports facts only; the server classifies them.
//
// Every collector is best-effort: a missing file or tool yields no
// assets, never an error. No key material, secrets or user names are
// collected.
package cryptoinv

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Usage values of CryptoAsset.usage.
const (
	UsageKeyEstablishment = "key_establishment"
	UsageSignature        = "signature"
	UsagePolicy           = "policy"
	UsageLibrary          = "library"
	UsageProtocol         = "protocol"
	UsageSymmetric        = "symmetric"
)

// Category values of CryptoAsset.category.
const (
	CategoryTLS          = "tls"
	CategorySSH          = "ssh"
	CategoryCodeSigning  = "code_signing"
	CategorySystemPolicy = "system_policy"
	CategoryVPN          = "vpn"
	CategoryWifi         = "wifi"
	CategorySecureBoot   = "secure_boot"
	CategoryKerberos     = "kerberos"
	CategoryBrowser      = "browser"
)

// Collector reads the system. Root prefixes every file path (tests point
// it at a fixture tree); Run executes a command and returns its standard
// output.
type Collector struct {
	Root string
	Run  func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// New returns a Collector for the running system.
func New() *Collector {
	return &Collector{Run: runCommand}
}

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // G204: fixed argv built by this package
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	return cmd.Output()
}

func (c *Collector) path(p string) string {
	if c.Root == "" {
		return p
	}
	return filepath.Join(c.Root, p)
}

func (c *Collector) readFile(p string) ([]byte, error) {
	return os.ReadFile(c.path(p))
}

// maxUserFileSize bounds what is read of a file that a user controls.
const maxUserFileSize = 1 << 20

// readUserFile reads a file from a place that a user can write to. The
// agent reads as root: a link is not followed, and only a regular file is
// read, up to maxUserFileSize. A link to an endless device would otherwise
// use up the memory, and a pipe would block the collector for good.
func (c *Collector) readUserFile(p string) ([]byte, error) {
	f, err := os.OpenFile(c.path(p), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: a fixed name below a home directory from /etc/passwd
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	return io.ReadAll(io.LimitReader(f, maxUserFileSize))
}

func (c *Collector) glob(pattern string) []string {
	matches, _ := filepath.Glob(c.path(pattern))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if c.Root != "" {
			m = "/" + strings.TrimPrefix(strings.TrimPrefix(m, c.Root), "/")
		}
		out = append(out, m)
	}
	return out
}

func (c *Collector) run(ctx context.Context, name string, args ...string) string {
	if c.Run == nil {
		return ""
	}
	// Output is kept on a non-zero exit: rpm -q exits 1 when any of the
	// queried packages is missing but still lists the installed ones.
	out, _ := c.Run(ctx, name, args...)
	return string(out)
}

// Collect gathers the whole inventory.
func (c *Collector) Collect(ctx context.Context) *pb.CryptoInventory {
	var assets []*pb.CryptoAsset
	assets = append(assets, c.SystemPolicy(ctx)...)
	assets = append(assets, c.TLSLibraries(ctx)...)
	assets = append(assets, c.TrustStore(ctx)...)
	assets = append(assets, c.OpenSSH(ctx)...)
	assets = append(assets, c.UserSSHKeys(ctx)...)
	assets = append(assets, c.SigningKeys(ctx)...)
	assets = append(assets, c.Network(ctx)...)
	assets = append(assets, c.SecureBoot(ctx)...)
	assets = append(assets, c.Kerberos(ctx)...)
	assets = append(assets, c.Browsers(ctx)...)
	sortAssets(assets)
	return &pb.CryptoInventory{Assets: assets}
}

func sortAssets(assets []*pb.CryptoAsset) {
	key := func(a *pb.CryptoAsset) string {
		return strings.Join([]string{a.GetCategory(), a.GetComponent(), a.GetUsage(), a.GetSource(), a.GetAlgorithm(), a.GetParameter()}, "\x00")
	}
	sort.SliceStable(assets, func(i, j int) bool { return key(assets[i]) < key(assets[j]) })
}
