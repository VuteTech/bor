// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// siteFile is the state file of an agent that its server moved to another
// one. It goes before the server section of the configuration file.
const siteFile = "server.json"

// Site is the server a moved agent belongs to.
type Site struct {
	Address        string `json:"address"`
	EnrollmentPort int    `json:"enrollment_port"`
	PolicyPort     int    `json:"policy_port"`
	// CredentialsDir is the directory in the data directory with the
	// certificate and key for this server.
	CredentialsDir string `json:"credentials_dir"`
	// MoveID is the move that led here, and Confirmed whether the server
	// knows that the agent stays.
	MoveID    string    `json:"move_id"`
	Confirmed bool      `json:"confirmed"`
	MovedAt   time.Time `json:"moved_at"`
}

var credentialsDirName = regexp.MustCompile(`^site-[A-Za-z0-9-]{1,64}$`)

// CredentialsDirFor names the directory with the credentials of a move.
// It returns "" for an ID that cannot be part of a file name.
func CredentialsDirFor(moveID string) string {
	if name := "site-" + moveID; credentialsDirName.MatchString(name) {
		return name
	}
	return ""
}

// LoadSite reads the state file in dataDir. It returns nil when the agent
// was never moved.
func LoadSite(dataDir string) (*Site, error) {
	data, err := os.ReadFile(filepath.Join(dataDir, siteFile)) //nolint:gosec // G304: in the agent's data directory
	// Somebody who may not read the data directory cannot use the
	// credentials in it either.
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", siteFile, err)
	}
	s := &Site{}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("failed to parse %s in %s: %w", siteFile, dataDir, err)
	}
	if s.Address == "" || s.EnrollmentPort <= 0 || s.PolicyPort <= 0 || !credentialsDirName.MatchString(s.CredentialsDir) {
		return nil, fmt.Errorf("%s in %s is incomplete", siteFile, dataDir)
	}
	return s, nil
}

// Save writes the state file in one step, so that the agent belongs to
// either server at any time.
func (s *Site) Save(dataDir string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dataDir, siteFile+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err = tmp.Write(append(data, '\n')); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(dataDir, siteFile))
	}
	if err != nil {
		return fmt.Errorf("failed to write %s: %w", siteFile, err)
	}
	return nil
}

// RemoveSite deletes the state file and the credentials it names, so that
// the configuration file counts again.
func RemoveSite(dataDir string) error {
	s, err := LoadSite(dataDir)
	if err != nil {
		// A broken file must not keep the agent from enrolling again.
		return os.Remove(filepath.Join(dataDir, siteFile))
	}
	if s == nil {
		return nil
	}
	if err := os.Remove(filepath.Join(dataDir, siteFile)); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(dataDir, s.CredentialsDir))
}

// applySite makes the server a moved agent belongs to the one in cfg.
func applySite(cfg *Config) error {
	s, err := LoadSite(cfg.Enrollment.DataDir)
	if err != nil || s == nil {
		return err
	}
	cfg.Server.Address, cfg.Server.EnrollmentPort, cfg.Server.PolicyPort = s.Address, s.EnrollmentPort, s.PolicyPort
	// The server was verified when the agent moved.
	cfg.Server.InsecureSkipVerify = false
	cfg.Site = s
	return nil
}

// CredentialsDir is where the certificate and key for the server are.
func (c *Config) CredentialsDir() string {
	if c.Site != nil {
		return filepath.Join(c.Enrollment.DataDir, c.Site.CredentialsDir)
	}
	return c.Enrollment.DataDir
}
