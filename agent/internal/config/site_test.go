// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSiteGoesBeforeTheConfigurationFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := "server:\n  address: old.example\n  insecure_skip_verify: true\nagent:\n  client_id: pc\nenrollment:\n  data_dir: " + dir + "\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Address != "old.example" || cfg.CredentialsDir() != dir {
		t.Fatalf("before a move: %+v, %s", cfg.Server, cfg.CredentialsDir())
	}

	site := &Site{Address: "new.example", EnrollmentPort: 443, PolicyPort: 8444, CredentialsDir: CredentialsDirFor("0b1f-2"), MoveID: "0b1f-2"}
	if err = site.Save(dir); err != nil {
		t.Fatal(err)
	}
	if cfg, err = Load(path); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.EnrollmentAddr() != "new.example:443" || cfg.Server.InsecureSkipVerify || cfg.CredentialsDir() != filepath.Join(dir, "site-0b1f-2") {
		t.Errorf("after a move: %+v, %s", cfg.Server, cfg.CredentialsDir())
	}

	if err = RemoveSite(dir); err != nil {
		t.Fatal(err)
	}
	if cfg, err = Load(path); err != nil || cfg.Server.Address != "old.example" {
		t.Errorf("after removing the state: %v, %+v", err, cfg)
	}
}

func TestSiteFileIsChecked(t *testing.T) {
	for name, content := range map[string]string{
		"no address":       `{"enrollment_port":1,"policy_port":2,"credentials_dir":"site-a"}`,
		"path in the name": `{"address":"x","enrollment_port":1,"policy_port":2,"credentials_dir":"site-a/../.."}`,
		"not JSON":         `address: x`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, siteFile), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := LoadSite(dir); err == nil {
			t.Errorf("%s: accepted as %+v", name, s)
		}
	}
	if CredentialsDirFor("../x") != "" || CredentialsDirFor("") != "" {
		t.Error("a move ID that is no file name was accepted")
	}
}
