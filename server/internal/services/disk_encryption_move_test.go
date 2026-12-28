// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/escrow"
	"github.com/VuteTech/Bor/server/pkg/ext"
)

const (
	testRecoveryKey = "cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv"
	testVolumeUUID  = "11111111-2222-4333-8444-555555555555"
	testEscrowID    = "aaaaaaaa-2222-4333-8444-555555555555"
	newerEscrowID   = "bbbbbbbb-2222-4333-8444-555555555555"
	movingNodeID    = "cccccccc-2222-4333-8444-555555555555"
)

// newTestDatabase creates an empty database of its own next to the one
// BOR_TEST_DATABASE_URL names, because tests of other packages empty that
// one.
func newTestDatabase(t *testing.T, name string) *database.DB {
	t.Helper()
	raw := os.Getenv("BOR_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("BOR_TEST_DATABASE_URL is not set")
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close() }()
	for _, query := range []string{`DROP DATABASE IF EXISTS ` + name, `CREATE DATABASE ` + name} {
		if _, err = admin.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	u.Path = "/" + name
	conn, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	db, err := database.Wrap(conn)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	return db
}

// volumeServer is one server with a key-encryption key of its own.
type volumeServer struct {
	*DiskEncryptionService
	db *database.DB
}

func newVolumeServer(t *testing.T, name string) *volumeServer {
	t.Helper()
	file := filepath.Join(t.TempDir(), "kek")
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(name[len(name)-1:], 32)))
	if err := os.WriteFile(file, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper, err := escrow.NewFileWrapper(escrow.FileKEKConfig{Path: file, ID: name})
	if err != nil {
		t.Fatal(err)
	}
	db := newTestDatabase(t, name)
	if _, err := db.Exec(`INSERT INTO nodes (id, name) VALUES ($1, 'pc')`, movingNodeID); err != nil {
		t.Fatal(err)
	}
	return &volumeServer{db: db, DiskEncryptionService: NewDiskEncryptionService(database.NewLuksRepository(db),
		NewNodeService(database.NewNodeRepository(db)), nil, escrow.NewService(wrapper), nil, DiskEncryptionConfig{})}
}

func (s *volumeServer) keys(t *testing.T) string {
	t.Helper()
	var out string
	if err := s.db.QueryRow(`SELECT COALESCE(string_agg(left(k.id::text, 2) || ' ' || k.status, ',' ORDER BY k.id), '') ||
		' rotate=' || COALESCE(bool_or(v.rotation_requested_at IS NOT NULL)::text, '-')
		FROM luks_recovery_keys k JOIN luks_volumes v ON v.id = k.volume_id`).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func testVolume() ext.MovedVolume {
	return ext.MovedVolume{LuksUUID: testVolumeUUID, MappingName: "root", Mountpoints: []string{"/"}, IsSystem: true, LuksVersion: 2,
		Cipher: "aes-xts-plain64", VolumeKeyBits: 512, EscrowID: testEscrowID, RecoveryKey: []byte(testRecoveryKey), Keyslot: 3, KeyslotFingerprint: "fp"}
}

func TestMoveVolumes(t *testing.T) {
	ctx := context.Background()
	from, to := newVolumeServer(t, "bor_test_volumes_a"), newVolumeServer(t, "bor_test_volumes_b")
	since := time.Now().Add(-time.Hour)
	if err := from.ImportVolumes(ctx, movingNodeID, "elsewhere", since, []ext.MovedVolume{testVolume()}); err != nil {
		t.Fatal(err)
	}
	volumes, err := from.ExportVolumes(ctx, movingNodeID, "Sofia")
	if err != nil || len(volumes) != 1 {
		t.Fatalf("exported %+v, %v", volumes, err)
	}
	if v := volumes[0]; string(v.RecoveryKey) != testRecoveryKey || v.EscrowID != testEscrowID || v.Keyslot != 3 || v.KeyslotFingerprint != "fp" || v.MappingName != "root" {
		t.Errorf("exported %+v", v)
	}

	for range 2 { // the second time changes nothing
		if err = to.ImportVolumes(ctx, movingNodeID, "Berlin", since, volumes); err != nil {
			t.Fatal(err)
		}
		if got := to.keys(t); got != "aa active rotate=true" {
			t.Errorf("at the new server: %s", got)
		}
	}
	again, err := to.ExportVolumes(ctx, movingNodeID, "Berlin")
	if err != nil || len(again) != 1 || string(again[0].RecoveryKey) != testRecoveryKey {
		t.Fatalf("the new server opens %+v, %v", again, err)
	}

	// The agent replaced the key there, and the node comes back with it.
	again[0].EscrowID = newerEscrowID
	if err := from.ImportVolumes(ctx, movingNodeID, "Sofia", time.Now(), again); err != nil {
		t.Fatal(err)
	}
	if got := from.keys(t); got != "aa superseded,bb active rotate=true" {
		t.Errorf("after the node came back: %s", got)
	}
	// A key that was escrowed here since the move began is newer.
	if err := from.ImportVolumes(ctx, movingNodeID, "Sofia", since, volumes); err != nil {
		t.Fatal(err)
	}
	if got := from.keys(t); got != "aa superseded,bb active rotate=true" {
		t.Errorf("an older key replaced a newer one: %s", got)
	}
}

func TestImportVolumesRefuses(t *testing.T) {
	s := NewDiskEncryptionService(nil, nil, nil, escrow.NewService(nil), nil, DiskEncryptionConfig{})
	if err := s.ImportVolumes(context.Background(), movingNodeID, "", time.Now(), nil); !errors.Is(err, ext.ErrNoEscrow) {
		t.Errorf("without a key-encryption key: %v", err)
	}
	for name, change := range map[string]func(*ext.MovedVolume){
		"":             func(*ext.MovedVolume) {},
		"LUKS UUID":    func(v *ext.MovedVolume) { v.LuksUUID = "x" },
		"escrow ID":    func(v *ext.MovedVolume) { v.EscrowID = "x" },
		"recovery key": func(v *ext.MovedVolume) { v.RecoveryKey = []byte("password") },
		"version":      func(v *ext.MovedVolume) { v.LuksVersion = 3 },
		"keyslot":      func(v *ext.MovedVolume) { v.Keyslot = 32 },
	} {
		v := testVolume()
		change(&v)
		if err := validateMovedVolume(&v); (err == nil) != (name == "") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
