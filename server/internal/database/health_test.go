// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"net"
	"testing"
	"time"
)

// A database host that hangs accepts connections and never answers.
func TestHealthCheckGivesUpOnSilentDatabase(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		var open []net.Conn
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				break
			}
			open = append(open, conn)
		}
		for _, conn := range open {
			_ = conn.Close()
		}
	}()

	port := listener.Addr().(*net.TCPAddr).Port
	db := &DB{dsn: buildDSN(&Config{Host: "127.0.0.1", Port: port, User: "bor", Password: "x", Database: "bor", SSLMode: "disable"})}
	check, err := db.NewHealthCheck()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = check.Close() }()

	done := make(chan error, 1)
	go func() { done <- check.Check(context.Background()) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a database that never answers passed the check")
		}
	case <-time.After(2*healthTimeout + time.Second):
		t.Fatal("the check hangs")
	}
}
