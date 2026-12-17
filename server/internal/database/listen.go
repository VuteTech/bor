// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/lib/pq"
)

// Listen calls receive for every notification on channel, in order, until
// ctx ends.
// connected is called whenever the connection is established again:
// notifications sent while it was down are lost. Listen returns once the
// first connection listens.
func (db *DB) Listen(ctx context.Context, channel string, receive func(payload string), connected func()) error {
	listener := pq.NewListener(db.dsn, time.Second, 15*time.Second, func(_ pq.ListenerEventType, err error) {
		if err != nil {
			log.Printf("database: notification connection: %v", err)
		}
	})
	if err := listener.Listen(channel); err != nil {
		_ = listener.Close()
		return fmt.Errorf("database: listen: %w", err)
	}
	go func() {
		defer func() { _ = listener.Close() }()
		// A dead TCP connection is noticed by the ping, not by waiting.
		ping := time.NewTicker(30 * time.Second)
		defer ping.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ping.C:
				go func() { _ = listener.Ping() }()
			case n, ok := <-listener.Notify:
				switch {
				case !ok:
					return
				case n == nil:
					connected()
				default:
					receive(n.Extra)
				}
			}
		}
	}()
	return nil
}
