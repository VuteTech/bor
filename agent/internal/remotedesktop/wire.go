// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remotedesktop

import (
	"encoding/binary"
	"fmt"
	"io"

	"google.golang.org/protobuf/proto"
)

// MaxFrameBytes is the most one message between the helper, the agent
// and the server may take.
const MaxFrameBytes = 1 << 20

// maxWireBytes leaves room for the envelope around a full picture frame.
const maxWireBytes = MaxFrameBytes + 64<<10

// WriteMessage writes m with its length in front. The agent and its
// helper talk in these over a socket pair.
func WriteMessage(w io.Writer, m proto.Message) error {
	body, err := proto.Marshal(m)
	if err != nil {
		return fmt.Errorf("remote desktop: encode message: %w", err)
	}
	if len(body) > maxWireBytes {
		return fmt.Errorf("remote desktop: message of %d bytes is over the limit", len(body))
	}
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body))) //nolint:gosec // bounded above
	copy(buf[4:], body)
	if _, err = w.Write(buf); err != nil {
		return fmt.Errorf("remote desktop: write message: %w", err)
	}
	return nil
}

// ReadMessage reads one message written by WriteMessage into m. A
// length over the limit is an error: the other side is not trusted with
// this process's memory.
func ReadMessage(r io.Reader, m proto.Message) error {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n > maxWireBytes {
		return fmt.Errorf("remote desktop: message of %d bytes is over the limit", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return fmt.Errorf("remote desktop: read message: %w", err)
	}
	if err := proto.Unmarshal(body, m); err != nil {
		return fmt.Errorf("remote desktop: decode message: %w", err)
	}
	return nil
}
