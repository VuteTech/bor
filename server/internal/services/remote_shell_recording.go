// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sync"
	"time"
	"unicode/utf8"
)

// remoteShellRecordingLimit bounds one recording. A session that prints
// more keeps running; its recording ends with a note that it was cut.
const remoteShellRecordingLimit = 16 << 20

// RecordingSealer encrypts recordings at rest with the server's
// key-encryption key (escrow.Service).
type RecordingSealer interface {
	Configured() bool
	Seal(plaintext []byte, volumeID, luksUUID, escrowID string) (wrappedDEK, ciphertext []byte, kekID string, err error)
	Open(wrappedDEK, ciphertext []byte, kekID, volumeID, luksUUID, escrowID string) ([]byte, error)
}

// recordingScope separates recordings from everything else the
// key-encryption key protects; the session id completes the binding of
// a ciphertext to its row.
const recordingScope = "remote-shell-recording"

// shellRecorder collects the terminal output of one session in the
// asciicast v2 format: a header line, then one line per event with the
// seconds since the start. Only output and resizes are kept; what the
// operator types is not, so a password typed at a prompt that does not
// echo never reaches the recording.
type shellRecorder struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	started   time.Time
	events    int
	truncated bool
	// carry holds the bytes of a character that was split between two
	// chunks of output.
	carry []byte
	limit int
}

func newShellRecorder(title string, cols, rows uint32, now time.Time) *shellRecorder {
	r := &shellRecorder{started: now, limit: remoteShellRecordingLimit}
	header, _ := json.Marshal(map[string]any{
		"version": 2, "width": cols, "height": rows, "timestamp": now.Unix(), "title": title,
	})
	r.buf.Write(header)
	r.buf.WriteByte('\n')
	return r
}

// start sets the moment the shell began; events are timed from it.
func (r *shellRecorder) start(now time.Time) {
	r.mu.Lock()
	r.started = now
	r.mu.Unlock()
}

func (r *shellRecorder) event(now time.Time, kind, data string) {
	if r.truncated {
		return
	}
	elapsed := now.Sub(r.started).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	text, _ := json.Marshal(data)
	line := fmt.Sprintf("[%.6f, %q, %s]\n", elapsed, kind, text)
	if r.buf.Len()+len(line) > r.limit {
		r.truncated = true
		note, _ := json.Marshal("\r\n[the recording ends here: it reached its size limit]\r\n")
		fmt.Fprintf(&r.buf, "[%.6f, \"o\", %s]\n", elapsed, note)
		return
	}
	r.buf.WriteString(line)
	r.events++
}

// output records a chunk of terminal output.
func (r *shellRecorder) output(now time.Time, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.carry) > 0 {
		data = append(r.carry, data...)
		r.carry = nil
	}
	// Keep an incomplete character for the next chunk.
	for i := 1; i <= utf8.UTFMax-1 && i <= len(data); i++ {
		b := data[len(data)-i]
		if utf8.RuneStart(b) {
			if !utf8.FullRune(data[len(data)-i:]) {
				r.carry = append([]byte(nil), data[len(data)-i:]...)
				data = data[:len(data)-i]
			}
			break
		}
	}
	if len(data) > 0 {
		r.event(now, "o", string(data))
	}
}

// resize records a new terminal size.
func (r *shellRecorder) resize(now time.Time, cols, rows uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.event(now, "r", fmt.Sprintf("%dx%d", cols, rows))
}

// result returns the recording, whether it was cut off, and whether it
// holds anything beyond its header.
func (r *shellRecorder) result() (data []byte, truncated, hasEvents bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.buf.Bytes()...), r.truncated, r.events > 0
}
