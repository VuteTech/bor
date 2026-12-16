// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package proxyproto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func v2(verCmd, family byte, body ...byte) string {
	return string(signatureV2) + string([]byte{verCmd, family, byte(len(body) >> 8), byte(len(body))}) + string(body)
}

var (
	body4 = []byte{192, 0, 2, 7, 198, 51, 100, 1, 0x30, 0x39, 0x01, 0xbb}
	body6 = append(append(netip.MustParseAddr("2001:db8::7").AsSlice(), netip.MustParseAddr("2001:db8::1").AsSlice()...), 0x30, 0x39, 0x01, 0xbb)
)

func TestReadHeader(t *testing.T) {
	for _, tc := range []struct {
		name, header string
		want         string // "" for no address
		err          string
	}{
		{"v1 TCP4", "PROXY TCP4 192.0.2.7 198.51.100.1 12345 443\r\n", "192.0.2.7:12345", ""},
		{"v1 TCP6", "PROXY TCP6 2001:db8::7 2001:db8::1 12345 443\r\n", "[2001:db8::7]:12345", ""},
		{"v1 unknown", "PROXY UNKNOWN\r\n", "", ""},
		{"v1 unknown with addresses", "PROXY UNKNOWN ff::1 ff::2 1 2\r\n", "", ""},
		{"v1 wrong family", "PROXY TCP4 2001:db8::7 2001:db8::1 12345 443\r\n", "", "malformed"},
		{"v1 bad port", "PROXY TCP4 192.0.2.7 198.51.100.1 99999 443\r\n", "", "malformed"},
		{"v1 missing fields", "PROXY TCP4 192.0.2.7\r\n", "", "malformed"},
		{"v1 endless", "PROXY TCP4 " + strings.Repeat("1", 200), "", "too long"},
		{"v1 cut off", "PROXY TCP4 192.0.2.7", "", "incomplete"},
		{"v2 TCP4", v2(0x21, 0x11, body4...), "192.0.2.7:12345", ""},
		{"v2 TCP6", v2(0x21, 0x21, body6...), "[2001:db8::7]:12345", ""},
		{"v2 with extensions", v2(0x21, 0x11, append(bytes.Clone(body4), 0x04, 0, 1, 0)...), "192.0.2.7:12345", ""},
		{"v2 local", v2(0x20, 0), "", ""},
		{"v2 unix socket", v2(0x21, 0x31, make([]byte, 216)...), "", ""},
		{"v2 too short", v2(0x21, 0x21, body4...), "", "too short"},
		{"v2 other version", v2(0x31, 0x11, body4...), "", "unknown version"},
		{"v2 cut off", v2(0x21, 0x11, body4...)[:20], "", "incomplete"},
		{"TLS", "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\x00\x00", "", "does not begin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const rest = "\x16what follows"
			r := strings.NewReader(tc.header)
			in := io.Reader(r)
			if tc.err == "" {
				in = io.MultiReader(r, strings.NewReader(rest))
			}
			got, err := readHeader(in)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("error %v, want one with %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.IsValid() != (tc.want != "") || (tc.want != "" && got.String() != tc.want) {
				t.Errorf("client %v, want %q", got, tc.want)
			}
			if left, _ := io.ReadAll(in); string(left) != rest {
				t.Errorf("left %q of the connection, want %q", left, rest)
			}
		})
	}
}

func FuzzReadHeader(f *testing.F) {
	f.Add([]byte("PROXY TCP4 192.0.2.7 198.51.100.1 12345 443\r\n"))
	f.Add([]byte("PROXY \r\n\r\n\r\n"))
	f.Add([]byte(v2(0x21, 0x11, body4...)))
	f.Fuzz(func(_ *testing.T, data []byte) { _, _ = readHeader(bytes.NewReader(data)) })
}

func listen(t *testing.T, balancers string, timeout time.Duration) (ln *Listener, logged chan string) {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln = newListener(inner, []netip.Prefix{netip.MustParsePrefix(balancers)})
	ln.timeout = timeout
	logged = make(chan string, 10)
	ln.logPrintf = func(format string, args ...any) { logged <- fmt.Sprintf(format, args...) }
	go ln.run()
	t.Cleanup(func() { _ = ln.Close() })
	return ln, logged
}

func dial(t *testing.T, ln net.Listener, send string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := io.WriteString(c, send); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestListenerTakesTheClientAddress(t *testing.T) {
	ln, _ := listen(t, "127.0.0.0/8", time.Minute)
	// A connection that sends nothing does not hold up the next one.
	dial(t, ln, "")
	dial(t, ln, "PROXY TCP4 192.0.2.7 198.51.100.1 12345 443\r\nhello")
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if got := conn.RemoteAddr().String(); got != "192.0.2.7:12345" {
		t.Errorf("client %s", got)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
		t.Errorf("read %q, %v", buf, err)
	}
}

func TestListenerBelievesNobodyElse(t *testing.T) {
	ln, _ := listen(t, "192.0.2.0/24", time.Minute)
	const header = "PROXY TCP4 192.0.2.7 198.51.100.1 12345 443\r\n"
	client := dial(t, ln, header)
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if conn.RemoteAddr().String() != client.LocalAddr().String() {
		t.Errorf("client %s, want %s", conn.RemoteAddr(), client.LocalAddr())
	}
	// It is left to the server, which takes it for a broken TLS handshake.
	buf := make([]byte, len(header))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != header {
		t.Errorf("read %q, %v", buf, err)
	}
}

func TestListenerClosesConnectionsWithoutHeader(t *testing.T) {
	ln, logged := listen(t, "127.0.0.1/32", 100*time.Millisecond)
	for _, send := range []string{"", "\x16\x03\x01 a TLS client hello"} {
		c := dial(t, ln, send)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var timeout net.Error
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Errorf("after %q the connection stays open: %v", send, err)
		}
	}
	if got := <-logged; !strings.Contains(got, "closed a connection from 127.0.0.1") {
		t.Errorf("log: %s", got)
	}
	if len(logged) != 0 {
		t.Errorf("logged again: %s", <-logged)
	}
}

func TestListenerClose(t *testing.T) {
	ln, _ := listen(t, "127.0.0.1/32", time.Minute)
	done := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		done <- err
	}()
	_ = ln.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept after Close: %v", err)
	}
}
