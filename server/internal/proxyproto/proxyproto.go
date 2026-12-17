// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package proxyproto reads the PROXY protocol (versions 1 and 2), with
// which a TCP load balancer tells the address of the client. The header
// is sent once, before anything of the connection itself, so TLS, HTTP/2
// and gRPC do not notice it.
package proxyproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// headerTimeout is how long a balancer may take to send the header.
	headerTimeout = 5 * time.Second
	// maxV1Line is the longest header of version 1, line end included.
	maxV1Line = 107
	// logInterval keeps a balancer that sends no header from filling the
	// log.
	logInterval = time.Minute
)

var (
	signatureV1 = []byte("PROXY ")
	signatureV2 = []byte("\r\n\r\n\x00\r\nQUIT\n")
)

// Listener accepts connections and takes the client address from the
// header of those that come from a balancer.
type Listener struct {
	net.Listener
	balancers []netip.Prefix
	timeout   time.Duration

	accepted  chan accepted
	done      chan struct{}
	closeOnce sync.Once

	mu        sync.Mutex
	lastLog   time.Time
	unlogged  int
	logPrintf func(format string, args ...any)
}

type accepted struct {
	conn net.Conn
	err  error
}

// NewListener wraps inner. A connection from one of balancers must begin
// with a header and is closed without a valid one. Any other connection is
// left alone: a header it sends is not believed. Without balancers it
// returns inner.
func NewListener(inner net.Listener, balancers []netip.Prefix) net.Listener {
	if len(balancers) == 0 {
		return inner
	}
	l := newListener(inner, balancers)
	go l.run()
	return l
}

func newListener(inner net.Listener, balancers []netip.Prefix) *Listener {
	return &Listener{
		Listener: inner, balancers: balancers, timeout: headerTimeout,
		accepted: make(chan accepted), done: make(chan struct{}), logPrintf: log.Printf,
	}
}

// Accept implements net.Listener.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case a := <-l.accepted:
		return a.conn, a.err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close implements net.Listener.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

// run accepts connections. Headers are read aside, so a balancer that
// sends none does not hold up the others.
func (l *Listener) run() {
	for {
		conn, err := l.Listener.Accept()
		switch {
		case errors.Is(err, net.ErrClosed):
			_ = l.Close()
			return
		case err != nil:
			// The server decides whether and when to go on.
			l.deliver(nil, err)
		case l.fromBalancer(conn):
			go l.readHeader(conn)
		default:
			l.deliver(conn, nil)
		}
	}
}

func (l *Listener) deliver(conn net.Conn, err error) {
	select {
	case l.accepted <- accepted{conn, err}:
	case <-l.done:
		if conn != nil {
			_ = conn.Close()
		}
	}
}

func (l *Listener) fromBalancer(conn net.Conn) bool {
	peer, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return false
	}
	addr := peer.Addr().Unmap().WithZone("")
	for _, p := range l.balancers {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (l *Listener) readHeader(conn net.Conn) {
	err := conn.SetReadDeadline(time.Now().Add(l.timeout))
	var client netip.AddrPort
	if err == nil {
		client, err = readHeader(conn)
	}
	if err == nil {
		err = conn.SetReadDeadline(time.Time{})
	}
	if err != nil {
		_ = conn.Close()
		// A plain connection check closes without sending anything.
		if !errors.Is(err, io.EOF) {
			l.refused(conn.RemoteAddr(), err)
		}
		return
	}
	if client.IsValid() {
		conn = &clientConn{Conn: conn, client: net.TCPAddrFromAddrPort(client)}
	}
	l.deliver(conn, nil)
}

func (l *Listener) refused(from net.Addr, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.lastLog) < logInterval {
		l.unlogged++
		return
	}
	more := ""
	if l.unlogged > 0 {
		more = fmt.Sprintf(" (and %d more)", l.unlogged)
	}
	l.lastLog, l.unlogged = time.Now(), 0
	l.logPrintf("PROXY protocol: closed a connection from %s%s: %v", from, more, err)
}

// clientConn is a connection whose other end is the client, not the
// balancer.
type clientConn struct {
	net.Conn
	client net.Addr
}

func (c *clientConn) RemoteAddr() net.Addr { return c.client }

// readHeader reads exactly the header from r. The address is not valid when
// the header names none: the balancer speaks for itself, for example to
// check the server.
func readHeader(r io.Reader) (netip.AddrPort, error) {
	// No header of either version is shorter.
	start := make([]byte, len(signatureV2))
	if _, err := io.ReadFull(r, start); err != nil {
		if errors.Is(err, io.EOF) {
			return netip.AddrPort{}, err
		}
		return netip.AddrPort{}, fmt.Errorf("no header: %w", err)
	}
	switch {
	case bytes.Equal(start, signatureV2):
		return readV2(r)
	case bytes.HasPrefix(start, signatureV1):
		return readV1(r, start)
	}
	return netip.AddrPort{}, errors.New("it does not begin with a PROXY protocol header")
}

func readV1(r io.Reader, line []byte) (netip.AddrPort, error) {
	// Byte by byte: what follows the line belongs to the connection.
	next := make([]byte, 1)
	for !bytes.HasSuffix(line, []byte("\r\n")) {
		if len(line) >= maxV1Line {
			return netip.AddrPort{}, errors.New("the version 1 header is too long")
		}
		if _, err := io.ReadFull(r, next); err != nil {
			return netip.AddrPort{}, fmt.Errorf("incomplete version 1 header: %w", noEOF(err))
		}
		line = append(line, next[0])
	}
	fields := strings.Split(strings.TrimSuffix(string(line), "\r\n"), " ")
	if fields[1] == "UNKNOWN" {
		return netip.AddrPort{}, nil
	}
	malformed := errors.New("malformed version 1 header")
	if len(fields) != 6 || (fields[1] != "TCP4" && fields[1] != "TCP6") {
		return netip.AddrPort{}, malformed
	}
	addr, err := netip.ParseAddr(fields[2])
	if err != nil || addr.Zone() != "" || addr.Is4() != (fields[1] == "TCP4") {
		return netip.AddrPort{}, malformed
	}
	port, err := strconv.ParseUint(fields[4], 10, 16)
	if err != nil {
		return netip.AddrPort{}, malformed
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
}

func readV2(r io.Reader) (netip.AddrPort, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return netip.AddrPort{}, fmt.Errorf("incomplete version 2 header: %w", noEOF(err))
	}
	// The addresses, then extensions that are of no interest here.
	body := make([]byte, binary.BigEndian.Uint16(head[2:]))
	if _, err := io.ReadFull(r, body); err != nil {
		return netip.AddrPort{}, fmt.Errorf("incomplete version 2 header: %w", noEOF(err))
	}
	const local, proxied = 0x20, 0x21
	switch head[0] {
	case local:
		return netip.AddrPort{}, nil
	case proxied:
	default:
		return netip.AddrPort{}, fmt.Errorf("unknown version or command %#x", head[0])
	}
	// Source address, destination address, source port, destination port.
	const tcp4, tcp6 = 0x11, 0x21
	var size int
	switch head[1] {
	case tcp4:
		size = 4
	case tcp6:
		size = 16
	default:
		return netip.AddrPort{}, nil
	}
	if len(body) < 2*size+4 {
		return netip.AddrPort{}, errors.New("the version 2 header is too short for its addresses")
	}
	addr, _ := netip.AddrFromSlice(body[:size])
	return netip.AddrPortFrom(addr.Unmap(), binary.BigEndian.Uint16(body[2*size:])), nil
}

// noEOF makes the end of the connection inside a header an error like any
// other.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
