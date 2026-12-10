// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remotedesktop

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const (
	defaultFPS     = 15
	maxFPS         = 30
	defaultQuality = 70
	defaultMaxSide = 1920
	// sendWindow is how many picture frames may be on their way before
	// the helper waits for the receiver.
	sendWindow = 2
	// settleTime is how long the screen has to be still before the
	// changed areas are sent again at a high quality.
	settleTime = 400 * time.Millisecond
	// firstFrameWait is how long the helper waits for the desktop's first
	// frame before it reports the announced size.
	firstFrameWait = 5 * time.Second
)

// Refusal codes the helper and the agent report.
const (
	RefusedDeclined    = "user_declined"
	RefusedUnavailable = "unavailable"
	RefusedStartFailed = "start_failed"
)

// frameStore holds the newest frame of the screen, already scaled.
type frameStore struct {
	mu      sync.Mutex
	buf     []byte
	w, h    int
	bgr     bool
	fresh   bool
	maxSide int
	factor  int
	arrived chan struct{}
	once    sync.Once
}

// put is the FrameSink of the capture.
func (s *frameStore) put(pixels []byte, stride, w, h int, bgr bool) {
	s.mu.Lock()
	s.factor = ShrinkFactor(w, h, s.maxSide)
	s.buf, s.w, s.h = Shrink(s.buf, pixels, stride, w, h, s.factor)
	s.bgr, s.fresh = bgr, true
	s.mu.Unlock()
	s.once.Do(func() { close(s.arrived) })
}

// take hands out the newest frame if there is one since the last call,
// in exchange for a buffer to reuse.
func (s *frameStore) take(spare []byte) (frame []byte, w, h int, bgr, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.fresh {
		return spare, 0, 0, false, false
	}
	frame, w, h, bgr = s.buf, s.w, s.h, s.bgr
	s.buf, s.fresh = spare[:0], false
	return frame, w, h, bgr, true
}

// scale is how many pixels of the screen one pixel of the picture is.
func (s *frameStore) scale() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return max(s.factor, 1)
}

func (s *frameStore) size() (w, h int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w, s.h
}

type liveCast struct {
	cast  *Cast
	store *frameStore
}

type helper struct {
	conn    io.ReadWriter
	writeMu sync.Mutex
	acked   atomic.Uint64
	sent    uint64
}

func (h *helper) write(frame *pb.RemoteDesktopAgentFrame) error {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	return WriteMessage(h.conn, frame)
}

func (h *helper) refuse(code, message string) error {
	return h.write(&pb.RemoteDesktopAgentFrame{Frame: &pb.RemoteDesktopAgentFrame_Refused{
		Refused: &pb.RemoteDesktopRefused{Code: code, Message: message},
	}})
}

func (h *helper) exit(reason, message string) error {
	return h.write(&pb.RemoteDesktopAgentFrame{Frame: &pb.RemoteDesktopAgentFrame_Exit{
		Exit: &pb.RemoteDesktopExit{Reason: reason, Message: message},
	}})
}

// sendUpdate sends rects as one update, in as many frames as the size
// limit asks for.
func (h *helper) sendUpdate(rects []Rect, w, hgt int) error {
	var batch []*pb.RemoteDesktopRect
	size := 0
	flush := func(complete bool) error {
		h.sent++
		err := h.write(&pb.RemoteDesktopAgentFrame{Frame: &pb.RemoteDesktopAgentFrame_Picture{
			Picture: &pb.RemoteDesktopFrame{
				Sequence: h.sent, Width: uint32(w), Height: uint32(hgt), Rects: batch, Complete: complete, //nolint:gosec // screen sizes
			},
		}})
		batch, size = nil, 0
		return err
	}
	for _, r := range rects {
		if size > 0 && size+len(r.JPEG) > MaxFrameBytes-4096 {
			if err := flush(false); err != nil {
				return err
			}
		}
		batch = append(batch, &pb.RemoteDesktopRect{
			X: uint32(r.X), Y: uint32(r.Y), Width: uint32(r.W), Height: uint32(r.H), Jpeg: r.JPEG, //nolint:gosec // screen coordinates
		})
		size += len(r.JPEG) + 32
	}
	return flush(true)
}

// RunHelper is the helper process: it runs as the desktop user, with
// conn as its only link to the agent. It reads the start command, asks
// the desktop for the screen, and sends what changes until the agent
// closes the link, the desktop ends the cast or the capture fails. The
// outcome travels to the agent as a refused or exit frame; the returned
// error is for the helper's own log.
func RunHelper(conn io.ReadWriter) error {
	h := &helper{conn: conn}
	start := &pb.RemoteDesktopStart{}
	if err := ReadMessage(conn, start); err != nil {
		return err
	}
	fps := int(start.GetMaxFps())
	if fps <= 0 {
		fps = defaultFPS
	}
	fps = min(fps, maxFPS)
	quality := int(start.GetQuality())
	if quality < 10 || quality > 95 {
		quality = defaultQuality
	}
	maxSide := int(start.GetMaxSide())
	if maxSide <= 0 {
		maxSide = defaultMaxSide
	}

	// The agent closing the link, or asking to close, ends everything.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	closed := make(chan string, 1)
	// The cast and the picture's scale, once there are any: input that
	// arrives earlier has nothing to act on.
	var live atomic.Pointer[liveCast]
	go func() {
		defer cancel()
		for {
			in := &pb.RemoteDesktopServerFrame{}
			if err := ReadMessage(conn, in); err != nil {
				closed <- ""
				return
			}
			switch f := in.GetFrame().(type) {
			case *pb.RemoteDesktopServerFrame_Ack:
				if seq := f.Ack.GetSequence(); seq > h.acked.Load() {
					h.acked.Store(seq)
				}
			case *pb.RemoteDesktopServerFrame_Input:
				if l := live.Load(); l != nil {
					l.cast.Input(f.Input, l.store.scale())
				}
			case *pb.RemoteDesktopServerFrame_Close:
				closed <- f.Close.GetReason()
				return
			}
		}
	}()

	if err := PipeWireAvailable(); err != nil {
		_ = h.refuse(RefusedUnavailable, "the PipeWire library is not installed")
		return err
	}
	askCtx, askDone := context.WithTimeout(ctx, portalTimeout)
	cast, err := OpenCast(askCtx, start.GetControl())
	askDone()
	if err != nil {
		switch {
		case errors.Is(err, ErrDeclined):
			_ = h.refuse(RefusedDeclined, "the user did not share the screen")
		case ctx.Err() != nil:
			// The agent went away; nobody is listening.
		case errors.Is(err, context.DeadlineExceeded):
			_ = h.refuse(RefusedDeclined, "the user did not answer the desktop's question in time")
		default:
			_ = h.refuse(RefusedStartFailed, err.Error())
		}
		return err
	}
	defer cast.Close()

	store := &frameStore{maxSide: maxSide, arrived: make(chan struct{})}
	if cast.Control {
		live.Store(&liveCast{cast: cast, store: store})
		// Before the cast closes, so that no key stays down.
		defer live.Store(nil)
	}
	captureErr := make(chan error, 1)
	go func() { captureErr <- Capture(int(cast.Remote.Fd()), cast.Node, uint32(fps), store.put) }() //nolint:gosec // a file descriptor

	select {
	case <-store.arrived:
	case <-time.After(firstFrameWait):
	case err = <-captureErr:
		_ = h.refuse(RefusedStartFailed, err.Error())
		return err
	case <-closed:
		return nil
	}
	w, hgt := store.size()
	if w == 0 {
		factor := ShrinkFactor(cast.Width, cast.Height, maxSide)
		w, hgt = cast.Width/factor, cast.Height/factor
	}
	if werr := h.write(&pb.RemoteDesktopAgentFrame{Frame: &pb.RemoteDesktopAgentFrame_Started{
		Started: &pb.RemoteDesktopStarted{Width: uint32(w), Height: uint32(hgt), Consent: start.GetConsent(), Desktop: cast.Desktop, Control: cast.Control}, //nolint:gosec // screen sizes
	}}); werr != nil {
		return werr
	}

	var (
		enc        Encoder
		spare      []byte
		lastChange = time.Now()
		bgr        bool
	)
	tick := time.NewTicker(time.Second / time.Duration(fps))
	defer tick.Stop()
	for {
		select {
		case <-closed:
			return nil
		case <-cast.Closed:
			return h.exit("desktop_ended", "the desktop ended the screen cast")
		case err = <-captureErr:
			_ = h.exit("error", err.Error())
			return err
		case <-tick.C:
		}
		if h.sent-h.acked.Load() >= sendWindow {
			continue
		}
		var rects []Rect
		frame, fw, fh, fbgr, fresh := store.take(spare)
		switch {
		case fresh:
			bgr, w, hgt = fbgr, fw, fh
			rects = enc.Encode(frame, fw, fh, fbgr, quality)
			spare = frame
			if len(rects) > 0 {
				lastChange = time.Now()
			}
		case enc.Pending() && time.Since(lastChange) >= settleTime:
			rects = enc.Refine(bgr)
		}
		if len(rects) == 0 {
			continue
		}
		if serr := h.sendUpdate(rects, w, hgt); serr != nil {
			return serr
		}
	}
}
