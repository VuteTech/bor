// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remotedesktop

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/ebitengine/purego"
)

// The PipeWire client library is loaded at run time, so that the agent
// stays a static binary and a node without the library merely lacks the
// feature. Only the helper, which runs as the desktop user, loads it.

const pipewireLibrary = "libpipewire-0.3.so.0"

// SPA constants (spa/param/*.h, spa/utils/type.h).
const (
	spaTypeID        = 3
	spaTypeRectangle = 10
	spaTypeFraction  = 11
	spaTypeObject    = 15
	spaTypeChoice    = 19

	spaChoiceRange = 1
	spaChoiceEnum  = 3

	spaObjectFormat    = 0x40003
	spaParamEnumFormat = 3
	spaParamFormat     = 4

	spaFormatMediaType    = 1
	spaFormatMediaSubtype = 2
	spaFormatVideoFormat  = 0x20001
	spaFormatVideoSize    = 0x20003
	spaFormatVideoRate    = 0x20004
	spaFormatVideoMaxRate = 0x20005

	spaMediaTypeVideo   = 2
	spaMediaSubtypeRaw  = 1
	spaVideoFormatRGBx  = 7
	spaVideoFormatBGRx  = 8
	spaVideoFormatRGBA  = 11
	spaVideoFormatBGRA  = 12
	pwDirectionInput    = 0
	pwStreamAutoconnect = 1 << 0
	pwStreamMapBuffers  = 1 << 2
	pwStreamStateError  = -1
)

var pw struct {
	once sync.Once
	err  error

	init           func(argc, argv uintptr)
	mainLoopNew    func(props uintptr) uintptr
	mainLoopGet    func(loop uintptr) uintptr
	mainLoopRun    func(loop uintptr) int32
	mainLoopQuit   func(loop uintptr) int32
	contextNew     func(loop, props uintptr, userData uint64) uintptr
	contextConnect func(ctx uintptr, fd int32, props uintptr, userData uint64) uintptr
	propsNew       func(s string) uintptr
	streamNew      func(core uintptr, name string, props uintptr) uintptr
	streamListen   func(stream, hook, events, data uintptr)
	streamConnect  func(stream uintptr, direction, target, flags uint32, params uintptr, n uint32) int32
	streamDequeue  func(stream uintptr) uintptr
	streamQueue    func(stream, buf uintptr) int32

	// One capture per process: the callbacks reach it through here, and
	// the memory the library keeps pointers to lives here, off any stack.
	capture *capture
	events  [12]uintptr
	hook    [8]uintptr
	format  []byte
	params  [1]uintptr
}

// loadPipeWire loads the library once.
func loadPipeWire() error {
	pw.once.Do(func() {
		lib, err := purego.Dlopen(pipewireLibrary, purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			pw.err = fmt.Errorf("load %s: %w", pipewireLibrary, err)
			return
		}
		defer func() {
			// A missing symbol panics in the registration.
			if r := recover(); r != nil {
				pw.err = fmt.Errorf("%s: %v", pipewireLibrary, r)
			}
		}()
		for name, fn := range map[string]any{
			"pw_init": &pw.init, "pw_main_loop_new": &pw.mainLoopNew, "pw_main_loop_get_loop": &pw.mainLoopGet,
			"pw_main_loop_run": &pw.mainLoopRun, "pw_main_loop_quit": &pw.mainLoopQuit,
			"pw_context_new": &pw.contextNew, "pw_context_connect_fd": &pw.contextConnect,
			"pw_properties_new_string": &pw.propsNew, "pw_stream_new": &pw.streamNew,
			"pw_stream_add_listener": &pw.streamListen, "pw_stream_connect": &pw.streamConnect,
			"pw_stream_dequeue_buffer": &pw.streamDequeue, "pw_stream_queue_buffer": &pw.streamQueue,
		} {
			purego.RegisterLibFunc(fn, lib, name)
		}
		pw.init(0, 0)
		// pw_stream_events: a version, then the callbacks in the order of
		// the header: destroy, state_changed, control_info, io_changed,
		// param_changed, add_buffer, remove_buffer, process.
		pw.events[0] = 2
		pw.events[2] = purego.NewCallback(onStreamState)
		pw.events[5] = purego.NewCallback(onStreamParam)
		pw.events[8] = purego.NewCallback(onStreamProcess)
	})
	return pw.err
}

// PipeWireAvailable reports whether the client library can be loaded.
func PipeWireAvailable() error {
	lib, err := purego.Dlopen(pipewireLibrary, purego.RTLD_LAZY)
	if err != nil {
		return err
	}
	_ = purego.Dlclose(lib)
	return nil
}

// FrameSink receives every frame of the screen: pixels with the given
// stride, 4 bytes each, blue first when bgr. The slice is only valid
// during the call.
type FrameSink func(pixels []byte, stride, width, height int, bgr bool)

type capture struct {
	stream, loop  uintptr
	width, height int
	format        uint32
	sink          FrameSink
	failure       error
}

// spaPod wraps body in a pod header and pads it to 8 bytes.
func spaPod(typ uint32, body []byte) []byte {
	out := make([]byte, 8, 8+len(body)+8)
	binary.LittleEndian.PutUint32(out, uint32(len(body))) //nolint:gosec // small constant bodies
	binary.LittleEndian.PutUint32(out[4:], typ)
	out = append(out, body...)
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	return out
}

func spaInts(v ...uint32) []byte {
	b := make([]byte, 4*len(v))
	for i, x := range v {
		binary.LittleEndian.PutUint32(b[i*4:], x)
	}
	return b
}

func spaProp(key uint32, value []byte) []byte { return append(spaInts(key, 0), value...) }

func spaChoice(kind, childType, childSize uint32, values []byte) []byte {
	return spaPod(spaTypeChoice, append(spaInts(kind, 0, childSize, childType), values...))
}

// formatPod describes what the helper accepts: raw video in one of four
// byte orders, any size, at most maxFPS frames per second.
func formatPod(maxFPS uint32) []byte {
	body := spaInts(spaObjectFormat, spaParamEnumFormat)
	body = append(body, spaProp(spaFormatMediaType, spaPod(spaTypeID, spaInts(spaMediaTypeVideo)))...)
	body = append(body, spaProp(spaFormatMediaSubtype, spaPod(spaTypeID, spaInts(spaMediaSubtypeRaw)))...)
	body = append(body, spaProp(spaFormatVideoFormat, spaChoice(spaChoiceEnum, spaTypeID, 4,
		spaInts(spaVideoFormatBGRx, spaVideoFormatBGRx, spaVideoFormatRGBx, spaVideoFormatBGRA, spaVideoFormatRGBA)))...)
	body = append(body, spaProp(spaFormatVideoSize, spaChoice(spaChoiceRange, spaTypeRectangle, 8,
		spaInts(1920, 1080, 1, 1, 16384, 16384)))...)
	body = append(body, spaProp(spaFormatVideoRate, spaChoice(spaChoiceRange, spaTypeFraction, 8,
		spaInts(maxFPS, 1, 0, 1, maxFPS, 1)))...)
	body = append(body, spaProp(spaFormatVideoMaxRate, spaChoice(spaChoiceRange, spaTypeFraction, 8,
		spaInts(maxFPS, 1, 1, 1, maxFPS, 1)))...)
	return spaPod(spaTypeObject, body)
}

// foreign turns an address the library handed out into a pointer. The
// memory is the library's, outside the Go heap, so the collector has no
// say over it.
func foreign(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p)) //nolint:gosec // G103: see above
}

func peek32(p uintptr) uint32   { return *(*uint32)(foreign(p)) }
func peekPtr(p uintptr) uintptr { return *(*uintptr)(foreign(p)) }

func onStreamState(_ uintptr, _, state int32, message uintptr) {
	c := pw.capture
	if c == nil || state != pwStreamStateError {
		return
	}
	text := "stream error"
	if message != 0 {
		var b []byte
		for i := uintptr(0); i < 256; i++ {
			ch := *(*byte)(foreign(message + i))
			if ch == 0 {
				break
			}
			b = append(b, ch)
		}
		text = string(b)
	}
	c.failure = errors.New(text)
	pw.mainLoopQuit(c.loop)
}

// onStreamParam reads the size and byte order out of the negotiated
// format, an object of properties.
func onStreamParam(_ uintptr, id uint32, param uintptr) {
	c := pw.capture
	if c == nil || param == 0 || id != spaParamFormat || peek32(param+4) != spaTypeObject {
		return
	}
	size := uintptr(peek32(param))
	for off := uintptr(16); off+16 <= size+8; {
		key, vsize, vtype := peek32(param+off), peek32(param+off+8), peek32(param+off+12)
		value := param + off + 16
		step := 16 + uintptr((vsize+7)&^7)
		if vtype == spaTypeChoice && vsize >= 16 {
			// A fixed value may still come wrapped in a choice: its
			// first alternative is the value.
			vtype, value = peek32(value+12), value+16
		}
		switch {
		case key == spaFormatVideoFormat && vtype == spaTypeID:
			c.format = peek32(value)
		case key == spaFormatVideoSize && vtype == spaTypeRectangle && peek32(value) > 0:
			c.width, c.height = int(peek32(value)), int(peek32(value+4))
		}
		off += step
	}
}

func onStreamProcess(_ uintptr) {
	c := pw.capture
	if c == nil {
		return
	}
	// Take the newest buffer; older ones go straight back.
	var buf uintptr
	for {
		next := pw.streamDequeue(c.stream)
		if next == 0 {
			break
		}
		if buf != 0 {
			pw.streamQueue(c.stream, buf)
		}
		buf = next
	}
	if buf == 0 {
		return
	}
	defer pw.streamQueue(c.stream, buf)
	// pw_buffer { spa_buffer *buffer; ... };
	// spa_buffer { u32 n_metas, n_datas; spa_meta *metas; spa_data *datas };
	// spa_data { u32 type, flags; i64 fd; u32 mapoffset, maxsize; void *data; spa_chunk *chunk };
	// spa_chunk { u32 offset, size; i32 stride, flags }.
	spaBuffer := peekPtr(buf)
	if spaBuffer == 0 || peek32(spaBuffer+4) == 0 || c.width == 0 || c.height == 0 {
		return
	}
	data := peekPtr(spaBuffer + 16)
	pixels, chunk := peekPtr(data+24), peekPtr(data+32)
	if pixels == 0 || chunk == 0 {
		return
	}
	offset, size, stride := peek32(chunk), peek32(chunk+4), int(int32(peek32(chunk+8))) //nolint:gosec // a stride
	maxsize := peek32(data + 20)
	if stride < c.width*4 || size == 0 || offset > maxsize || size > maxsize-offset || int(size) < stride*(c.height-1)+c.width*4 {
		return
	}
	frame := unsafe.Slice((*byte)(foreign(pixels+uintptr(offset))), size) //nolint:gosec // G103: bounds checked above
	c.sink(frame, stride, c.width, c.height, c.format == spaVideoFormatBGRx || c.format == spaVideoFormatBGRA)
}

// Capture reads the frames of node from the PipeWire connection fd and
// hands each to sink, on the calling goroutine, until the stream fails.
// It does not return while the stream is healthy; the helper ends by
// exiting. Only one capture can run in a process.
func Capture(fd int, node, maxFPS uint32, sink FrameSink) error {
	if err := loadPipeWire(); err != nil {
		return err
	}
	if pw.capture != nil {
		return errors.New("a capture is already running")
	}
	// The loop and its callbacks stay on one thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	dup, err := syscall.Dup(fd)
	if err != nil {
		return fmt.Errorf("pipewire: %w", err)
	}
	c := &capture{sink: sink}
	c.loop = pw.mainLoopNew(0)
	if c.loop == 0 {
		return errors.New("pipewire: no main loop")
	}
	ctx := pw.contextNew(pw.mainLoopGet(c.loop), 0, 0)
	if ctx == 0 {
		return errors.New("pipewire: no context")
	}
	core := pw.contextConnect(ctx, int32(dup), 0, 0) //nolint:gosec // a file descriptor
	if core == 0 {
		return errors.New("pipewire: the connection was refused")
	}
	c.stream = pw.streamNew(core, "bor-remote-desktop", pw.propsNew("media.type=Video media.category=Capture media.role=Screen"))
	if c.stream == 0 {
		return errors.New("pipewire: no stream")
	}
	pw.capture = c
	pw.format = formatPod(max(maxFPS, 1))
	// The library keeps these pointers; what they point to is held by
	// the package variable for the life of the process.
	pw.params[0] = uintptr(unsafe.Pointer(&pw.format[0]))                                                                                        //nolint:gosec // G103: see above
	hook, events, params := uintptr(unsafe.Pointer(&pw.hook[0])), uintptr(unsafe.Pointer(&pw.events[0])), uintptr(unsafe.Pointer(&pw.params[0])) //nolint:gosec // G103: see above
	pw.streamListen(c.stream, hook, events, 0)
	if rc := pw.streamConnect(c.stream, pwDirectionInput, node, pwStreamAutoconnect|pwStreamMapBuffers, params, 1); rc < 0 {
		return fmt.Errorf("pipewire: connect stream: error %d", -rc)
	}
	pw.mainLoopRun(c.loop)
	if c.failure != nil {
		return fmt.Errorf("pipewire: %w", c.failure)
	}
	return errors.New("pipewire: the stream ended")
}
