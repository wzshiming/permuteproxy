package zstd

import (
	"errors"
	"net"
	"runtime"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// frame is the start of a zstd frame whose descriptor asks for a window, then a raw last block of one byte.
func frame(window byte) []byte {
	return []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, window, 0x09, 0x00, 0x00, 'x'}
}

// readAllocs is the bytes allocated reading the first byte a conn decodes from wire.
func readAllocs(t *testing.T, wire []byte) (uint64, error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go b.Write(wire)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	codec, err := newCodec(a)
	if err != nil {
		t.Fatal(err)
	}
	_, err = codec.Reader.Read(make([]byte, 1))
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, err
}

func TestFrameAskingAHugeWindowIsRefused(t *testing.T) {
	// Window descriptor 0x98 names 1<<29 bytes, the most the format allows.
	n, err := readAllocs(t, frame(0x98))
	if !errors.Is(err, zstd.ErrWindowSizeExceeded) {
		t.Errorf("reading a frame asking 512MiB of window = %v, want ErrWindowSizeExceeded", err)
	}
	if n > 4<<20 {
		t.Errorf("reading a frame asking 512MiB of window allocated %d bytes", n)
	}
}

func TestFrameOfTheDefaultEncoderWindowIsRead(t *testing.T) {
	// Window descriptor 0x68 names 8MiB, the window of the library's default encoder.
	if _, err := readAllocs(t, frame(0x68)); err != nil {
		t.Errorf("reading a frame asking 8MiB of window = %v", err)
	}
}
