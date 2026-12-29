package zstd

import (
	"net"

	"github.com/klauspost/compress/zstd"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/protoutils"
)

const (
	// encoderWindow is how far back what a conn writes may refer; the peer's decoder allocates a window this size, so it bounds the memory a conn costs the other end.
	encoderWindow = 1 << 20
	// decoderMaxWindow is the largest window a frame may ask for; the decoder allocates the window a frame header names before any data arrives,
	// so without this bound a few bytes from the peer would cost 512MiB. It admits the 8MiB window of the library's default encoder.
	decoderMaxWindow = 8 << 20
)

func NewAdapter(permuteproxy.Options) (*permuteproxy.AdapterFuncs, error) {
	return protoutils.NewCodecAdapter(newCodec), nil
}

// newCodec builds a coder per direction, each working on the calling goroutine so a conn starts none of its own.
func newCodec(c net.Conn) (protoutils.Codec, error) {
	w, err := zstd.NewWriter(c, zstd.WithEncoderConcurrency(1), zstd.WithLowerEncoderMem(true), zstd.WithWindowSize(encoderWindow))
	if err != nil {
		c.Close()
		return protoutils.Codec{}, err
	}
	r, err := zstd.NewReader(c, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxWindow(decoderMaxWindow))
	if err != nil {
		c.Close()
		return protoutils.Codec{}, err
	}
	return protoutils.Codec{Reader: r, Writer: w, Flush: w.Flush, Close: w.Close}, nil
}
