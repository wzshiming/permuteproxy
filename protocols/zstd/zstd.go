package zstd

import (
	"net"

	"github.com/klauspost/compress/zstd"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/protoutils"
)

func NewAdapter(permuteproxy.Options) (*permuteproxy.AdapterFuncs, error) {
	return protoutils.NewCodecAdapter(newCodec), nil
}

// newCodec builds a coder per direction, each working on the calling goroutine so a conn starts none of its own.
func newCodec(c net.Conn) (protoutils.Codec, error) {
	w, err := zstd.NewWriter(c, zstd.WithEncoderConcurrency(1), zstd.WithLowerEncoderMem(true))
	if err != nil {
		c.Close()
		return protoutils.Codec{}, err
	}
	r, err := zstd.NewReader(c, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
	if err != nil {
		c.Close()
		return protoutils.Codec{}, err
	}
	return protoutils.Codec{Reader: r, Writer: w, Flush: w.Flush}, nil
}
