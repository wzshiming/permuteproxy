package snappy

import (
	"net"

	"github.com/klauspost/compress/s2"
	"github.com/klauspost/compress/snappy"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/protoutils"
)

func NewAdapter(permuteproxy.Options) (*permuteproxy.AdapterFuncs, error) {
	return protoutils.NewCodecAdapter(newCodec), nil
}

// newCodec writes the snappy framing format, each write compressed and sent on the calling goroutine so a conn starts none of its own.
func newCodec(c net.Conn) (protoutils.Codec, error) {
	w := s2.NewWriter(c, s2.WriterSnappyCompat(), s2.WriterFlushOnWrite(), s2.WriterConcurrency(1))
	return protoutils.Codec{Reader: snappy.NewReader(c), Writer: w}, nil
}
