package lz4

import (
	"net"

	"github.com/pierrec/lz4/v4"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/protoutils"
)

func NewAdapter(permuteproxy.Options) (*permuteproxy.AdapterFuncs, error) {
	return protoutils.NewCodecAdapter(newCodec), nil
}

func newCodec(c net.Conn) (protoutils.Codec, error) {
	w := lz4.NewWriter(c)
	// A write is flushed as its own block, so the smallest block size keeps a conn's buffers small; the option is valid, so Apply cannot fail.
	_ = w.Apply(lz4.BlockSizeOption(lz4.Block64Kb))
	return protoutils.Codec{Reader: newReader(c), Writer: w, Flush: w.Flush, Close: w.Close}, nil
}
