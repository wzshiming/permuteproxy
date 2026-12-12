package lz4

import (
	"bytes"
	"io"
	"testing"

	"github.com/pierrec/lz4/v4"
)

// FuzzReader checks that the reader decodes what lz4's writer wrote, and refuses whatever else
// it is given without panicking.
func FuzzReader(f *testing.F) {
	for _, s := range []string{"", "hello", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "\x04\x22\x4d\x18"} {
		f.Add([]byte(s), false)
		f.Add([]byte(s), true)
	}
	f.Fuzz(func(t *testing.T, data []byte, raw bool) {
		if raw {
			// Bounded, as a frame may declare blocks far larger than the input.
			io.Copy(io.Discard, io.LimitReader(newReader(bytes.NewReader(data)), 16<<20))
			return
		}
		var framed bytes.Buffer
		w := lz4.NewWriter(&framed)
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(newReader(&framed))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("read %d bytes back from %d written", len(got), len(data))
		}
	})
}
