package placebo

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

func TestFrames(t *testing.T) {
	var wire bytes.Buffer
	w := &frameWriter{w: &wire}
	var want []byte
	for _, n := range []int{1, 517, 4096, 100 << 10, 0, 7, 64, 3, 2, 1, 40 << 10} {
		p := make([]byte, n)
		_, _ = rand.Read(p)
		want = append(want, p...)
		if k, err := w.Write(p); k != n || err != nil {
			t.Fatal(k, err)
		}
	}
	raw := wire.Bytes()
	for name, r := range map[string]io.Reader{"whole": bytes.NewReader(raw), "by byte": iotest.OneByteReader(bytes.NewReader(raw))} {
		got, err := io.ReadAll(&frameReader{r: r})
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %d bytes of %d, %v", name, len(got), len(want), err)
		}
	}
	first := wire.Bytes()[:frameHeader]
	if binary.BigEndian.Uint16(first[2:]) < 64 {
		t.Error("the first frame has no padding")
	}
	if _, err := io.ReadAll(&frameReader{r: bytes.NewReader(raw[:len(raw)-1])}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a truncated stream looks complete: %v", err)
	}
}
