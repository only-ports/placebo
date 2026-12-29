package quic

import (
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/only-ports/placebo/internal/uquic/quicvarint"
)

// cryptoFrame is a CRYPTO frame of an Initial packet.
type cryptoFrame struct {
	Offset, Length uint64
	data           []byte
}

func (f *cryptoFrame) Data() []byte { return f.data }

type varintReader interface {
	io.Reader
	io.ByteReader
}

// readCryptoFrames reads the frames of an Initial packet and returns those with
// CRYPTO data. Only PADDING and PING may stand between them.
func readCryptoFrames(r varintReader) ([]*cryptoFrame, error) {
	var frames []*cryptoFrame
	for {
		kind, err := quicvarint.Read(r)
		if errors.Is(err, io.EOF) {
			return frames, nil
		}
		if err != nil {
			return nil, err
		}
		switch kind {
		case 0, 1: // PADDING, PING
		case 6:
			f := &cryptoFrame{}
			if f.Offset, err = quicvarint.Read(r); err != nil {
				return nil, err
			}
			if f.Length, err = quicvarint.Read(r); err != nil {
				return nil, err
			}
			if f.Length > 1<<16 {
				return nil, errors.New("a CRYPTO frame is too long")
			}
			f.data = make([]byte, f.Length)
			if _, err := io.ReadFull(r, f.data); err != nil {
				return nil, err
			}
			frames = append(frames, f)
		default:
			return nil, fmt.Errorf("unknown frame type: 0x%.2x", kind)
		}
	}
}

// reassembleCryptoFrames joins frames that follow each other into one piece.
func reassembleCryptoFrames(frames []*cryptoFrame) ([]byte, error) {
	sorted := slices.SortedFunc(slices.Values(frames), func(a, b *cryptoFrame) int {
		if a.Offset < b.Offset {
			return -1
		}
		if a.Offset > b.Offset {
			return 1
		}
		return 0
	})
	var all []byte
	for _, f := range sorted {
		if sorted[0].Offset+uint64(len(all)) != f.Offset {
			return nil, errors.New("CRYPTO frames do not follow each other")
		}
		all = append(all, f.data...)
	}
	return all, nil
}
