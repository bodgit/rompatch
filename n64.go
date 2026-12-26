package rompatch

import (
	"bytes"
	"errors"
	"io"
)

// N64 ROMs come in three byte orders, told apart by their first four bytes.
// Each is a reordering of every four bytes of a big-endian (.z64) ROM.
const (
	n64Z64 = iota // big-endian, as the hardware reads it
	n64V64        // 16-bit words byte-swapped
	n64N64        // 32-bit words little-endian
	n64Unknown
)

const (
	n64GroupLen = 4

	// The CRC and cart ID that an APS patch checks lie within this much of
	// the start of a ROM.
	n64HeaderLen = 0x40

	// What an APS patch records about the ROM it was made from.
	apsN64FormatV64 = 0
	apsN64FormatZ64 = 1
)

// order maps each byte of a group to the byte of the original group it comes
// from.
type order [n64GroupLen]int

func n64Order(format int) order {
	switch format {
	case n64V64:
		return order{1, 0, 3, 2}
	case n64N64:
		return order{3, 2, 1, 0}
	default:
		return order{0, 1, 2, 3}
	}
}

// n64Format returns the byte order of a ROM from its first bytes.
func n64Format(b []byte) int {
	for format, magic := range [][]byte{
		{0x80, 0x37, 0x12, 0x40},
		{0x37, 0x80, 0x40, 0x12},
		{0x40, 0x12, 0x37, 0x80},
	} {
		if bytes.HasPrefix(b, magic) {
			return format
		}
	}

	return n64Unknown
}

// n64Conversion returns the reordering from one byte order to another. As each
// byte order is its own inverse, this goes by way of big-endian.
func n64Conversion(from, to int) order {
	a, b := n64Order(from), n64Order(to)

	var o order
	for i := range o {
		o[i] = a[b[i]]
	}

	return o
}

func (o order) identity() bool { return o == order{0, 1, 2, 3} }

func (o order) inverse() order {
	var r order
	for i, j := range o {
		r[j] = i
	}

	return r
}

// apply reorders b in place. Any incomplete group at the end is left alone.
func (o order) apply(b []byte) {
	for i := 0; i+n64GroupLen <= len(b); i += n64GroupLen {
		g := [n64GroupLen]byte(b[i:])
		for j, k := range o {
			b[i+j] = g[k]
		}
	}
}

// swapReader reorders the bytes of a stream as it is read. Any incomplete
// group at the end is passed through as it is.
type swapReader struct {
	r          io.Reader
	order      order
	buf        []byte
	start, end int // buf[start:end] is ready to be read
	filled     int // buf[end:filled] is an incomplete group
	err        error
}

func newSwapReader(r io.Reader, o order) *swapReader {
	return &swapReader{r: r, order: o, buf: make([]byte, scratchSize)}
}

func (s *swapReader) Read(p []byte) (int, error) {
	for s.start == s.end {
		if s.err != nil {
			if s.end == s.filled {
				return 0, s.err
			}

			s.end = s.filled

			break
		}

		n := copy(s.buf, s.buf[s.end:s.filled])

		m, err := s.r.Read(s.buf[n:])
		s.err = err
		s.start, s.filled = 0, n+m
		s.end = s.filled - s.filled%n64GroupLen

		s.order.apply(s.buf[:s.end])
	}

	n := copy(p, s.buf[s.start:s.end])
	s.start += n

	return n, nil
}

// byteOrder works out how the source must be reordered to match the byte
// order the patch was made for. It returns the reordering and the source with
// the bytes that were read to find out put back.
func (p *APSN64) byteOrder(source io.Reader) (order, io.Reader, error) {
	header, err := readHeader(source)
	if err != nil {
		return order{}, nil, err
	}

	source = io.MultiReader(bytes.NewReader(header), source)
	format := n64Format(header)

	if p.checks != nil && !p.skipValidation && len(header) < apsN64CartIDROMOffset+apsN64CartIDLen {
		return order{}, nil, ErrSourceSize
	}

	if p.checks == nil || format == n64Unknown {
		return n64Conversion(format, format), source, nil
	}

	// The byte order the patch records can't be trusted, as tools have
	// guessed it from the file name, so try them all against the checks.
	for _, to := range []int{format, n64Z64, n64V64} {
		o := n64Conversion(format, to)
		if p.matches(header, o) {
			return o, source, nil
		}
	}

	return n64Conversion(format, p.recordedFormat(format)), source, nil
}

// recordedFormat returns the byte order the patch records, or the given one if
// it records something else.
func (p *APSN64) recordedFormat(format int) int {
	switch p.format {
	case apsN64FormatV64:
		return n64V64
	case apsN64FormatZ64:
		return n64Z64
	default:
		return format
	}
}

// readHeader reads the start of a source, which might be shorter.
func readHeader(source io.Reader) ([]byte, error) {
	header := make([]byte, n64HeaderLen)

	n, err := io.ReadFull(source, header)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, sourceError(err)
	}

	return header[:n], nil
}

// matches reports whether the header, reordered, passes the patch's checks.
func (p *APSN64) matches(header []byte, o order) bool {
	b := bytes.Clone(header)
	o.apply(b)

	for _, c := range p.checks {
		if end := c.offset + int64(len(c.data)); end > int64(len(b)) || !bytes.Equal(b[c.offset:end], c.data) {
			return false
		}
	}

	return true
}
