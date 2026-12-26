package rompatch_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"
	"testing/iotest"

	"github.com/bodgit/rompatch"
)

const apsBlock = 64 << 10

// apsN64 describes an N64 format APS patch to encode.
type apsN64 struct {
	headerType  byte
	encoding    byte
	description string
	cartID      []byte // N64 header type only
	crc         []byte // N64 header type only
	size        uint32
	records     [][]byte
}

func (p apsN64) encode() []byte {
	b := []byte("APS10")
	b = append(b, p.headerType, p.encoding)
	b = append(b, fmt.Sprintf("%-50s", p.description)...)

	if p.headerType == 1 {
		b = append(b, 1)
		b = append(b, p.cartID...)
		b = append(b, p.crc...)
		b = append(b, make([]byte, 5)...)
	}

	b = binary.LittleEndian.AppendUint32(b, p.size)

	for _, r := range p.records {
		b = append(b, r...)
	}

	return b
}

func apsLiteral(offset uint32, data ...byte) []byte {
	return append(append(binary.LittleEndian.AppendUint32(nil, offset), byte(len(data))), data...)
}

func apsRun(offset uint32, value, size byte) []byte {
	return append(binary.LittleEndian.AppendUint32(nil, offset), 0, value, size)
}

// n64ROM returns a source with a recognisable cart ID and CRC.
func n64ROM(size int) []byte {
	b := randomBytes(rand.New(rand.NewPCG(9, 10)), size)
	copy(b[0x10:], "CRC-CRC!")
	copy(b[0x3c:], "NXE")

	return b
}

func parseAPSN64(t *testing.T, patch []byte) *rompatch.APSN64 {
	t.Helper()

	p, err := rompatch.Parse(bytes.NewReader(patch))
	if err != nil {
		t.Fatal(err)
	}

	r, ok := p.(*rompatch.APSN64)
	if !ok {
		t.Fatalf("got %T", p)
	}

	return r
}

func TestAPSN64(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		source string
		patch  apsN64
		want   string
	}{
		{"empty", "abc", apsN64{size: 3}, "abc"},
		{"literal", "abcdef", apsN64{size: 6, records: [][]byte{apsLiteral(1, 'X', 'Y')}}, "aXYdef"},
		{"run", "abcdef", apsN64{size: 6, records: [][]byte{apsRun(2, 'Z', 3)}}, "abZZZf"},
		{"empty run", "abc", apsN64{size: 3, records: [][]byte{apsRun(1, 'Z', 0)}}, "abc"},
		{"out of order", "abcdef", apsN64{size: 6, records: [][]byte{apsLiteral(4, 'E'), apsLiteral(0, 'A')}}, "AbcdEf"},
		{"overlap", "abcdef", apsN64{size: 6, records: [][]byte{apsLiteral(1, 'X', 'X', 'X'), apsRun(2, 'Y', 1)}}, "aXYXef"},
		{"extend", "ab", apsN64{size: 5, records: [][]byte{apsLiteral(3, 'd')}}, "ab\x00d\x00"},
		{"truncate", "abcdef", apsN64{size: 3}, "abc"},
		{"truncate record", "abcdef", apsN64{size: 3, records: [][]byte{apsLiteral(2, 'X', 'Y')}}, "abX"},
		{"record past end", "abc", apsN64{size: 3, records: [][]byte{apsLiteral(3, 'X')}}, "abc"},
		{"nothing", "abc", apsN64{}, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := apply(t, []byte(tt.source), tt.patch.encode())
			if err != nil {
				t.Fatalf("read: %v", err)
			}

			if string(got) != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAPSN64Info(t *testing.T) {
	t.Parallel()

	p := parseAPSN64(t, apsN64{description: "hello", size: 42}.encode())
	if p.Description() != "hello" || p.TargetSize() != 42 {
		t.Errorf("got %q, %d", p.Description(), p.TargetSize())
	}

	n64 := apsN64{headerType: 1, description: "n64", cartID: []byte("NXE"), crc: make([]byte, 8), size: 0xfffffffe}
	if p = parseAPSN64(t, n64.encode()); p.Description() != "n64" || p.TargetSize() != 0xfffffffe {
		t.Errorf("got %q, %d", p.Description(), p.TargetSize())
	}
}

func TestAPSN64Invalid(t *testing.T) {
	t.Parallel()

	simple := apsN64{}.encode()
	n64 := apsN64{headerType: 1, cartID: []byte("NXE"), crc: make([]byte, 8)}.encode()

	tests := map[string][]byte{
		"short header":     simple[:60],
		"short N64 header": n64[:77],
		"encoding":         apsN64{encoding: 1}.encode(),
		"header type":      apsN64{headerType: 2}.encode(),
		"short offset":     append(bytes.Clone(simple), 1, 2, 3, 4),
		"short data":       append(bytes.Clone(simple), 0, 0, 0, 0, 2, 'a'),
		"short run":        append(bytes.Clone(simple), 0, 0, 0, 0, 0, 'a'),
	}

	for name, patch := range tests {
		if _, err := rompatch.Parse(bytes.NewReader(patch)); !errors.Is(err, rompatch.ErrInvalidPatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAPSN64Validation(t *testing.T) {
	t.Parallel()

	source := n64ROM(0x1000)
	corrupt := func(at int) []byte {
		b := bytes.Clone(source)
		b[at] ^= 1

		return b
	}

	patch := func(size uint32, records ...[]byte) apsN64 {
		return apsN64{headerType: 1, cartID: []byte("NXE"), crc: []byte("CRC-CRC!"), size: size, records: records}
	}

	full := patch(uint32(len(source)))

	tests := []struct {
		name   string
		source []byte
		patch  apsN64
		want   error
	}{
		{"good", source, full, nil},
		{"CRC first byte", corrupt(0x10), full, rompatch.ErrSourceChecksum},
		{"CRC last byte", corrupt(0x17), full, rompatch.ErrSourceChecksum},
		{"cart ID", corrupt(0x3c), full, rompatch.ErrSourceChecksum},
		{"country", corrupt(0x3e), full, rompatch.ErrSourceChecksum},
		{"between", corrupt(0x20), full, nil},
		{"after", corrupt(0x3f), full, nil},
		{"under a record", corrupt(0x3c), patch(uint32(len(source)), apsRun(0, 0, 0xff)), rompatch.ErrSourceChecksum},
		{"short output", corrupt(0x3c), patch(1), rompatch.ErrSourceChecksum},
		{"no output", corrupt(0x3c), patch(0), rompatch.ErrSourceChecksum},
		{"short source", source[:0x3e], full, rompatch.ErrSourceSize},
		{"short source and output", source[:0x3e], patch(0), rompatch.ErrSourceSize},
		{"simple patch", corrupt(0x3c), apsN64{size: uint32(len(source))}, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := parseAPSN64(t, tt.patch.encode())

			if _, err := io.ReadAll(p.Apply(bytes.NewReader(tt.source))); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}

			if _, err := io.ReadAll(p.SkipValidation().Apply(bytes.NewReader(tt.source))); err != nil {
				t.Fatalf("skipping validation: %v", err)
			}
		})
	}
}

func TestRandomAPSN64(t *testing.T) {
	t.Parallel()

	for seed := range seeds() {
		rng := rand.New(rand.NewPCG(seed, 11))
		source := n64ROM(0x40 + rng.IntN(1<<(4+seed%15)))
		target := make([]byte, max(0, len(source)+rng.IntN(512)-256))
		copy(target, source)

		patch := apsN64{headerType: 1, cartID: []byte("NXE"), crc: []byte("CRC-CRC!"), size: uint32(len(target))}

		// Records can repeat and overlap, and run past the end of the
		// target, where they are ignored.
		for range rng.IntN(64) {
			at := rng.IntN(len(target) + 16)
			size := 1 + rng.IntN(255)
			data := randomBytes(rng, size)

			if rng.IntN(4) == 0 {
				data = bytes.Repeat(data[:1], size)
				patch.records = append(patch.records, apsRun(uint32(at), data[0], byte(size)))
			} else {
				patch.records = append(patch.records, apsLiteral(uint32(at), data...))
			}

			if at < len(target) {
				copy(target[at:], data)
			}
		}

		p := parseAPSN64(t, patch.encode())

		for name, wrap := range readers() {
			if err := iotest.TestReader(p.Apply(wrap(bytes.NewReader(source))), target); err != nil {
				t.Fatalf("seed %d, %s: %v", seed, name, err)
			}
		}
	}
}

// crc16 is CRC-16/CCITT-FALSE, written independently of the package's.
func crc16(b []byte) uint16 {
	crc := uint32(0xffff)

	for _, c := range b {
		for i := 7; i >= 0; i-- {
			bit := crc>>15&1 ^ uint32(c>>i)&1
			crc = crc << 1 & 0xffff

			if bit != 0 {
				crc ^= 0x1021
			}
		}
	}

	return uint16(crc)
}

// window returns up to a block of b from offset.
func window(b []byte, offset int) []byte {
	if offset >= len(b) {
		return nil
	}

	return b[offset:min(offset+apsBlock, len(b))]
}

type apsGBARecord struct {
	offset         uint32
	source, target uint16
	xor            []byte
}

// apsGBARecords diffs source and target a block at a time, the way the
// patches are created.
func apsGBARecords(source, target []byte) []apsGBARecord {
	var records []apsGBARecord

	for offset := 0; offset < max(len(source), len(target)); offset += apsBlock {
		s, d := window(source, offset), window(target, offset)

		xor := make([]byte, apsBlock)
		copy(xor, s)

		for i, c := range d {
			xor[i] ^= c
		}

		if bytes.Equal(xor, make([]byte, apsBlock)) {
			continue
		}

		records = append(records, apsGBARecord{uint32(offset), crc16(s), crc16(d), xor})
	}

	return records
}

func apsGBA(sourceSize, targetSize int, records []apsGBARecord) []byte {
	b := []byte("APS1")
	b = binary.LittleEndian.AppendUint32(b, uint32(sourceSize))
	b = binary.LittleEndian.AppendUint32(b, uint32(targetSize))

	for _, r := range records {
		b = binary.LittleEndian.AppendUint32(b, r.offset)
		b = binary.LittleEndian.AppendUint16(b, r.source)
		b = binary.LittleEndian.AppendUint16(b, r.target)
		b = append(b, r.xor...)
	}

	return b
}

func encodeAPSGBA(source, target []byte) []byte {
	return apsGBA(len(source), len(target), apsGBARecords(source, target))
}

func parseAPSGBA(t *testing.T, patch []byte) *rompatch.APSGBA {
	t.Helper()

	p, err := rompatch.Parse(bytes.NewReader(patch))
	if err != nil {
		t.Fatal(err)
	}

	r, ok := p.(*rompatch.APSGBA)
	if !ok {
		t.Fatalf("got %T", p)
	}

	return r
}

func TestCRC16(t *testing.T) {
	t.Parallel()

	if got := crc16([]byte("123456789")); got != 0x29b1 {
		t.Errorf("got %#04x", got)
	}
}

func TestAPSGBA(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewPCG(12, 13))
	source := randomBytes(rng, 4*apsBlock)

	modify := func(size int, at ...int) []byte {
		b := make([]byte, size)
		copy(b, source)

		for _, i := range at {
			b[i] ^= 0x55
		}

		return b
	}

	tests := map[string]struct {
		source, target []byte
	}{
		"unchanged":         {source, source},
		"one block":         {source, modify(len(source), apsBlock+5)},
		"first and last":    {source, modify(len(source), 0, len(source)-1)},
		"every block":       {source, modify(len(source), 1, apsBlock+1, 2*apsBlock+1, 3*apsBlock+1)},
		"grow":              {source, modify(len(source) + apsBlock + 100)},
		"grow and change":   {source, modify(len(source)+100, 7, len(source)+50)},
		"shrink":            {source, modify(len(source) - 2*apsBlock)},
		"shrink part block": {source, modify(len(source)-100, 3)},
		"odd source":        {source[:apsBlock+100], modify(apsBlock+300, 4)},
		"empty source":      {nil, modify(10)},
		"empty target":      {source[:100], nil},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := parseAPSGBA(t, encodeAPSGBA(tt.source, tt.target))

			if p.SourceSize() != int64(len(tt.source)) || p.TargetSize() != int64(len(tt.target)) {
				t.Errorf("sizes %d, %d", p.SourceSize(), p.TargetSize())
			}

			for name, wrap := range readers() {
				if err := iotest.TestReader(p.Apply(wrap(bytes.NewReader(tt.source))), tt.target); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			}
		})
	}
}

func TestAPSGBAOutOfOrder(t *testing.T) {
	t.Parallel()

	source := make([]byte, 3*apsBlock)
	target := bytes.Clone(source)
	target[0], target[2*apsBlock] = 1, 2

	records := apsGBARecords(source, target)
	records[0], records[1] = records[1], records[0]

	got, err := apply(t, source, apsGBA(len(source), len(target), records))
	if err != nil || !bytes.Equal(got, target) {
		t.Fatalf("got %v", err)
	}
}

// The GBA magic followed by a size that starts with "0" reads as the N64 magic,
// but the patch is still recognised when it isn't a valid N64 patch.
func TestAPSGBAMagic(t *testing.T) {
	t.Parallel()

	source := make([]byte, 0x7f30) // the N64 header type would be 0x7f
	target := []byte("0123456789")

	patch := encodeAPSGBA(source, target)
	if !bytes.HasPrefix(patch, []byte("APS10")) {
		t.Fatalf("% x", patch[:5])
	}

	got, err := apply(t, source, patch)
	if err != nil || !bytes.Equal(got, target) {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestAPSGBAInvalid(t *testing.T) {
	t.Parallel()

	block := make([]byte, apsBlock)
	overlap := apsGBA(0, 0, []apsGBARecord{{0, 0, 0, block}, {apsBlock - 1, 0, 0, block}})
	same := apsGBA(0, 0, []apsGBARecord{{0, 0, 0, block}, {0, 0, 0, block}})
	patch := encodeAPSGBA([]byte("a"), []byte("b"))

	tests := map[string][]byte{
		"short header":   []byte("APS1\x00\x00\x00\x00\x00\x00\x00"),
		"short record":   patch[:len(patch)-1],
		"long record":    append(bytes.Clone(patch), 0),
		"overlap":        overlap,
		"same offset":    same,
		"magic only":     []byte("APS1"),
		"partial header": []byte("APS10"),
	}

	for name, patch := range tests {
		if _, err := rompatch.Parse(bytes.NewReader(patch)); !errors.Is(err, rompatch.ErrInvalidPatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAPSGBAValidation(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewPCG(14, 15))
	source := randomBytes(rng, 3*apsBlock)
	target := bytes.Clone(source)
	target[apsBlock+10] ^= 1

	corrupt := func(b []byte, at int) []byte {
		b = bytes.Clone(b)
		b[at] ^= 1

		return b
	}

	good := encodeAPSGBA(source, target)

	// A record whose target checksum is wrong.
	records := apsGBARecords(source, target)
	records[0].target ^= 1
	badTarget := apsGBA(len(source), len(target), records)

	// Records past the end of the output are still checked.
	shrunk := target[:apsBlock]
	shrink := encodeAPSGBA(source, shrunk)

	tests := []struct {
		name   string
		source []byte
		patch  []byte
		want   []byte
		err    error
	}{
		{"good", source, good, target, nil},
		{"changed block", corrupt(source, apsBlock), good, nil, rompatch.ErrSourceChecksum},
		{"unchanged block", corrupt(source, 0), good, corrupt(target, 0), nil},
		{"too long", append(bytes.Clone(source), 0), good, target, rompatch.ErrSourceSize},
		{"too short", source[:len(source)-1], good, append(bytes.Clone(target[:len(target)-1]), 0), rompatch.ErrSourceSize},
		{"target checksum", source, badTarget, nil, rompatch.ErrTargetChecksum},
		{"shrink", source, shrink, shrunk, nil},
		{"shrink corrupt past end", corrupt(source, 2*apsBlock), shrink, shrunk, rompatch.ErrSourceChecksum},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := parseAPSGBA(t, tt.patch)

			got, err := io.ReadAll(p.Apply(bytes.NewReader(tt.source)))
			if !errors.Is(err, tt.err) {
				t.Fatalf("got %v, want %v", err, tt.err)
			}

			if tt.want != nil && !bytes.Equal(got, tt.want) {
				t.Error("wrong output")
			}

			if _, err := io.ReadAll(p.SkipValidation().Apply(bytes.NewReader(tt.source))); err != nil {
				t.Fatalf("skipping validation: %v", err)
			}
		})
	}
}

// A mismatch must surface as soon as the block has been read, not after
// reading a source that might be enormous.
func TestAPSGBAValidationFailsEarly(t *testing.T) {
	t.Parallel()

	records := []apsGBARecord{{0, 0, 0, make([]byte, apsBlock)}}
	counted := &countingReader{}
	p := parseAPSGBA(t, apsGBA(1<<30, 1<<30, records))

	if _, err := io.ReadAll(p.Apply(counted)); !errors.Is(err, rompatch.ErrSourceChecksum) {
		t.Fatalf("got %v", err)
	}

	if counted.n > 1<<20 {
		t.Errorf("read %d bytes", counted.n)
	}
}

func TestRandomAPSGBA(t *testing.T) {
	t.Parallel()

	for seed := range seeds() {
		rng := rand.New(rand.NewPCG(seed, 16))
		source := randomBytes(rng, rng.IntN(1<<(4+seed%16)))
		target := make([]byte, max(0, len(source)+rng.IntN(1<<17)-1<<16))
		copy(target, source)

		for range rng.IntN(8) {
			if len(target) > 0 {
				target[rng.IntN(len(target))] ^= byte(1 + rng.IntN(255))
			}
		}

		p := parseAPSGBA(t, encodeAPSGBA(source, target))

		for name, wrap := range readers() {
			if err := iotest.TestReader(p.Apply(wrap(bytes.NewReader(source))), target); err != nil {
				t.Fatalf("seed %d, %s: %v", seed, name, err)
			}
		}
	}
}
