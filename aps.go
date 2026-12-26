package rompatch

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

const (
	// Both formats share the start of their magic, the N64 one carries on
	// with a "0".
	apsN64Magic = "APS10"
	apsGBAMagic = "APS1"

	apsN64TypeOffset        = 5
	apsN64EncodingOffset    = 6
	apsN64DescriptionOffset = 7
	apsN64InfoOffset        = 57 // also the end of the description
	apsN64HeaderLen         = 61 // with the size of the target

	apsN64TypeSimple = 0
	apsN64TypeN64    = 1

	// The N64 header records the byte order, cart ID and CRC of the ROM the
	// patch was made from, followed by padding.
	apsN64InfoLen         = 17
	apsN64InfoFormat      = 0
	apsN64InfoCartID      = 1
	apsN64InfoCRC         = 4
	apsN64CartIDLen       = 3
	apsN64CRCLen          = 8
	apsN64CartIDROMOffset = 0x3c
	apsN64CRCROMOffset    = 0x10

	apsN64OffsetLen = 4
	apsN64RunLen    = 2 // value and size of a run-length encoded record

	apsGBAHeaderLen = 12
	apsGBABlockLen  = 64 << 10
	apsGBARecordLen = 4 + 2 + 2 + apsGBABlockLen

	crc16Init = 0xffff
	crc16Poly = 0x1021
)

// APSN64 is a parsed APS patch in the format used for N64 ROMs. Patches
// created from an N64 ROM check its cart ID and CRC, and convert a ROM in a
// different byte order; others have no checks at all.
type APSN64 struct {
	description    string
	segments       []segment // sorted, non-overlapping
	size           int64
	checks         []check
	format         byte // byte order of the ROM the patch was made from
	skipValidation bool
}

// APSGBA is a parsed APS patch in the format used for GBA ROMs.
type APSGBA struct {
	sourceSize, targetSize int64
	records                []apsGBARecord // sorted, non-overlapping
	skipValidation         bool
}

type apsGBARecord struct {
	offset                   int64
	sourceCRC16, targetCRC16 uint16
	xor                      []byte
}

// parseAPS parses either format. The N64 magic also matches the GBA one, so a
// patch that starts with it but only makes sense as a GBA patch is one.
func parseAPS(b []byte) (Patch, error) {
	if !bytes.HasPrefix(b, []byte(apsN64Magic)) {
		return parseAPSGBA(b)
	}

	p, err := parseAPSN64(b)
	if err != nil && isAPSGBA(b) {
		return parseAPSGBA(b)
	}

	return p, err
}

func isAPSGBA(b []byte) bool {
	return len(b) >= apsGBAHeaderLen && (len(b)-apsGBAHeaderLen)%apsGBARecordLen == 0
}

func parseAPSN64(b []byte) (*APSN64, error) {
	if len(b) < apsN64HeaderLen {
		return nil, fmt.Errorf("%w: too short", ErrInvalidPatch)
	}

	if b[apsN64EncodingOffset] != 0 {
		return nil, fmt.Errorf("%w: unknown encoding method %d", ErrInvalidPatch, b[apsN64EncodingOffset])
	}

	p := &APSN64{
		description: strings.TrimRight(string(b[apsN64DescriptionOffset:apsN64InfoOffset]), " \x00"),
	}

	headerType := b[apsN64TypeOffset]
	b = b[apsN64InfoOffset:]

	switch headerType {
	case apsN64TypeSimple:
	case apsN64TypeN64:
		if len(b) < apsN64InfoLen+apsN64OffsetLen {
			return nil, fmt.Errorf("%w: too short", ErrInvalidPatch)
		}

		field := func(offset, size int) []byte { return b[offset : offset+size : offset+size] }

		p.format = b[apsN64InfoFormat]
		p.checks = []check{
			{offset: apsN64CRCROMOffset, data: field(apsN64InfoCRC, apsN64CRCLen)},
			{offset: apsN64CartIDROMOffset, data: field(apsN64InfoCartID, apsN64CartIDLen)},
		}

		b = b[apsN64InfoLen:]
	default:
		return nil, fmt.Errorf("%w: unknown header type %d", ErrInvalidPatch, headerType)
	}

	p.size = int64(binary.LittleEndian.Uint32(b))

	records, err := parseAPSN64Records(b[apsN64OffsetLen:])
	if err != nil {
		return nil, err
	}

	p.segments = flatten(records)

	return p, nil
}

func parseAPSN64Records(b []byte) ([]segment, error) {
	var records []segment

	for len(b) > 0 {
		if len(b) < apsN64OffsetLen+1 {
			return nil, fmt.Errorf("%w: truncated record", ErrInvalidPatch)
		}

		offset := int64(binary.LittleEndian.Uint32(b))
		size := int(b[apsN64OffsetLen])
		b = b[apsN64OffsetLen+1:]

		if size != 0 {
			if len(b) < size {
				return nil, fmt.Errorf("%w: truncated record", ErrInvalidPatch)
			}

			records = append(records, segment{offset: offset, end: offset + int64(size), data: b[:size:size]})
			b = b[size:]

			continue
		}

		if len(b) < apsN64RunLen {
			return nil, fmt.Errorf("%w: truncated record", ErrInvalidPatch)
		}

		// An empty run has no effect.
		if size = int(b[1]); size != 0 {
			records = append(records, segment{offset: offset, end: offset + int64(size), fill: b[0]})
		}

		b = b[apsN64RunLen:]
	}

	return records, nil
}

// Description returns the description of the patch. Its encoding isn't defined.
func (p *APSN64) Description() string { return p.description }

// TargetSize returns the size of the patched data.
func (p *APSN64) TargetSize() int64 { return p.size }

// SkipValidation returns a copy of the patch that doesn't check the cart ID and
// CRC of the source before applying it. A source in a different byte order is
// still converted.
func (p *APSN64) SkipValidation() *APSN64 {
	r := *p
	r.skipValidation = true

	return &r
}

// Apply implements the Patch interface. The source is truncated or padded with
// zeros to the size of the patched data, and records beyond that are ignored.
// Unless disabled with SkipValidation, a source with the wrong cart ID or CRC is
// reported by the returned reader as soon as it reaches them.
//
// A patch created from an N64 ROM is applied to a ROM in any of the three byte
// orders, big-endian (.z64), byte-swapped (.v64) or little-endian (.n64), and
// the patched data is in the same byte order as the source. The byte order is
// found from the start of the source, as whichever has the cart ID and CRC that
// the patch checks, or failing that the one the patch records. Any incomplete
// group of four bytes at the end is left as it is.
func (p *APSN64) Apply(source io.Reader) io.Reader {
	return &lazyReader{start: func() io.Reader {
		o, source, err := p.byteOrder(source)
		if err != nil {
			return &stream{next: func([]byte) (int, error) { return 0, err }}
		}

		if o.identity() {
			return p.apply(source)
		}

		return newSwapReader(p.apply(newSwapReader(source, o)), o.inverse())
	}}
}

// apply applies the patch to a source in the byte order it was made for.
func (p *APSN64) apply(source io.Reader) io.Reader {
	var v *validator
	if p.checks != nil && !p.skipValidation {
		v = &validator{r: source, size: -1, checks: p.checks}
		source = v
	}

	r := &overlayReader{source: &paddedSource{r: source}, segments: p.segments, limit: p.size}

	next := func(b []byte) (int, error) {
		n, err := r.next(b)
		if !errors.Is(err, io.EOF) || v == nil {
			return n, err
		}

		// The output is too short to have read all of the checked bytes.
		end := apsN64CartIDROMOffset + apsN64CartIDLen
		if v.pos < int64(end) {
			if _, err := io.CopyN(io.Discard, v, int64(end)-v.pos); err != nil {
				return n, sourceError(err)
			}

			if v.err != nil {
				return n, v.err
			}
		}

		return n, io.EOF
	}

	return &stream{next: next}
}

func parseAPSGBA(b []byte) (*APSGBA, error) {
	if !isAPSGBA(b) {
		return nil, fmt.Errorf("%w: wrong size", ErrInvalidPatch)
	}

	p := &APSGBA{
		sourceSize: int64(binary.LittleEndian.Uint32(b[len(apsGBAMagic):])),
		targetSize: int64(binary.LittleEndian.Uint32(b[len(apsGBAMagic)+4:])),
	}

	for b = b[apsGBAHeaderLen:]; len(b) > 0; b = b[apsGBARecordLen:] {
		p.records = append(p.records, apsGBARecord{
			offset:      int64(binary.LittleEndian.Uint32(b)),
			sourceCRC16: binary.LittleEndian.Uint16(b[4:]),
			targetCRC16: binary.LittleEndian.Uint16(b[6:]),
			xor:         b[8:apsGBARecordLen:apsGBARecordLen],
		})
	}

	slices.SortStableFunc(p.records, func(a, b apsGBARecord) int { return cmp.Compare(a.offset, b.offset) })

	for i := 1; i < len(p.records); i++ {
		if p.records[i].offset < p.records[i-1].offset+apsGBABlockLen {
			return nil, fmt.Errorf("%w: overlapping records", ErrInvalidPatch)
		}
	}

	return p, nil
}

// SourceSize returns the size of the file the patch applies to.
func (p *APSGBA) SourceSize() int64 { return p.sourceSize }

// TargetSize returns the size of the patched data.
func (p *APSGBA) TargetSize() int64 { return p.targetSize }

// SkipValidation returns a copy of the patch that doesn't check the size of the
// source or the checksums of the blocks it changes.
func (p *APSGBA) SkipValidation() *APSGBA {
	r := *p
	r.skipValidation = true

	return &r
}

// Apply implements the Patch interface. Each block that the patch changes is
// checked before any of it is returned, so a mismatch is reported as soon as it
// is reached. The size of the source can only be checked once it has all been
// read, so is reported by the final Read instead of io.EOF. The source is
// truncated or padded with zeros to the size of the patched data.
func (p *APSGBA) Apply(source io.Reader) io.Reader {
	r := &apsGBAReader{
		patch:   p,
		source:  &paddedSource{r: source},
		records: p.records,
	}

	return &stream{next: r.next}
}

type apsGBAReader struct {
	patch   *APSGBA
	source  *paddedSource
	records []apsGBARecord
	pos     int64 // of both the source and the output
	block   []byte
	pending []byte // patched data still to be read
}

func (r *apsGBAReader) next(p []byte) (int, error) {
	validate := !r.patch.skipValidation

	switch {
	case len(r.pending) > 0:
		n := copy(p, r.pending)
		r.pending = r.pending[n:]

		return n, nil
	case len(r.records) > 0 && r.records[0].offset == r.pos:
		return 0, r.patchBlock()
	case r.pos < r.patch.targetSize:
		return r.passThrough(p)
	case validate && len(r.records) > 0:
		// Records past the end of the output are still checked.
		n, err := io.CopyN(io.Discard, r.source, r.records[0].offset-r.pos)
		r.pos += n

		return 0, sourceError(err)
	case validate:
		return 0, r.finish()
	default:
		return 0, io.EOF
	}
}

// passThrough copies the source up to the next record or the end of the output.
func (r *apsGBAReader) passThrough(p []byte) (int, error) {
	end := r.patch.targetSize
	if len(r.records) > 0 {
		end = min(end, r.records[0].offset)
	}

	n, err := r.source.Read(clamp(p, end-r.pos))
	r.pos += int64(n)

	return n, sourceError(err)
}

// finish reads the rest of the source to check its size, returning io.EOF if it
// matches.
func (r *apsGBAReader) finish() error {
	if err := r.source.drain(); err != nil {
		return sourceError(err)
	}

	if r.source.size != r.patch.sourceSize {
		return ErrSourceSize
	}

	return io.EOF
}

// patchBlock applies the next record, checking the block before and after.
// Checksums only cover the part of a block within the file, while the rest of
// the source reads as zeros.
func (r *apsGBAReader) patchBlock() error {
	record := r.records[0]
	r.records = r.records[1:]

	if r.block == nil {
		r.block = make([]byte, apsGBABlockLen)
	}

	if _, err := io.ReadFull(r.source, r.block); err != nil {
		return sourceError(err)
	}

	validate := !r.patch.skipValidation
	inSource := min(max(r.source.size-r.pos, 0), apsGBABlockLen)

	if validate && crc16(r.block[:inSource]) != record.sourceCRC16 {
		return fmt.Errorf("%w: block at offset %#x", ErrSourceChecksum, r.pos)
	}

	for i, x := range record.xor {
		r.block[i] ^= x
	}

	inTarget := min(max(r.patch.targetSize-r.pos, 0), apsGBABlockLen)

	if validate && crc16(r.block[:inTarget]) != record.targetCRC16 {
		return fmt.Errorf("%w: block at offset %#x", ErrTargetChecksum, r.pos)
	}

	r.pending = r.block[:inTarget]
	r.pos += apsGBABlockLen

	return nil
}

// crc16 is CRC-16/CCITT-FALSE.
func crc16(b []byte) uint16 {
	crc := uint16(crc16Init)

	for _, c := range b {
		crc ^= uint16(c) << 8

		for range 8 {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ crc16Poly
			} else {
				crc <<= 1
			}
		}
	}

	return crc
}
