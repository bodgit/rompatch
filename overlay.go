package rompatch

import (
	"bytes"
	"cmp"
	"container/heap"
	"errors"
	"fmt"
	"io"
	"slices"
)

// segment replaces the bytes from offset up to end, with data if it is set,
// otherwise with fill.
type segment struct {
	offset, end int64
	data        []byte
	fill        byte
}

func (s segment) slice(from, to int64) segment {
	out := segment{offset: from, end: to, fill: s.fill}
	if s.data != nil {
		out.data = s.data[from-s.offset : to-s.offset]
	}

	return out
}

// read fills p from the segment, starting at the given offset in the output.
func (s segment) read(p []byte, offset int64) int {
	p = clamp(p, s.end-offset)

	if s.data != nil {
		return copy(p, s.data[offset-s.offset:])
	}

	for i := range p {
		p[i] = s.fill
	}

	return len(p)
}

// recordHeap is a heap of record indices with the most recent record on top.
type recordHeap []int

func (h *recordHeap) Len() int           { return len(*h) }
func (h *recordHeap) Less(i, j int) bool { return (*h)[i] > (*h)[j] }
func (h *recordHeap) Swap(i, j int)      { (*h)[i], (*h)[j] = (*h)[j], (*h)[i] }

func (h *recordHeap) Push(x any) {
	if i, ok := x.(int); ok {
		*h = append(*h, i)
	}
}

func (h *recordHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]

	return x
}

// flatten turns records, which can be in any order and overlap, into sorted
// segments that don't overlap. Where records overlap the later one wins.
func flatten(records []segment) []segment {
	order := make([]int, len(records))
	bounds := make([]int64, 0, 2*len(records))

	for i, r := range records {
		order[i] = i

		bounds = append(bounds, r.offset, r.end)
	}

	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Compare(records[a].offset, records[b].offset)
	})
	slices.Sort(bounds)
	bounds = slices.Compact(bounds)

	var (
		segments []segment
		active   recordHeap
		last     = -1 // the record that produced the last segment
	)

	// Between each pair of bounds the same records are in effect, the most
	// recent of which provides the data.
	for i := 0; i+1 < len(bounds); i++ {
		from, to := bounds[i], bounds[i+1]

		for len(order) > 0 && records[order[0]].offset <= from {
			heap.Push(&active, order[0])
			order = order[1:]
		}

		for len(active) > 0 && records[active[0]].end <= from {
			heap.Pop(&active)
		}

		if len(active) == 0 {
			continue
		}

		if top := active[0]; top == last && segments[len(segments)-1].end == from {
			prev := &segments[len(segments)-1]
			*prev = records[top].slice(prev.offset, to)
		} else {
			segments = append(segments, records[top].slice(from, to))
			last = top
		}
	}

	return segments
}

// overlayReader lays sorted segments over a source. Any negative limit means
// the output isn't truncated.
type overlayReader struct {
	source   io.Reader
	segments []segment
	limit    int64
	offset   int64 // of the output
	consumed int64 // bytes read from source
	drained  bool  // source reached EOF
}

func (r *overlayReader) next(p []byte) (int, error) {
	if r.limit >= 0 {
		if r.offset >= r.limit {
			return 0, io.EOF
		}

		p = clamp(p, r.limit-r.offset)
	}

	if len(r.segments) > 0 && r.segments[0].end <= r.offset {
		r.segments = r.segments[1:]
	}

	if len(r.segments) == 0 {
		return r.readSource(p)
	}

	segment := r.segments[0]
	if segment.offset <= r.offset {
		n := segment.read(p, r.offset)
		r.offset += int64(n)

		return n, nil
	}

	return r.readSource(clamp(p, segment.offset-r.offset))
}

// readSource reads from source at the current offset, or provides padding if
// the source has ended and there are more records.
func (r *overlayReader) readSource(p []byte) (int, error) {
	if !r.drained && r.consumed < r.offset {
		// The bytes replaced by the previous segment
		n, err := io.CopyN(io.Discard, r.source, r.offset-r.consumed)
		r.consumed += n

		switch {
		case errors.Is(err, io.EOF):
			r.drained = true
		case err != nil:
			return 0, sourceError(err)
		}
	}

	if r.drained {
		if len(r.segments) == 0 {
			return 0, io.EOF
		}

		clear(p)
		r.offset += int64(len(p))

		return len(p), nil
	}

	n, err := r.source.Read(p)
	r.offset += int64(n)
	r.consumed += int64(n)

	switch {
	case errors.Is(err, io.EOF):
		r.drained = true
	case err != nil:
		return n, sourceError(err)
	}

	return n, nil
}

// sourceError annotates an error from reading the source, unless it is already
// a verdict on the source from a wrapper around it, or nil.
func sourceError(err error) error {
	if err == nil || errors.Is(err, ErrSourceSize) || errors.Is(err, ErrSourceChecksum) {
		return err
	}

	return fmt.Errorf("rompatch: reading source: %w", err)
}

// check is what a source must contain at offset.
type check struct {
	offset int64
	data   []byte
}

// validator checks a source as it passes through. It sits between the source
// and the reader applying the patch so that it also sees the bytes that are
// discarded because a record replaces them. A mismatch is reported as soon as
// it is read. Any negative size means the size of the source isn't checked.
//
// A mismatch is sticky, as io.CopyN and the like drop an error that comes with
// all of the bytes they asked for.
type validator struct {
	r      io.Reader
	size   int64
	checks []check
	pos    int64
	err    error
}

func (v *validator) Read(p []byte) (int, error) {
	if v.err != nil {
		return 0, v.err
	}

	n, err := v.r.Read(p)

	for _, c := range v.checks {
		start := max(v.pos, c.offset)
		end := min(v.pos+int64(n), c.offset+int64(len(c.data)))

		if start < end && !bytes.Equal(p[start-v.pos:end-v.pos], c.data[start-c.offset:end-c.offset]) {
			v.err = fmt.Errorf("%w: differs at offset %#x", ErrSourceChecksum, c.offset)

			return n, v.err
		}
	}

	v.pos += int64(n)

	if errors.Is(err, io.EOF) && v.short() {
		v.err = ErrSourceSize

		return n, v.err
	}

	return n, err //nolint:wrapcheck
}

// short reports whether a source that has ended is too short.
func (v *validator) short() bool {
	if v.size >= 0 && v.pos != v.size {
		return true
	}

	for _, c := range v.checks {
		if v.pos < c.offset+int64(len(c.data)) {
			return true
		}
	}

	return false
}

// paddedSource reads a source as if it was followed by an endless run of zeros,
// counting how much of it is real.
type paddedSource struct {
	r    io.Reader
	size int64 // bytes read from r
	eof  bool
}

func (s *paddedSource) Read(p []byte) (int, error) {
	if !s.eof {
		n, err := s.r.Read(p)
		s.size += int64(n)

		switch {
		case errors.Is(err, io.EOF):
			s.eof = true
		case err != nil:
			return n, err //nolint:wrapcheck // annotated by whatever reads this
		}

		if n > 0 || !s.eof {
			return n, nil
		}
	}

	clear(p)

	return len(p), nil
}

// drain reads the rest of the source to find its size.
func (s *paddedSource) drain() error {
	if s.eof {
		return nil
	}

	n, err := io.Copy(io.Discard, s.r)
	s.size += n
	s.eof = true

	return err //nolint:wrapcheck // annotated by whatever reads this
}
