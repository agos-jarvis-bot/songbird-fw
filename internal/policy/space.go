package policy

import (
	"cmp"
	"encoding/binary"
	"math/bits"
	"slices"

	"github.com/songbird-fw/songbird-fw/internal/compile"
)

// A box is a piece of traffic with one result: every source in Src, to every
// destination in Dst, with every service in Service.
type box struct {
	src, dst, service compile.Set
	result            result
}

// class is a group of numbers that no box tells apart: they are in the same boxes.
type class struct {
	set   compile.Set
	boxes []uint64 // bit n: in box n
}

// classes splits the numbers from 0 to last by the sets.
func classes(sets []compile.Set, last uint32) []class {
	// At every edge some boxes begin or end.
	type edge struct {
		at  uint64
		box int
	}
	edges := []edge{{0, -1}}
	for n, s := range sets {
		for _, r := range s {
			edges = append(edges, edge{uint64(r.Lo), n}, edge{uint64(r.Hi) + 1, n})
		}
	}
	slices.SortFunc(edges, func(a, b edge) int { return cmp.Compare(a.at, b.at) })
	words := (len(sets) + 63) / 64
	current := make([]uint64, words)
	key := make([]byte, 8*words)
	index := map[string]int{}
	var out []class
	for i := 0; i < len(edges); {
		at := edges[i].at
		for ; i < len(edges) && edges[i].at == at; i++ {
			if n := edges[i].box; n >= 0 {
				current[n/64] ^= 1 << (n % 64)
			}
		}
		if at > uint64(last) {
			break
		}
		end := uint64(last)
		if i < len(edges) {
			end = min(end, edges[i].at-1)
		}
		for w, v := range current {
			binary.LittleEndian.PutUint64(key[8*w:], v)
		}
		n, known := index[string(key)]
		if !known {
			n = len(out)
			index[string(key)] = n
			out = append(out, class{boxes: slices.Clone(current)})
		}
		out[n].set = append(out[n].set, compile.Range{Lo: uint32(at), Hi: uint32(end)}) // #nosec G115 -- at most last
	}
	return out
}

// space is the traffic split into classes, one list per dimension.
type space struct {
	src, dst, service []class
	words             int
}

const lastService = 1<<24 - 1

func newSpace(boxes []box) *space {
	column := func(of func(box) compile.Set) []compile.Set {
		out := make([]compile.Set, len(boxes))
		for i, b := range boxes {
			out[i] = of(b)
		}
		return out
	}
	return &space{
		src:     classes(column(func(b box) compile.Set { return b.src }), 1<<32-1),
		dst:     classes(column(func(b box) compile.Set { return b.dst }), 1<<32-1),
		service: classes(column(func(b box) compile.Set { return b.service }), lastService),
		words:   (len(boxes) + 63) / 64,
	}
}

// each calls visit for every combination of classes that can differ from "in no box",
// with the numbers of the boxes that contain it, in order. visit must not keep the
// slice.
func (s *space) each(visit func(src, dst, service int, boxes []int)) {
	both := make([]uint64, s.words)
	var candidates, found []int
	for i := range s.src {
		for j := range s.dst {
			candidates = candidates[:0]
			for w := range both {
				for v := s.src[i].boxes[w] & s.dst[j].boxes[w]; v != 0; v &= v - 1 {
					candidates = append(candidates, 64*w+bits.TrailingZeros64(v))
				}
			}
			if len(candidates) == 0 {
				continue
			}
			for k := range s.service {
				found = found[:0]
				for _, n := range candidates {
					if s.service[k].boxes[n/64]&(1<<(n%64)) != 0 {
						found = append(found, n)
					}
				}
				if len(found) > 0 {
					visit(i, j, k, found)
				}
			}
		}
	}
}

// cells collects combinations of classes and joins them into few boxes.
type cells map[[2]int][]int // source and destination class -> service classes, in order

func (c cells) add(src, dst, service int) {
	k := [2]int{src, dst}
	c[k] = append(c[k], service)
}

// boxes joins destinations that have the same services from one source, then sources
// that have the same destinations and services.
func (c cells) boxes(s *space) []box {
	type part struct{ dsts, services []int }
	union := func(all []class, which []int) compile.Set {
		var out compile.Set
		for _, n := range which {
			out = append(out, all[n].set...)
		}
		return compile.NewSet(out...)
	}
	list := func(of []int) string {
		var b []byte
		for _, n := range of {
			b = binary.AppendUvarint(b, uint64(n)) // #nosec G115 -- an index
		}
		return string(b)
	}

	bySource := map[int]map[string]*part{}
	keys := make([][2]int, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [2]int) int { return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1])) })
	for _, k := range keys {
		if bySource[k[0]] == nil {
			bySource[k[0]] = map[string]*part{}
		}
		services := c[k]
		p := bySource[k[0]][list(services)]
		if p == nil {
			p = &part{services: services}
			bySource[k[0]][list(services)] = p
		}
		p.dsts = append(p.dsts, k[1])
	}

	type joined struct {
		part
		srcs []int
	}
	byRest := map[string]*joined{}
	for src := range s.src {
		for _, p := range bySource[src] {
			key := list(p.dsts) + "/" + list(p.services)
			if byRest[key] == nil {
				byRest[key] = &joined{part: *p}
			}
			byRest[key].srcs = append(byRest[key].srcs, src)
		}
	}
	var out []box
	for _, j := range byRest {
		out = append(out, box{src: union(s.src, j.srcs), dst: union(s.dst, j.dsts), service: union(s.service, j.services)})
	}
	slices.SortFunc(out, func(a, b box) int {
		return cmp.Or(compareSets(a.src, b.src), compareSets(a.dst, b.dst), compareSets(a.service, b.service))
	})
	return out
}

func compareSets(a, b compile.Set) int {
	return slices.CompareFunc(a, b, func(x, y compile.Range) int {
		return cmp.Or(cmp.Compare(x.Lo, y.Lo), cmp.Compare(x.Hi, y.Hi))
	})
}
