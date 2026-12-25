package bpf

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
)

// Conntrack state constants mirroring bpf/c/types.h (DD §6).
const (
	CTStateSynSent     uint8 = 1
	CTStateSynRecv     uint8 = 2
	CTStateEstablished uint8 = 3
	CTStateFinWait     uint8 = 4
	CTStateClose       uint8 = 5

	CTFlagReply     uint8 = 1 << 0
	CTFlagSeenReply uint8 = 1 << 1

	EventKindFlowNew  uint8 = 1
	EventKindFlowDrop uint8 = 2
	EventKindFlowEnd  uint8 = 3

	MiscEventsLost    uint32 = 0
	MiscSNATExhausted uint32 = 1
	MiscCTFull        uint32 = 2
)

// FlowTimeouts holds configurable conntrack timeouts (R-045.2).
type FlowTimeouts struct {
	TCPEstablished   time.Duration
	TCPHandshake     time.Duration
	TCPClosing       time.Duration
	UDP              time.Duration
	UDPBidirectional time.Duration
	ICMP             time.Duration
}

// DefaultFlowTimeouts returns the default timeouts mandated by R-045.2.
func DefaultFlowTimeouts() FlowTimeouts {
	return FlowTimeouts{
		TCPEstablished:   3600 * time.Second,
		TCPHandshake:     30 * time.Second,
		TCPClosing:       10 * time.Second,
		UDP:              60 * time.Second,
		UDPBidirectional: 180 * time.Second,
		ICMP:             30 * time.Second,
	}
}

// TimeoutFor returns the effective timeout for a conntrack entry.
func (t FlowTimeouts) TimeoutFor(state, proto, flags uint8) time.Duration {
	switch proto {
	case 6: // TCP
		switch state {
		case CTStateSynSent, CTStateSynRecv:
			return t.TCPHandshake
		case CTStateFinWait, CTStateClose:
			return t.TCPClosing
		default:
			return t.TCPEstablished
		}
	case 1: // ICMP
		return t.ICMP
	default: // UDP, and protocols without states of their own
		if flags&CTFlagSeenReply != 0 {
			return t.UDPBidirectional
		}
		return t.UDP
	}
}

// IsExpired reports whether an entry with lastSeenNs is expired at nowNs.
func (t FlowTimeouts) IsExpired(lastSeenNs, nowNs uint64, state, proto, flags uint8) bool {
	if nowNs <= lastSeenNs {
		return false
	}
	tmo := t.TimeoutFor(state, proto, flags)
	if tmo <= 0 {
		return false
	}
	return nowNs-lastSeenNs > uint64(tmo.Nanoseconds()) // #nosec G115 -- tmo > 0 checked above
}

// FlowEndEvent is emitted when an expired Flow is reaped by the Go sweeper
// (Reason = SB_DROP_NONE / 0 for timeout) or terminated by a policy change
// (Reason = SB_DROP_POLICY_CHANGE / 13, ADR-0004, R-054).
type FlowEndEvent struct {
	TimestampNs uint64
	PolicyGen   uint32
	RulesetID   uint16
	RuleIdx     uint16
	Reason      uint16
	Proto       uint8
	Src         [16]byte
	Dst         [16]byte
	Sport       uint16
	Dport       uint16
	Packets     uint64
	Bytes       uint64
}

// FlowEndReasonTimeout is the wire reason value carried by timeout FLOW_END events (DD §10).
const FlowEndReasonTimeout uint16 = 0

// underPressure shortens the timeouts when a table fills up, so that idle Flows make
// room: by nothing up to 60 % of its capacity, to a third when it is full. pf does
// the same with its adaptive timeouts.
func (t FlowTimeouts) underPressure(entries, capacity int) FlowTimeouts {
	start, end := 0.6*float64(capacity), 1.2*float64(capacity)
	if float64(entries) <= start {
		return t
	}
	factor := (end - float64(entries)) / (end - start)
	for _, d := range []*time.Duration{&t.TCPEstablished, &t.TCPHandshake, &t.TCPClosing, &t.UDP, &t.UDPBidirectional, &t.ICMP} {
		*d = time.Duration(float64(*d) * factor)
	}
	return t
}

// SweepCTMain ends the expired Flows of ct_main: it deletes both entries and calls
// emit once per Flow, with the packets and bytes of both directions. When more than
// 60 % of the table is still in use after that, a second pass applies shorter
// timeouts (ADR-0023). It returns the number of Flows that ended.
//
// A Flow is as old as the last packet of either direction, and the most advanced
// closing state counts for both. The data plane uses the same rule (sb_ct_alive).
func SweepCTMain(ctMain *ebpf.Map, nowNs uint64, timeouts FlowTimeouts, emit func(FlowEndEvent)) (int, error) {
	ended, _, err := sweepCTMain(ctMain, nowNs, timeouts, emit)
	return ended, err
}

// sweepCTMain also returns the number of entries that are left.
func sweepCTMain(ctMain *ebpf.Map, nowNs uint64, timeouts FlowTimeouts, emit func(FlowEndEvent)) (ended, left int, err error) {
	entry := func(v *songbirdCtEntry) *songbirdCtEntry { return v }
	ended, left, err = sweepCT(ctMain, entry, nowNs, timeouts, emit)
	if err != nil {
		return ended, left, err
	}
	short := timeouts.underPressure(left, int(ctMain.MaxEntries()))
	if short == timeouts {
		return ended, left, nil
	}
	more, left, err := sweepCT(ctMain, entry, nowNs, short, emit)
	return ended + more, left, err
}

// SweepCTPending does the same for ct_pending, without the second pass: Flows that
// their originator has not confirmed (ADR-0022), such as refused connections, one-way
// UDP and single requests, and Flows that wait for room in ct_main. Each had a
// FLOW_NEW event and must get its FLOW_END.
func SweepCTPending(ctPending *ebpf.Map, nowNs uint64, timeouts FlowTimeouts, emit func(FlowEndEvent)) (int, error) {
	ended, _, err := sweepCT(ctPending, func(v *songbirdCtPendingEntry) *songbirdCtEntry { return &v.E }, nowNs, timeouts, emit)
	return ended, err
}

// sweepBatch is the number of entries read with one system call. It must be larger
// than any hash bucket.
const sweepBatch = 4096

// sweepCT makes one pass over a conntrack map with values of type V; entry returns
// the ct_entry inside a value. left is the number of entries that remain; if only one
// direction of a Flow was closing, the other one may be counted although it is gone.
//
// It reads the map in batches: bucket by bucket, so that packets which add and
// delete entries meanwhile cannot make it start again or see an entry twice.
func sweepCT[V any](m *ebpf.Map, entry func(*V) *songbirdCtEntry, nowNs uint64, timeouts FlowTimeouts, emit func(FlowEndEvent)) (ended, left int, err error) {
	keys := make([]songbirdCtKey, sweepBatch)
	values := make([]V, sweepBatch)
	var cursor ebpf.MapBatchCursor
	for {
		n, err := m.BatchLookup(&cursor, keys, values, nil)
		last := errors.Is(err, ebpf.ErrKeyNotExist)
		if err != nil && !last {
			return ended, left, fmt.Errorf("read %s: %w", m, err)
		}
		for i := range n {
			// Look closer only if this direction alone is silent for long enough. If
			// the Flow has expired, at least the entry with the most advanced state
			// passes this test.
			v := entry(&values[i])
			if !timeouts.IsExpired(v.LastSeenNs, nowNs, v.State, keys[i].Proto, v.Flags) {
				left++
				continue
			}
			alive, ev, err := endExpired(m, entry, keys[i], nowNs, timeouts)
			if err != nil {
				return ended, left, err
			}
			if alive {
				left++
			}
			if ev == nil {
				continue
			}
			ended++
			if emit != nil {
				emit(*ev)
			}
		}
		if last {
			return ended, left, nil
		}
	}
}

// endExpired deletes the Flow that key belongs to, if it has expired, and returns its
// event; alive means that it has not expired. It reads the Flow again: since the
// batch was read, a packet may have used it, the data plane may have ended it, or a
// new Flow may have taken its place. The other direction can be missing, because
// ct_pending evicts single entries.
func endExpired[V any](m *ebpf.Map, entry func(*V) *songbirdCtEntry, key songbirdCtKey, nowNs uint64, timeouts FlowTimeouts) (alive bool, ev *FlowEndEvent, err error) {
	var a, b V
	if err := m.Lookup(key, &a); errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil, nil
	} else if err != nil {
		return false, nil, fmt.Errorf("read %s: %w", m, err)
	}
	e := *entry(&a)
	lastSeen, flags := e.LastSeenNs, e.Flags
	err = m.Lookup(e.Peer, &b)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil, fmt.Errorf("read %s: %w", m, err)
	}
	// The state of this entry is enough: when a connection closes, the entry in the
	// most advanced state passes the first test of sweepCT itself.
	hasPeer := err == nil
	if hasPeer {
		pe := entry(&b)
		lastSeen = max(lastSeen, pe.LastSeenNs)
		flags |= pe.Flags
	}
	if !timeouts.IsExpired(lastSeen, nowNs, e.State, key.Proto, flags) {
		return true, nil, nil
	}

	// Whoever deletes the first entry sends the event, so there is only one.
	if err := m.LookupAndDelete(key, &a); errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil, nil
	} else if err != nil {
		return false, nil, fmt.Errorf("delete from %s: %w", m, err)
	}
	e = *entry(&a)
	packets, bytes := e.Packets, e.Bytes
	if hasPeer {
		err := m.LookupAndDelete(e.Peer, &b)
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil, fmt.Errorf("delete from %s: %w", m, err)
		}
		if err == nil {
			packets += entry(&b).Packets
			bytes += entry(&b).Bytes
		}
	}
	orig := key // the event has the tuple of the originator, like FLOW_NEW
	if e.Flags&CTFlagReply != 0 {
		orig = e.Peer
	}
	return false, &FlowEndEvent{
		TimestampNs: nowNs,
		PolicyGen:   e.PolicyGen,
		RulesetID:   e.RulesetId,
		RuleIdx:     e.RuleIdx,
		Reason:      FlowEndReasonTimeout,
		Proto:       orig.Proto,
		Src:         orig.Saddr,
		Dst:         orig.Daddr,
		Sport:       orig.Sport,
		Dport:       orig.Dport,
		Packets:     packets,
		Bytes:       bytes,
	}, nil
}
