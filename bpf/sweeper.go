package bpf

import (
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
	case 17: // UDP
		if flags&CTFlagSeenReply != 0 {
			return t.UDPBidirectional
		}
		return t.UDP
	default: // ICMP and others
		return t.ICMP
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

func closingState(a, b uint8) uint8 {
	if a == CTStateClose || b == CTStateClose {
		return CTStateClose
	}
	if a == CTStateFinWait || b == CTStateFinWait {
		return CTStateFinWait
	}
	return a
}

// SweepCTMain walks ctMain, deletes expired entries (both ORIG and REPLY via
// peer), and invokes emit once per expired Flow with aggregated packet/byte
// counters. Expiry uses the newer last_seen_ns, combined flags, and most
// progressed closing state across both directions so a reply-heavy active Flow
// is never reaped early and a peer RST/FIN shortens the timeout on both sides.
// Returns the number of expired Flows reaped.
func SweepCTMain(ctMain *ebpf.Map, nowNs uint64, timeouts FlowTimeouts, emit func(FlowEndEvent)) (int, error) {
	return sweepCT(ctMain, func(v *songbirdCtEntry) *songbirdCtEntry { return v }, nowNs, timeouts, emit)
}

// SweepCTPending does the same for the Flows that their originator has not
// confirmed (ADR-0022): refused or abandoned connections, one-way UDP, single
// requests. Each had a FLOW_NEW event and must get its FLOW_END.
func SweepCTPending(ctPending *ebpf.Map, nowNs uint64, timeouts FlowTimeouts, emit func(FlowEndEvent)) (int, error) {
	return sweepCT(ctPending, func(v *songbirdCtPendingEntry) *songbirdCtEntry { return &v.E }, nowNs, timeouts, emit)
}

// sweepCT sweeps a conntrack map with values of type V; entry returns the
// ct_entry inside a value.
func sweepCT[V any](m *ebpf.Map, entry func(*V) *songbirdCtEntry, nowNs uint64, timeouts FlowTimeouts, emit func(FlowEndEvent)) (int, error) {
	type expiredItem struct {
		key   songbirdCtKey
		entry songbirdCtEntry
		pkts  uint64
		bytes uint64
	}

	var expired []expiredItem
	var k songbirdCtKey
	var raw V
	iter := m.Iterate()
	for iter.Next(&k, &raw) {
		v := *entry(&raw)
		// Emit FLOW_END once per Flow (from the ORIG direction entry).
		if v.Flags&CTFlagReply != 0 {
			continue
		}
		lastSeen := v.LastSeenNs
		flags := v.Flags
		state := v.State
		pkts := v.Packets
		bytes := v.Bytes
		var peerRaw V
		if err := m.Lookup(v.Peer, &peerRaw); err == nil {
			peerVal := entry(&peerRaw)
			if peerVal.LastSeenNs > lastSeen {
				lastSeen = peerVal.LastSeenNs
			}
			flags |= peerVal.Flags
			state = closingState(state, peerVal.State)
			pkts += peerVal.Packets
			bytes += peerVal.Bytes
		}
		if timeouts.IsExpired(lastSeen, nowNs, state, k.Proto, flags) {
			expired = append(expired, expiredItem{key: k, entry: v, pkts: pkts, bytes: bytes})
		}
	}
	if err := iter.Err(); err != nil {
		return 0, err
	}

	reaped := 0
	for _, item := range expired {
		_ = m.Delete(item.key)
		_ = m.Delete(item.entry.Peer)
		if emit != nil {
			emit(FlowEndEvent{
				TimestampNs: nowNs,
				PolicyGen:   item.entry.PolicyGen,
				RulesetID:   item.entry.RulesetId,
				RuleIdx:     item.entry.RuleIdx,
				Reason:      FlowEndReasonTimeout,
				Proto:       item.key.Proto,
				Src:         item.key.Saddr,
				Dst:         item.key.Daddr,
				Sport:       item.key.Sport,
				Dport:       item.key.Dport,
				Packets:     item.pkts,
				Bytes:       item.bytes,
			})
		}
		reaped++
	}
	return reaped, nil
}
