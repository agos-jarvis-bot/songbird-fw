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

// FlowEndEvent is emitted by the Go sweeper when an expired Flow is reaped
// (DD §6, §9: FLOW_END is never emitted from BPF).
type FlowEndEvent struct {
	TimestampNs uint64
	PolicyGen   uint32
	RulesetID   uint16
	RuleIdx     uint16
	Proto       uint8
	Src         [16]byte
	Dst         [16]byte
	Sport       uint16
	Dport       uint16
	Packets     uint64
	Bytes       uint64
}

// SweepCTMain walks ctMain, deletes expired entries (both ORIG and REPLY via
// peer), and invokes emit once per expired Flow with aggregated packet/byte
// counters. Returns the number of expired Flows reaped.
func SweepCTMain(ctMain *ebpf.Map, nowNs uint64, timeouts FlowTimeouts, emit func(FlowEndEvent)) (int, error) {
	type expiredItem struct {
		key   songbirdCtKey
		entry songbirdCtEntry
	}

	var expired []expiredItem
	var k songbirdCtKey
	var v songbirdCtEntry
	iter := ctMain.Iterate()
	for iter.Next(&k, &v) {
		// Emit FLOW_END once per Flow (from the ORIG direction entry).
		if v.Flags&CTFlagReply != 0 {
			continue
		}
		if timeouts.IsExpired(v.LastSeenNs, nowNs, v.State, k.Proto, v.Flags) {
			expired = append(expired, expiredItem{key: k, entry: v})
		}
	}
	if err := iter.Err(); err != nil {
		return 0, err
	}

	reaped := 0
	for _, item := range expired {
		pkts := item.entry.Packets
		bytes := item.entry.Bytes
		var peerVal songbirdCtEntry
		if err := ctMain.Lookup(item.entry.Peer, &peerVal); err == nil {
			pkts += peerVal.Packets
			bytes += peerVal.Bytes
		}
		_ = ctMain.Delete(item.key)
		_ = ctMain.Delete(item.entry.Peer)
		if emit != nil {
			emit(FlowEndEvent{
				TimestampNs: nowNs,
				PolicyGen:   item.entry.PolicyGen,
				RulesetID:   item.entry.RulesetId,
				RuleIdx:     item.entry.RuleIdx,
				Proto:       item.key.Proto,
				Src:         item.key.Saddr,
				Dst:         item.key.Daddr,
				Sport:       item.key.Sport,
				Dport:       item.key.Dport,
				Packets:     pkts,
				Bytes:       bytes,
			})
		}
		reaped++
	}
	return reaped, nil
}
