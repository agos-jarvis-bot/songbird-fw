//go:build linux

package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
)

// FlowEvent is the decoded ring-buffer event record emitted by the data plane.
type FlowEvent struct {
	TimestampNs uint64
	PolicyGen   uint32
	RulesetID   uint16
	RuleIdx     uint16
	InIf        uint16
	Reason      uint16
	Kind        uint8
	Proto       uint8
	Src         [16]byte
	Dst         [16]byte
	Sport       uint16
	Dport       uint16
	Packets     uint64
	Bytes       uint64
}

// DecodeFlowEvent decodes a raw ring-buffer sample into a FlowEvent.
func DecodeFlowEvent(raw []byte) (FlowEvent, error) {
	var wire songbirdFlowEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &wire); err != nil {
		return FlowEvent{}, err
	}
	return FlowEvent{
		TimestampNs: wire.TsNs,
		PolicyGen:   wire.PolicyGen,
		RulesetID:   wire.RulesetId,
		RuleIdx:     wire.RuleIdx,
		InIf:        wire.InIf,
		Reason:      wire.Reason,
		Kind:        wire.Kind,
		Proto:       wire.Proto,
		Src:         wire.Saddr,
		Dst:         wire.Daddr,
		Sport:       wire.Sport,
		Dport:       wire.Dport,
		Packets:     wire.Packets,
		Bytes:       wire.Bytes,
	}, nil
}

// Dataplane wraps the loaded production Songbird eBPF programs and maps.
type Dataplane struct {
	spec *ebpf.CollectionSpec
	objs songbirdObjects
}

// DefaultMaxFlows is the number of connections that R-048 asks for.
const DefaultMaxFlows = 1 << 20

// Options changes the size of the data plane. The zero value has the defaults.
type Options struct {
	// MaxFlows is the number of Flows that fit in ct_main; 0 means DefaultMaxFlows.
	// The memory is reserved at start: about 430 MB for the default, in proportion
	// for other values. When the table is full, nothing in it breaks; more Flows
	// work from ct_pending, which has room for 65 536 (ADR-0023).
	MaxFlows uint32
}

// Load removes the memlock rlimit and loads the Songbird eBPF objects into the kernel.
func Load(opts Options) (*Dataplane, error) {
	if opts.MaxFlows == 0 {
		opts.MaxFlows = DefaultMaxFlows
	}
	if opts.MaxFlows > math.MaxUint32/2 {
		return nil, fmt.Errorf("MaxFlows %d is too large: the limit is %d", opts.MaxFlows, math.MaxUint32/2)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}
	spec, err := loadSongbird()
	if err != nil {
		return nil, fmt.Errorf("load songbird spec: %w", err)
	}
	spec.Maps["ct_main"].MaxEntries = 2 * opts.MaxFlows // one entry per direction
	dp := &Dataplane{spec: spec}
	if err := spec.LoadAndAssign(&dp.objs, nil); err != nil {
		return nil, fmt.Errorf("load songbird objects: %w", err)
	}
	return dp, nil
}

// Close releases all loaded eBPF programs and maps.
func (d *Dataplane) Close() error {
	return d.objs.Close()
}

// EventsMap returns the ring-buffer map for consuming FLOW_NEW / FLOW_DROP events.
func (d *Dataplane) EventsMap() *ebpf.Map {
	return d.objs.Events
}

// RegisterInterface maps (physIfindex, vlanID) -> logicalIf in `if_logical`.
func (d *Dataplane) RegisterInterface(physIfindex uint32, vlanID, logicalIf uint16) error {
	k := songbirdIfLogicalKey{
		PhysIfindex: physIfindex,
		VlanId:      vlanID,
	}
	return d.objs.IfLogical.Put(k, logicalIf)
}

// LocalInConfig configures Management Services (allowAccess) and System Services
// admitted on a logical Interface without a Policy (R-056, R-058, #19, #41).
type LocalInConfig struct {
	HTTPSPort  uint16 // 0 = default 443
	SSHPort    uint16 // 0 = default 22
	AllowPing  bool
	AllowHTTPS bool
	AllowSSH   bool
	DHCPActive bool
	DNSActive  bool
	NTPActive  bool
}

func b2u8(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// SetLocalInConfig writes the local-in policy for logicalIf into `local_in_map`.
func (d *Dataplane) SetLocalInConfig(logicalIf uint16, cfg LocalInConfig) error {
	wire := songbirdLocalInCfg{
		HttpsPort:  cfg.HTTPSPort,
		SshPort:    cfg.SSHPort,
		AllowPing:  b2u8(cfg.AllowPing),
		AllowHttps: b2u8(cfg.AllowHTTPS),
		AllowSsh:   b2u8(cfg.AllowSSH),
		DhcpActive: b2u8(cfg.DHCPActive),
		DnsActive:  b2u8(cfg.DNSActive),
		NtpActive:  b2u8(cfg.NTPActive),
	}
	return d.objs.LocalInMap.Put(uint32(logicalIf), wire)
}

// RegisterLocalIPv4 registers one of the firewall's own IPv4 addresses in `local_addrs`.
func (d *Dataplane) RegisterLocalIPv4(ip [4]byte, ownerIf uint16) error {
	k := songbirdLocalAddrKey{
		Addr: classify.IPv4Mapped(ip[0], ip[1], ip[2], ip[3]),
	}
	return d.objs.LocalAddrs.Put(k, ownerIf)
}

// LoadGeneration writes comp into the slot of generation seq, which must not be the
// slot in use. SetActiveGen(seq) then puts it into effect.
//
// The tables are installed one by one, so the slot is unusable until the last one:
// without gen_rulesets every packet is dropped. Deleting it also waits for packets
// that still read the slot from the time it was active.
func (d *Dataplane) LoadGeneration(seq uint32, comp *classify.Compiled) error {
	slot := genSlot(seq)
	var active songbirdGenCtlVal
	if err := d.objs.GenCtl.Lookup(uint32(0), &active); err != nil {
		return fmt.Errorf("read gen_ctl: %w", err)
	}
	if active.GenSeq != 0 && genSlot(active.GenSeq) == slot {
		return fmt.Errorf("generation %d would overwrite the active generation %d (same slot %d)", seq, active.GenSeq, slot)
	}
	if err := d.objs.GenRulesets.Delete(slot); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("clear gen_rulesets[%d]: %w", slot, err)
	}

	install := func(name string, outer *ebpf.Map, fill func(m *ebpf.Map) error) error {
		inner, err := ebpf.NewMap(d.spec.Maps[name].InnerMap)
		if err != nil {
			return fmt.Errorf("create inner map %s: %w", name, err)
		}
		defer func() { _ = inner.Close() }()
		if err := fill(inner); err != nil {
			return fmt.Errorf("fill %s: %w", name, err)
		}
		if err := outer.Put(slot, inner); err != nil {
			return fmt.Errorf("install %s[%d]: %w", name, slot, err)
		}
		return nil
	}

	if err := install("gen_lpm_policy", d.objs.GenLpmPolicy, func(m *ebpf.Map) error {
		for _, e := range comp.LPM {
			k := songbirdLpmPolicyKey{
				Prefixlen: uint32(32 + e.Prefix.Bits()), // #nosec G115 -- 32..160
				RulesetId: e.RulesetID,
				Dir:       e.Dir,
				Addr:      e.Prefix.Addr().As16(),
			}
			if err := m.Put(k, songbirdBitmap{W: e.Bitmap}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}

	putPortTable := func(m *ebpf.Map, tbl []uint16) error {
		keys := make([]uint32, len(tbl))
		for i := range keys {
			keys[i] = uint32(i) // #nosec G115 -- <= 65535
		}
		if _, err := m.BatchUpdate(keys, tbl, nil); err != nil {
			for i, v := range tbl {
				if err := m.Put(uint32(i), v); err != nil { // #nosec G115 -- <= 65535
					return err
				}
			}
		}
		return nil
	}

	if err := install("gen_port_class_tcp", d.objs.GenPortClassTcp, func(m *ebpf.Map) error {
		return putPortTable(m, comp.PortClassTCP[:])
	}); err != nil {
		return err
	}
	if err := install("gen_port_class_udp", d.objs.GenPortClassUdp, func(m *ebpf.Map) error {
		return putPortTable(m, comp.PortClassUDP[:])
	}); err != nil {
		return err
	}
	if err := install("gen_port_class_icmp", d.objs.GenPortClassIcmp, func(m *ebpf.Map) error {
		return putPortTable(m, comp.PortClassICMP[:])
	}); err != nil {
		return err
	}

	if err := install("gen_svc_bitmap", d.objs.GenSvcBitmap, func(m *ebpf.Map) error {
		for k, bm := range comp.SvcBitmap {
			if err := m.Put(k, songbirdBitmap{W: bm}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}

	if err := install("gen_dnat_mask", d.objs.GenDnatMask, func(m *ebpf.Map) error {
		for rsID, bm := range comp.DNATMask {
			if err := m.Put(uint32(rsID), songbirdBitmap{W: bm}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}

	if err := install("gen_rule_action", d.objs.GenRuleAction, func(m *ebpf.Map) error {
		for rsID, bm := range comp.RuleAction {
			if err := m.Put(uint32(rsID), songbirdBitmap{W: bm}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}

	return install("gen_rulesets", d.objs.GenRulesets, func(m *ebpf.Map) error {
		for pair, id := range comp.RulesetByPair {
			if err := m.Put(songbirdRulesetKey{InIf: pair[0], OutIf: pair[1]}, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// genSlot is the slot of generation seq in the GEN maps, as in sb_gen_slot.
func genSlot(seq uint32) uint32 { return seq & 1 }

// SetActiveGen puts generation seq into effect. seq must never be used twice:
// Flows are asked again only when their generation differs from the active one.
// The next generation is seq+1; so is the one that rolls back to the other slot.
func (d *Dataplane) SetActiveGen(seq uint32) error {
	return d.objs.GenCtl.Put(uint32(0), songbirdGenCtlVal{GenSeq: seq})
}

// Attachment holds the programs on one network card.
type Attachment struct {
	xdp, egress link.Link
}

// Close removes the programs. The check on the way out goes last, so nothing is
// forwarded without a decision in between.
func (a *Attachment) Close() error {
	return errors.Join(a.xdp.Close(), a.egress.Close())
}

// Attach puts the physical network card ifindex under the control of Songbird:
// sb_xdp_entry decides about what arrives, sb_tc_egress checks what leaves, also
// for the VLANs of the card. They belong together, so there is no way to attach
// only one. It first switches off the offloads that hide VLAN tags, and fails if
// the card does not allow it.
func (d *Dataplane) Attach(ifindex int) (*Attachment, error) {
	if err := showVLANTags(ifindex); err != nil {
		return nil, err
	}
	egress, err := link.AttachTCX(link.TCXOptions{
		Program:   d.objs.SbTcEgress,
		Attach:    ebpf.AttachTCXEgress,
		Interface: ifindex,
	})
	if err != nil {
		return nil, fmt.Errorf("attach egress check: %w", err)
	}
	xdp, err := d.attachXDP(ifindex)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("attach XDP: %w", err), egress.Close())
	}
	return &Attachment{xdp: xdp, egress: egress}, nil
}

// attachXDP uses native XDP with automatic fallback to generic XDP (ADR-0013).
func (d *Dataplane) attachXDP(ifindex int) (link.Link, error) {
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   d.objs.SbXdpEntry,
		Interface: ifindex,
		Flags:     link.XDPDriverMode,
	})
	if err == nil {
		return l, nil
	}
	return link.AttachXDP(link.XDPOptions{
		Program:   d.objs.SbXdpEntry,
		Interface: ifindex,
		Flags:     link.XDPGenericMode,
	})
}
