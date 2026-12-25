//go:build linux

package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

// vlanTagOffloads are the features with which a network card takes the VLAN tag
// out of the frame before XDP sees it (802.1Q and 802.1ad), by their kernel names.
var vlanTagOffloads = []string{"rx-vlan-hw-parse", "rx-vlan-stag-hw-parse"}

// nicFeatures reads and changes the features of one network card.
type nicFeatures interface {
	// active returns those of names that are switched on.
	active(names []string) ([]string, error)
	// disable asks the card to switch names off. It may refuse without an error.
	disable(names []string) error
}

// showVLANTags makes sure that XDP on ifindex sees the VLAN tags. A hidden tag
// would make VLAN traffic look like traffic of the parent Interface, which then
// gets the Policies of the parent (dataplane.md §5, ADR-0013).
func showVLANTags(ifindex int) error {
	ifi, err := net.InterfaceByIndex(ifindex)
	if err != nil {
		return fmt.Errorf("interface %d: %w", ifindex, err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("ethtool socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := disableOffloads(&ethtool{fd: fd, ifname: ifi.Name}, vlanTagOffloads); err != nil {
		return fmt.Errorf("%s hides VLAN tags from XDP: %w", ifi.Name, err)
	}
	return nil
}

// disableOffloads switches names off and reads them back, because a card may
// ignore the request.
func disableOffloads(nic nicFeatures, names []string) error {
	on, err := nic.active(names)
	if err != nil || len(on) == 0 {
		return err
	}
	if err := nic.disable(on); err != nil {
		return fmt.Errorf("switch off %v: %w", on, err)
	}
	if on, err = nic.active(names); err != nil {
		return err
	}
	if len(on) != 0 {
		return fmt.Errorf("the network card does not allow to switch off %v", on)
	}
	return nil
}

// ethtool implements nicFeatures with the SIOCETHTOOL ioctl (linux/ethtool.h).
type ethtool struct {
	fd     int
	ifname string
}

const (
	ethSSFeatures = 4  // ETH_SS_FEATURES
	ethStringLen  = 32 // ETH_GSTRING_LEN
)

// call runs one ethtool command. buf is the command structure as 32-bit words.
func (e *ethtool) call(buf []uint32) error {
	var ifr struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
		_    [16]byte // the kernel copies a whole struct ifreq
	}
	copy(ifr.name[:unix.IFNAMSIZ-1], e.ifname)
	ifr.data = unsafe.Pointer(&buf[0])                                                                          // #nosec G103 -- pointer inside struct ifreq
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(e.fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr))) // #nosec G103 -- ioctl argument
	if errno != 0 {
		return errno
	}
	return nil
}

// bits returns the position of each of names in the feature masks and the number
// of features. A name that this kernel does not know is left out.
func (e *ethtool) bits(names []string) (map[string]int, int, error) {
	// struct ethtool_sset_info: cmd, reserved, u64 mask, count.
	info := []uint32{unix.ETHTOOL_GSSET_INFO, 0, 0, 0, 0}
	mask := make([]byte, 8)
	binary.NativeEndian.PutUint64(mask, 1<<ethSSFeatures)
	info[2], info[3] = binary.NativeEndian.Uint32(mask), binary.NativeEndian.Uint32(mask[4:])
	if err := e.call(info); err != nil {
		return nil, 0, fmt.Errorf("ETHTOOL_GSSET_INFO: %w", err)
	}
	n := int(info[4])

	// struct ethtool_gstrings: cmd, string_set, len, n strings of 32 bytes.
	const header = 3
	req := make([]uint32, header+n*ethStringLen/4)
	req[0], req[1], req[2] = unix.ETHTOOL_GSTRINGS, ethSSFeatures, info[4]
	if err := e.call(req); err != nil {
		return nil, 0, fmt.Errorf("ETHTOOL_GSTRINGS: %w", err)
	}
	raw := make([]byte, 0, n*ethStringLen)
	for _, w := range req[header:] {
		raw = binary.NativeEndian.AppendUint32(raw, w)
	}
	pos := make(map[string]int, len(names))
	for i := range n {
		name, _, _ := bytes.Cut(raw[i*ethStringLen:(i+1)*ethStringLen], []byte{0})
		for _, want := range names {
			if string(name) == want {
				pos[want] = i
			}
		}
	}
	return pos, n, nil
}

func (e *ethtool) active(names []string) ([]string, error) {
	pos, n, err := e.bits(names)
	if err != nil {
		return nil, err
	}
	// struct ethtool_gfeatures: cmd, size, blocks of available, requested, active,
	// never_changed for 32 features each.
	const header, block, activeWord = 2, 4, 2
	blocks := (n + 31) / 32
	req := make([]uint32, header+blocks*block)
	req[0], req[1] = unix.ETHTOOL_GFEATURES, uint32(blocks) // #nosec G115 -- a few blocks
	if err := e.call(req); err != nil {
		return nil, fmt.Errorf("ETHTOOL_GFEATURES: %w", err)
	}
	var on []string
	for _, name := range names {
		if i, ok := pos[name]; ok && req[header+i/32*block+activeWord]&(1<<(i%32)) != 0 {
			on = append(on, name)
		}
	}
	return on, nil
}

func (e *ethtool) disable(names []string) error {
	pos, n, err := e.bits(names)
	if err != nil {
		return err
	}
	// struct ethtool_sfeatures: cmd, size, blocks of valid, requested.
	const header, block = 2, 2
	blocks := (n + 31) / 32
	req := make([]uint32, header+blocks*block)
	req[0], req[1] = unix.ETHTOOL_SFEATURES, uint32(blocks) // #nosec G115 -- a few blocks
	for _, i := range pos {
		req[header+i/32*block] |= 1 << (i % 32) // valid: change it; requested stays 0: off
	}
	if err := e.call(req); err != nil {
		return fmt.Errorf("ETHTOOL_SFEATURES: %w", err)
	}
	return nil
}
