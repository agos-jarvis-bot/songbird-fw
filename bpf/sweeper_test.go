package bpf

import (
	"testing"
	"time"
)

// TestDefaultFlowTimeouts verifies R-045.2 default timeouts and expiry logic.
// Verifies: R-045.2
func TestDefaultFlowTimeouts(t *testing.T) {
	tmo := DefaultFlowTimeouts()
	if tmo.TCPEstablished != 3600*time.Second {
		t.Errorf("TCPEstablished = %v, want 3600s", tmo.TCPEstablished)
	}
	if tmo.TCPHandshake != 30*time.Second {
		t.Errorf("TCPHandshake = %v, want 30s", tmo.TCPHandshake)
	}
	if tmo.TCPClosing != 10*time.Second {
		t.Errorf("TCPClosing = %v, want 10s", tmo.TCPClosing)
	}
	if tmo.UDP != 60*time.Second {
		t.Errorf("UDP = %v, want 60s", tmo.UDP)
	}
	if tmo.UDPBidirectional != 180*time.Second {
		t.Errorf("UDPBidirectional = %v, want 180s", tmo.UDPBidirectional)
	}
	if tmo.ICMP != 30*time.Second {
		t.Errorf("ICMP = %v, want 30s", tmo.ICMP)
	}

	// Verify expiry thresholds.
	const sec = uint64(time.Second)
	if tmo.IsExpired(100*sec, 129*sec, CTStateSynSent, 6, 0) {
		t.Errorf("TCP handshake expired too early at 29s")
	}
	if !tmo.IsExpired(100*sec, 131*sec, CTStateSynSent, 6, 0) {
		t.Errorf("TCP handshake did not expire at 31s")
	}
	if tmo.IsExpired(100*sec, 200*sec, CTStateEstablished, 17, CTFlagSeenReply) {
		t.Errorf("UDP bidirectional expired too early at 100s")
	}
	if !tmo.IsExpired(100*sec, 200*sec, CTStateEstablished, 17, 0) {
		t.Errorf("UDP unidirectional did not expire at 100s")
	}
}

// TestTimeoutsUnderPressure checks how the timeouts depend on the fill level.
func TestTimeoutsUnderPressure(t *testing.T) {
	d := DefaultFlowTimeouts()
	for _, c := range []struct {
		entries int
		want    time.Duration // of 3600 s
	}{{0, 3600}, {600, 3600}, {750, 2700}, {900, 1800}, {1000, 1200}} {
		got := d.underPressure(c.entries, 1000).TCPEstablished.Round(time.Second)
		if got != c.want*time.Second {
			t.Errorf("%d of 1000 entries: %v, want %v", c.entries, got, c.want*time.Second)
		}
	}
	got := d.underPressure(1000, 1000)
	for name, v := range map[string][2]time.Duration{
		"handshake": {d.TCPHandshake, got.TCPHandshake}, "closing": {d.TCPClosing, got.TCPClosing}, "UDP": {d.UDP, got.UDP},
		"UDP both ways": {d.UDPBidirectional, got.UDPBidirectional}, "ICMP": {d.ICMP, got.ICMP},
	} {
		if v[1].Round(time.Millisecond) != (v[0] / 3).Round(time.Millisecond) {
			t.Errorf("%s in a full table: %v, want a third of %v", name, v[1], v[0])
		}
	}
}
