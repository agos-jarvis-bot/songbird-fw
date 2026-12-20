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
