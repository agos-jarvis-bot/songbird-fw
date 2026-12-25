//go:build linux

package bpf

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// fakeNIC is a network card on which some features cannot be switched off.
type fakeNIC struct {
	on     []string
	fixed  []string
	err    error // answer to disable
	writes int
}

func (f *fakeNIC) active(names []string) ([]string, error) {
	var on []string
	for _, n := range names {
		if slices.Contains(f.on, n) {
			on = append(on, n)
		}
	}
	return on, nil
}

func (f *fakeNIC) disable(names []string) error {
	f.writes++
	if f.err != nil {
		return f.err
	}
	f.on = slices.DeleteFunc(f.on, func(n string) bool {
		return slices.Contains(names, n) && !slices.Contains(f.fixed, n)
	})
	return nil
}

// TestDisableOffloads covers the network cards that the test machines do not have.
// Verifies-part: R-001.2, R-033
func TestDisableOffloads(t *testing.T) {
	const ctag, stag = "rx-vlan-hw-parse", "rx-vlan-stag-hw-parse"
	for _, c := range []struct {
		name    string
		nic     fakeNIC
		wantErr string
		left    []string // features that are still on afterwards
		writes  int
	}{
		{"already off: the card is not touched", fakeNIC{on: []string{"rx-gro"}}, "", []string{"rx-gro"}, 0},
		{"both can be switched off", fakeNIC{on: []string{ctag, stag, "rx-gro"}}, "", []string{"rx-gro"}, 1},
		{"the card ignores the request", fakeNIC{on: []string{ctag}, fixed: []string{ctag}}, ctag, []string{ctag}, 1},
		{"only one can be switched off", fakeNIC{on: []string{ctag, stag}, fixed: []string{stag}}, stag, []string{stag}, 1},
		{"no permission", fakeNIC{on: []string{ctag}, err: errors.New("operation not permitted")}, "not permitted", []string{ctag}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := disableOffloads(&c.nic, vlanTagOffloads)
			if c.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("got error %v, want one about %q", err, c.wantErr)
			}
			if c.nic.writes != c.writes {
				t.Errorf("%d changes to the card, want %d", c.nic.writes, c.writes)
			}
			if !slices.Equal(c.nic.on, c.left) {
				t.Errorf("features still on: %v, want %v", c.nic.on, c.left)
			}
		})
	}
}
