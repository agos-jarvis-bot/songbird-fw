package v1alpha1_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
)

const zoneJSON = `{"apiVersion":"config.songbird-fw.com/v1alpha1","kind":"Zone",` +
	`"metadata":{"name":"lan"},"spec":{"interfaces":["lan1"]}}`

func TestDecode(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantErr error  // matched with errors.Is when set
		wantMsg string // substring of the error when set
	}{
		{name: "valid zone", in: zoneJSON},
		{
			name:    "unknown kind",
			in:      strings.Replace(zoneJSON, `"Zone"`, `"Router"`, 1),
			wantErr: v1alpha1.ErrUnknownKind,
		},
		{
			name:    "missing kind",
			in:      `{"apiVersion":"config.songbird-fw.com/v1alpha1"}`,
			wantErr: v1alpha1.ErrUnknownKind,
		},
		{
			name:    "other apiVersion",
			in:      strings.Replace(zoneJSON, "v1alpha1", "v1beta1", 1),
			wantErr: v1alpha1.ErrUnsupportedAPIVersion,
		},
		{
			name:    "unknown field in spec",
			in:      strings.Replace(zoneJSON, `"spec":{`, `"spec":{"colour":"red",`, 1),
			wantMsg: `unknown field "colour"`,
		},
		{
			name:    "wrong type",
			in:      strings.Replace(zoneJSON, `["lan1"]`, `"lan1"`, 1),
			wantMsg: "decoding Zone",
		},
		{
			name:    "second object after the first",
			in:      zoneJSON + `{}`,
			wantMsg: "apiVersion and kind",
		},
		{name: "not JSON", in: `kind: Zone`, wantMsg: "apiVersion and kind"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj, err := v1alpha1.Decode([]byte(tt.in))
			if tt.wantErr == nil && tt.wantMsg == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				zone, ok := obj.(*v1alpha1.Zone)
				if !ok {
					t.Fatalf("got %T, want *Zone", obj)
				}
				if zone.GetKind() != v1alpha1.KindZone || zone.GetMetadata().Name != "lan" {
					t.Errorf("unexpected content: %+v", zone)
				}
				if zone.Spec.IntraZoneTraffic != nil {
					t.Errorf("absent field must stay nil, got %v", *zone.Spec.IntraZoneTraffic)
				}
				return
			}
			if err == nil {
				t.Fatalf("want an error, got %T", obj)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("error %q does not wrap %v", err, tt.wantErr)
			}
			if tt.wantMsg != "" && !strings.Contains(err.Error(), tt.wantMsg) {
				t.Errorf("error %q does not contain %q", err, tt.wantMsg)
			}
		})
	}
}

// An explicit false must survive a round trip: the schema default of
// "enabled" is true, so dropping a false would change the meaning.
func TestExplicitFalseIsKept(t *testing.T) {
	in := `{"apiVersion":"config.songbird-fw.com/v1alpha1","kind":"Interface",` +
		`"metadata":{"name":"wan"},"spec":{"type":"physical","device":"eth0","enabled":false}}`
	obj, err := v1alpha1.Decode([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"enabled":false`) {
		t.Errorf("enabled:false was lost: %s", out)
	}
}

func TestPortOrRange(t *testing.T) {
	tests := []struct {
		in      string
		want    v1alpha1.PortOrRange
		wantErr bool
	}{
		{in: `443`, want: v1alpha1.PortOrRange{Start: 443, End: 443}},
		{in: `"10000-20000"`, want: v1alpha1.PortOrRange{Start: 10000, End: 20000, IsRange: true}},
		{in: `"443-443"`, want: v1alpha1.PortOrRange{Start: 443, End: 443, IsRange: true}},
		{in: `"443"`, wantErr: true},
		{in: `"a-b"`, wantErr: true},
		{in: `true`, wantErr: true},
		{in: `4.5`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			var p v1alpha1.PortOrRange
			err := json.Unmarshal([]byte(tt.in), &p)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("want an error, got %+v", p)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if p != tt.want {
				t.Errorf("got %+v, want %+v", p, tt.want)
			}
			out, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			if string(out) != tt.in {
				t.Errorf("re-encoded as %s, want %s", out, tt.in)
			}
		})
	}
}

func TestAddressHelpers(t *testing.T) {
	if p, err := v1alpha1.CIDR("10.0.0.0/24").Prefix(); err != nil || p.Bits() != 24 {
		t.Errorf("Prefix() = %v, %v", p, err)
	}
	if a, err := v1alpha1.IPAddress("2001:db8::1").Addr(); err != nil || !a.Is6() {
		t.Errorf("Addr() = %v, %v", a, err)
	}
	if _, err := v1alpha1.IPv4Address("300.1.1.1").Addr(); err == nil {
		t.Error("an invalid address must return an error")
	}
}
