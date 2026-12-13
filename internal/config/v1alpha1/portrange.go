package v1alpha1

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
)

// PortOrRange is a single port (443) or an inclusive range ("10000-20000").
// The spelling is kept: 443 and "443-443" are different documents.
type PortOrRange struct {
	Start, End int
	// IsRange is true when the value was written as a "start-end" string.
	IsRange bool
}

var portRangePattern = regexp.MustCompile(`^([0-9]+)-([0-9]+)$`)

// MarshalJSON implements json.Marshaler.
func (p PortOrRange) MarshalJSON() ([]byte, error) {
	if p.IsRange {
		return json.Marshal(fmt.Sprintf("%d-%d", p.Start, p.End))
	}
	return json.Marshal(p.Start)
}

// UnmarshalJSON implements json.Unmarshaler. It accepts a JSON integer or a
// "start-end" string; range checks (1-65535) are left to the validator.
func (p *PortOrRange) UnmarshalJSON(data []byte) error {
	var n int
	if err := json.Unmarshal(data, &n); err == nil {
		*p = PortOrRange{Start: n, End: n}
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("port must be an integer or a \"start-end\" string, got %s", data)
	}
	m := portRangePattern.FindStringSubmatch(s)
	if m == nil {
		return fmt.Errorf("port range %q is not of the form \"start-end\"", s)
	}
	start, err1 := strconv.Atoi(m[1])
	end, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return fmt.Errorf("port range %q is out of range", s)
	}
	*p = PortOrRange{Start: start, End: end, IsRange: true}
	return nil
}
