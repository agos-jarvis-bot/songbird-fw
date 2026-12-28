package limits_test

import (
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/limits"
)

// The bpf header and the Go constants must hold the same numbers (ADR-0006).
func TestLimitsMatchBPFHeader(t *testing.T) {
	raw, err := os.ReadFile("../../bpf/c/types.h")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{
		"MAX_RULESETS":           limits.Rulesets,
		"MAX_RULES_PER_RULESET":  limits.RulesPerRuleset,
		"MAX_EFFECTIVE_POLICIES": limits.EffectivePolicies,
		"MAX_PORT_CLASSES":       limits.PortClasses,
		"MAX_DNAT":               limits.DNATEntries,
	}
	for name, value := range want {
		re := regexp.MustCompile(`(?m)^#define\s+` + name + `\s+(\d+)`)
		m := re.FindSubmatch(raw)
		if m == nil {
			t.Errorf("bpf/c/types.h does not define %s", name)
			continue
		}
		got, err := strconv.Atoi(string(m[1]))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got != value {
			t.Errorf("%s = %d in bpf/c/types.h, %d in internal/limits", name, got, value)
		}
	}
}
