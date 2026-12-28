// Package limits holds the capacity limits of the Data Plane in one place.
//
// The values come from adr/0006-capacity-limits.md. internal/validate,
// internal/compile and internal/compile/classify import this package, and a
// test compares the constants with bpf/c/types.h.
package limits

// Capacity limits of the Data Plane (ADR-0006).
const (
	Rulesets          = 256
	RulesPerRuleset   = 1024
	EffectivePolicies = 65536
	PortClasses       = 1024
	DNATEntries       = 16384
)
