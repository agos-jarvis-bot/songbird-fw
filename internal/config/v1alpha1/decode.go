package v1alpha1

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Errors returned by Decode. Use errors.Is to test for them.
var (
	// ErrUnknownKind is returned when kind is missing or not a Songbird kind.
	ErrUnknownKind = errors.New("unknown kind")
	// ErrUnsupportedAPIVersion is returned when apiVersion is not GroupVersion.
	// The schema migration of ADR-0008 runs before decoding, so a different
	// version here means the file was not migrated (or is newer than this build).
	ErrUnsupportedAPIVersion = errors.New("unsupported apiVersion")
)

// Object is implemented by every kind.
type Object interface {
	// GetKind returns the value of the kind field.
	GetKind() string
	// GetMetadata returns the metadata of the object, for reading and writing.
	GetMetadata() *Metadata
}

// GetMetadata implements Object.
func (o *System) GetMetadata() *Metadata { return &o.Metadata }

// GetMetadata implements Object.
func (o *Color) GetMetadata() *Metadata { return &o.Metadata }

// GetMetadata implements Object.
func (o *Interface) GetMetadata() *Metadata { return &o.Metadata }

// GetMetadata implements Object.
func (o *Zone) GetMetadata() *Metadata { return &o.Metadata }

// GetMetadata implements Object.
func (o *Address) GetMetadata() *Metadata { return &o.Metadata }

// GetMetadata implements Object.
func (o *AddressGroup) GetMetadata() *Metadata { return &o.Metadata }

// GetMetadata implements Object.
func (o *Service) GetMetadata() *Metadata { return &o.Metadata }

// GetMetadata implements Object.
func (o *ServiceGroup) GetMetadata() *Metadata { return &o.Metadata }

// GetMetadata implements Object.
func (o *RuleSet) GetMetadata() *Metadata { return &o.Metadata }

// kinds maps a kind name to a constructor of its Go type.
var kinds = map[string]func() Object{
	KindSystem:       func() Object { return new(System) },
	KindColor:        func() Object { return new(Color) },
	KindInterface:    func() Object { return new(Interface) },
	KindZone:         func() Object { return new(Zone) },
	KindAddress:      func() Object { return new(Address) },
	KindAddressGroup: func() Object { return new(AddressGroup) },
	KindService:      func() Object { return new(Service) },
	KindServiceGroup: func() Object { return new(ServiceGroup) },
	KindRuleSet:      func() Object { return new(RuleSet) },
}

// Kinds returns every kind name, in no particular order.
func Kinds() []string {
	names := make([]string, 0, len(kinds))
	for k := range kinds {
		names = append(names, k)
	}
	return names
}

// Decode reads one object from its JSON form (the YAML layer converts a
// document to JSON first). It picks the Go type from kind, checks apiVersion
// and rejects unknown fields, as the schema does (additionalProperties: false).
//
// Decode is not the validator: it does not check patterns, ranges or enum
// values. Those belong to the schema layer of `songbird validate`.
func Decode(data []byte) (Object, error) {
	var head struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, fmt.Errorf("reading apiVersion and kind: %w", err)
	}
	newObject, ok := kinds[head.Kind]
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrUnknownKind, head.Kind)
	}
	if head.APIVersion != GroupVersion {
		return nil, fmt.Errorf("%w %q for kind %s, want %q", ErrUnsupportedAPIVersion, head.APIVersion, head.Kind, GroupVersion)
	}
	obj := newObject()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(obj); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", head.Kind, err)
	}
	return obj, nil
}
