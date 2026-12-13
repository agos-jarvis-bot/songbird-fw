package config

import "github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"

// The objects that ship with the product (RA R-010.1, R-012.1): Address `any`
// and `any6`, Service `any`. A tree that lacks one gets it from BuildTree, so
// every consumer sees the complete set; one that has it must keep it unchanged
// (rule predefined-immutable).

// ShippedFile is the file name reported for objects that are not in any file.
const ShippedFile = "<shipped>"

// PredefinedPalette is the shipped colour palette: name to hex. A Color with
// predefined: true must keep its hex; users annotate, they do not repaint
// (team decision 2026-10-19: 16 colours).
var PredefinedPalette = map[string]string{
	"red": "#C62828", "pink": "#AD1457", "purple": "#6A1B9A", "indigo": "#283593",
	"blue": "#1565C0", "cyan": "#0097A7", "teal": "#00838F", "green": "#2E7D32",
	"light-green": "#558B2F", "lime": "#9E9D24", "yellow": "#F9A825", "amber": "#FF8F00",
	"orange": "#EF6C00", "deep-orange": "#D84315", "brown": "#4E342E", "grey": "#616161",
}

// Names of the shipped objects.
const (
	AnyAddress  = "any"  // Address 0.0.0.0/0
	Any6Address = "any6" // Address ::/0
	AnyService  = "any"  // Service, every protocol and port
)

func shippedAddress(name string, subnet v1alpha1.CIDR) *v1alpha1.Address {
	yes := true
	return &v1alpha1.Address{
		TypeMeta: v1alpha1.TypeMeta{APIVersion: v1alpha1.GroupVersion, Kind: v1alpha1.KindAddress},
		Metadata: v1alpha1.Metadata{Name: v1alpha1.ObjectName(name)},
		Spec:     v1alpha1.AddressSpec{Subnet: &subnet, Predefined: &yes},
	}
}

func shippedAnyService() *v1alpha1.Service {
	yes := true
	return &v1alpha1.Service{
		TypeMeta: v1alpha1.TypeMeta{APIVersion: v1alpha1.GroupVersion, Kind: v1alpha1.KindService},
		Metadata: v1alpha1.Metadata{Name: AnyService},
		Spec: v1alpha1.ServiceSpec{
			Protocols:  []v1alpha1.ProtocolEntry{{Protocol: v1alpha1.ProtocolAny}},
			Predefined: &yes,
		},
	}
}
