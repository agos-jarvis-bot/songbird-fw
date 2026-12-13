package validate

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
)

func (c *checker) systems() {
	for i, s := range c.t.Systems {
		if i > 0 {
			c.report(s, RuleSystemSingleton, "", "only one System object is allowed; first defined at %s", c.where(c.t.Systems[0]))
		}
	}
	for _, s := range c.t.Systems {
		spec := s.Spec
		if spec.Admin != nil {
			for i, h := range spec.Admin.TrustedHosts {
				c.ref(s, nsAddress, string(h), fmt.Sprintf("/spec/admin/trustedHosts/%d", i), v1alpha1.KindAddress, v1alpha1.KindAddressGroup)
			}
		}
		var dns *v1alpha1.DNS
		var ntp *v1alpha1.NTP
		if spec.SystemServices != nil {
			dns, ntp = spec.SystemServices.DNS, spec.SystemServices.NTP
		}
		if ntp != nil {
			for i, n := range ntp.ListenOn {
				c.ref(s, nsNetwork, string(n), fmt.Sprintf("/spec/systemServices/ntp/listenOn/%d", i))
			}
		}
		if dns != nil {
			for i, n := range dns.ListenOn {
				c.ref(s, nsNetwork, string(n), fmt.Sprintf("/spec/systemServices/dns/listenOn/%d", i))
			}
		}
		if spec.Logging != nil && spec.Logging.AnonymizeSourceIP != nil {
			for i, n := range spec.Logging.AnonymizeSourceIP.Interfaces {
				c.ref(s, nsNetwork, string(n), fmt.Sprintf("/spec/logging/anonymizeSourceIp/interfaces/%d", i), v1alpha1.KindInterface)
			}
		}
		if dns != nil {
			if dns.DNS64 != nil && *dns.DNS64 && (spec.NAT64 == nil || !spec.NAT64.Enabled) {
				c.report(s, RuleDNS64WithoutNAT64, "/spec/systemServices/dns/dns64", "spec.systemServices.dns.dns64 requires spec.nat64.enabled: true")
			}
			if dns.Mode == v1alpha1.DNSModeRecursive && dns.Upstreams != nil {
				c.report(s, RuleRecursiveUpstreams, "/spec/systemServices/dns/upstreams", "spec.systemServices.dns.upstreams is meaningless in recursive mode")
			}
		}
		if spec.SystemServices != nil {
			c.dhcp(s, dns, ntp)
		}
	}
}

// dhcp checks every pool against the Interface it serves: one block per
// Interface (RA open issue 13), R-017.x, and the coherence rule R-017.6.
func (c *checker) dhcp(s *v1alpha1.System, dns *v1alpha1.DNS, ntp *v1alpha1.NTP) {
	pools := s.Spec.SystemServices.DHCP
	for _, ifname := range sortedKeys(pools) {
		pool := pools[ifname]
		base := "/spec/systemServices/dhcp/" + escape(ifname)
		target := c.ref(s, nsNetwork, ifname, base, v1alpha1.KindInterface)
		if target == nil {
			continue
		}
		itf, isInterface := target.(*v1alpha1.Interface)
		if !isInterface || itf.Spec.IPv4 == nil || itf.Spec.IPv4.Mode != v1alpha1.IPv4ModeStatic {
			c.report(s, RuleDHCPNeedsStatic, base, "Interface '%s' has no static IPv4 address; a DHCP server needs one", ifname)
			continue
		}

		var nets []netip.Prefix
		var own []netip.Addr
		for _, a := range itf.Spec.IPv4.Addresses {
			p, err := netip.ParsePrefix(string(a))
			if err != nil {
				continue // the schema layer's pattern makes this unreachable; the Interface itself is checked elsewhere
			}
			nets = append(nets, p.Masked())
			own = append(own, p.Addr())
		}
		inside := func(ip netip.Addr) bool {
			return slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(ip) })
		}

		start, ok1 := c.addr(s, base+"/range/start", string(pool.Range.Start))
		end, ok2 := c.addr(s, base+"/range/end", string(pool.Range.End))
		if ok1 && ok2 {
			if start.Compare(end) > 0 {
				c.report(s, RuleDHCPRangeOrder, base+"/range", "start must be <= end")
			}
			if !inside(start) || !inside(end) {
				c.report(s, RuleDHCPRangeSubnet, base+"/range", "must lie inside the Interface subnet(s) %v", prefixes(nets))
			}
			if slices.ContainsFunc(own, func(x netip.Addr) bool {
				return x == start || x == end || (start.Compare(x) <= 0 && x.Compare(end) <= 0)
			}) {
				c.report(s, RuleDHCPRangeOwnAddress, base+"/range", "contains the firewall's own address")
			}
		}
		if pool.Gateway != nil {
			if gw, ok := c.addr(s, base+"/gateway", string(*pool.Gateway)); ok && !inside(gw) {
				c.report(s, RuleDHCPGatewaySubnet, base+"/gateway", "not inside the Interface subnet")
			}
		}
		seenMAC, seenIP := map[string]bool{}, map[string]bool{}
		for k, r := range pool.Reservations {
			rp := fmt.Sprintf("%s/reservations/%d", base, k)
			if ip, ok := c.addr(s, rp+"/address", string(r.Address)); ok && !inside(ip) {
				c.report(s, RuleDHCPReservationSubnet, rp+"/address", "address not inside the Interface subnet")
			}
			mac := strings.ToLower(string(r.MAC))
			if seenMAC[mac] {
				c.report(s, RuleDHCPReservationDup, rp+"/mac", "duplicate MAC %s", r.MAC)
			}
			if seenIP[string(r.Address)] {
				c.report(s, RuleDHCPReservationDup, rp+"/address", "duplicate address %s", r.Address)
			}
			seenMAC[mac], seenIP[string(r.Address)] = true, true
		}

		// R-017.6: a pool that advertises the firewall as DNS or NTP server needs
		// that service to listen on the Interface (or on its Zone). Without a
		// dnsServers list the pool advertises the firewall as DNS server.
		listens := func(listenOn []v1alpha1.ObjectName) bool {
			zone, inZone := c.zoneOf[ifname]
			return slices.Contains(listenOn, v1alpha1.ObjectName(ifname)) || (inZone && slices.Contains(listenOn, v1alpha1.ObjectName(zone)))
		}
		advertisesSelf := func(servers []v1alpha1.IPv4Address) bool {
			return slices.ContainsFunc(servers, func(x v1alpha1.IPv4Address) bool {
				ip, err := netip.ParseAddr(string(x))
				return err == nil && slices.Contains(own, ip)
			})
		}
		var dnsListen, ntpListen []v1alpha1.ObjectName
		if dns != nil {
			dnsListen = dns.ListenOn
		}
		if ntp != nil {
			ntpListen = ntp.ListenOn
		}
		if (pool.DNSServers == nil || advertisesSelf(pool.DNSServers)) && !listens(dnsListen) {
			c.report(s, RuleDHCPAdvertisesSilentServ, base+"/dnsServers",
				"the pool advertises the firewall as DNS server but '%s' (or its Zone) is not in systemServices.dns.listenOn (R-017.6)", ifname)
		}
		if advertisesSelf(pool.NTPServers) && !listens(ntpListen) {
			c.report(s, RuleDHCPAdvertisesSilentServ, base+"/ntpServers",
				"the pool advertises the firewall as NTP server but '%s' (or its Zone) is not in systemServices.ntp.listenOn (R-017.6)", ifname)
		}
	}
}

func prefixes(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}
