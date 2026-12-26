package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/songbird-fw/songbird-fw/internal/compile"
	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/internal/policy"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

const explainUsage = `usage: songbird explain <dir> --src <address> --dst <address> --service <service>
                              [--from <interface>] [--to <interface>]
       songbird explain <dir> [--from <interface>] [--to <interface>]

Says what the configuration in <dir> does with the first packet of a connection,
which rule decides, and why the rules before it do not. It needs no firewall.

  --src, --dst  IPv4 addresses. --dst also takes an Interface name, for the address
                of the firewall on it.
  --service     tcp/443, udp/53, sctp/5060, icmp/8 (type), icmp/3/4 (type/code),
                ping, or ip/47 (protocol number)
  --from, --to  needed only when the addresses do not say which Interface it is

Without a packet it lists the RuleSets for each pair of Interfaces, in the order in
which they are asked. With --from and --to it also lists their rules.

It answers for the configuration alone. Static routes are not part of it yet, so an
address that no subnet and no gateway leads to counts as unreachable. Addresses given
by DHCP are not known. NAT is explained as designed; the data plane does not translate
yet.
Exit status: 0 answered (accepted or dropped), 1 invalid configuration, 2 usage error.
`

// explainCommand implements `songbird explain` (R-061, R-046.3). Like validate it needs
// no daemon.
func explainCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	from := fs.String("from", "", "")
	to := fs.String("to", "", "")
	src := fs.String("src", "", "")
	dst := fs.String("dst", "", "")
	service := fs.String("service", "", "")

	usageError := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "songbird explain: %s\n\n%s", fmt.Sprintf(format, a...), explainUsage)
		return ExitUsage
	}
	dirs, err := parseInterspersed(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = io.WriteString(stdout, explainUsage)
		return ExitOK
	}
	if err != nil {
		return usageError("%v", err)
	}
	if len(dirs) != 1 {
		return usageError("one configuration directory is needed")
	}
	given := 0
	for _, v := range []string{*src, *dst, *service} {
		if v != "" {
			given++
		}
	}
	if given != 0 && given != 3 {
		return usageError("a packet needs --src, --dst and --service")
	}
	q := policy.Query{From: *from, To: *to}
	if given == 3 {
		if q.Src, err = parseIPv4(*src); err != nil {
			return usageError("--src: %v", err)
		}
		if q.Dst, err = parseIPv4(*dst); err != nil {
			if strings.ContainsAny(*dst, ":") || strings.Trim(*dst, "0123456789./") == "" {
				return usageError("--dst: %v", err)
			}
			q.DstInterface = *dst
		}
		if q.Service, err = parseService(*service); err != nil {
			return usageError("--service: %v", err)
		}
	}

	m, code := loadModel("explain", dirs[0], stdout, stderr)
	if m == nil {
		return code
	}
	if given == 0 {
		return listPairs(m, *from, *to, stdout, stderr)
	}
	answer, err := policy.Explain(m, q)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "songbird explain: %v\n", err)
		if errors.Is(err, policy.ErrQuery) {
			return ExitUsage
		}
		return ExitInvalid
	}
	writeAnswer(stdout, m, answer)
	return ExitOK
}

// parseInterspersed parses flags before, between and after the other arguments, which
// it returns.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// loadModel loads and validates a directory. When it cannot, it prints why and returns
// nil and the exit code.
func loadModel(command, dir string, stdout, stderr io.Writer) (*compile.Model, int) {
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		_, _ = fmt.Fprintf(stderr, "songbird %s: %q is not a readable directory\n", command, dir)
		return nil, ExitUsage
	}
	docs, issues, err := config.LoadDocuments(os.DirFS(dir))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "songbird %s: reading %s: %v\n", command, dir, err)
		return nil, ExitUsage
	}
	tree, found, err := validate.Documents(docs)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "songbird %s: %v\n", command, err)
		return nil, ExitInternal
	}
	issues = append(issues, found...)
	diag.Sort(issues)
	if diag.HasErrors(issues) {
		for _, is := range issues {
			_, _ = fmt.Fprintln(stdout, is)
		}
		_, _ = fmt.Fprintf(stderr, "songbird %s: %s is not valid; fix the findings above first\n", command, dir)
		return nil, ExitInvalid
	}
	m, err := compile.NewModel(tree)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "songbird %s: %v\n", command, err)
		return nil, ExitInternal
	}
	return m, ExitOK
}

func parseIPv4(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	switch {
	case err != nil:
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address", s)
	case !a.Is4():
		return netip.Addr{}, fmt.Errorf("%s: Songbird does not forward IPv6 yet (R-057)", s)
	}
	return a, nil
}

var protocolsWithPorts = map[string]uint8{"tcp": 6, "udp": 17, "sctp": 132}

// parseService reads tcp/443, icmp/8, icmp/3/4, ping or ip/47.
func parseService(s string) (uint32, error) {
	if s == "ping" {
		s = "icmp/8"
	}
	parts := strings.Split(s, "/")
	number := func(i, lowest, highest int) (int, error) {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < lowest || n > highest {
			return 0, fmt.Errorf("%q: %q is not a number from %d to %d", s, parts[i], lowest, highest)
		}
		return n, nil
	}
	proto, withPort := protocolsWithPorts[parts[0]]
	switch {
	case withPort && len(parts) == 2:
		port, err := number(1, 1, 65535)
		return compile.ServiceNumber(proto, uint16(port)), err // #nosec G115 -- checked by number
	case parts[0] == "icmp" && (len(parts) == 2 || len(parts) == 3):
		typ, err := number(1, 0, 255)
		code := 0
		if err == nil && len(parts) == 3 {
			code, err = number(2, 0, 255)
		}
		return compile.ServiceNumber(1, uint16(typ<<8|code)), err // #nosec G115 -- checked by number
	case parts[0] == "ip" && len(parts) == 2:
		n, err := number(1, 0, 255)
		if err != nil {
			return 0, err
		}
		for name, p := range protocolsWithPorts {
			if int(p) == n {
				return 0, fmt.Errorf("%q: protocol %d has ports, write %s/<port>", s, n, name)
			}
		}
		if n == 1 {
			return 0, fmt.Errorf("%q: write icmp/<type>", s)
		}
		return compile.ServiceNumber(uint8(n), 0), nil // #nosec G115 -- checked by number
	}
	return 0, fmt.Errorf("%q is not a service: write tcp/443, udp/53, sctp/5060, icmp/8, ping or ip/47", s)
}

func location(o diag.Origin) string {
	if o.Line == 0 {
		return o.File
	}
	return fmt.Sprintf("%s:%d", o.File, o.Line)
}

func dropOrAccept(accept bool) string {
	if accept {
		return "ACCEPTED"
	}
	return "DROPPED"
}

func writeAnswer(w io.Writer, m *compile.Model, a *policy.Answer) {
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format+"\n", args...) }
	dst := a.Query.DstInterface
	if a.Query.Dst.IsValid() {
		dst = a.Query.Dst.String()
	}
	header := fmt.Sprintf("%s -> %s %s, arrives on %s", a.Query.Src, dst, compile.ServiceString(a.Query.Service), a.From.Name)
	if a.To != nil {
		header += ", leaves through " + a.To.Name
	}
	p("%s", header)
	if t := a.Translated; t != nil {
		p("%s translates it to %s %s (%s)", t.Spec.Name, a.Dst, compile.ServiceString(a.Service), location(m.Origin(t)))
	}

	var last *v1alpha1.RuleSet
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, s := range a.Steps {
		if s.RuleSet != last {
			_ = tw.Flush()
			p("\nRuleSet %s (%s -> %s)", s.RuleSet.Metadata.Name, s.RuleSet.Spec.From, s.RuleSet.Spec.To)
			last = s.RuleSet
		}
		mark, why := "  ", s.Why
		if s.Match {
			mark, why = "=>", "matches"
		}
		_, _ = fmt.Fprintf(tw, "%s %s\t%s\t%s\n", mark, s.Rule.Name, s.Rule.Action, why)
	}
	_ = tw.Flush()

	p("\n%s %s", dropOrAccept(a.Accept), because(m, a))
	if a.Accept && a.Rule != nil && a.Rule.Spec.NAT != nil && a.Rule.Spec.NAT.Type.SNAT() {
		if pool := a.Rule.Spec.NAT.TranslateSourceTo; pool != nil {
			p("The source address is replaced with %s.", *pool)
		} else {
			p("The source address is replaced with the one of %s.", a.To.Name)
		}
	}
	for _, n := range a.Notes {
		p("Note: %s", n)
	}
}

func because(m *compile.Model, a *policy.Answer) string {
	rule := func(r *compile.Rule) string {
		return fmt.Sprintf("%s (%s)", r.Spec.Name, location(m.Origin(r)))
	}
	switch a.Reason {
	case policy.ByRule:
		return "by " + rule(a.Rule)
	case policy.ByIntraZone:
		return fmt.Sprintf("because both Interfaces are in the Zone %s, which allows traffic between them", a.Pair.IntraZone.Metadata.Name)
	case policy.ByAccess:
		return fmt.Sprintf("by the firewall itself: %s on %s (%s)", a.Access.Name, a.From.Name, location(a.Access.Origin))
	case policy.ShadowedByRule:
		if a.Rule == nil {
			return fmt.Sprintf("(%s): the rule that translates the packet does not match it. The Zone %s accepts everything else between its Interfaces, but not translated packets",
				a.Reason, a.Pair.IntraZone.Metadata.Name)
		}
		return fmt.Sprintf("(%s): %s comes before the rule that translates the packet, and matches it too", a.Reason, rule(a.Rule))
	}
	text := map[policy.Reason]string{
		policy.DefaultDeny:   "no rule matches",
		policy.NoRuleSet:     "there are no rules for this way through the firewall",
		policy.SpoofedSource: fmt.Sprintf("%s does not belong behind %s", a.Query.Src, a.From.Name),
		policy.NotRoutable:   fmt.Sprintf("the firewall cannot forward packets to %s", a.Dst),
		policy.LocalInDenied: "it is addressed to the firewall itself, which does not offer this service here",
		policy.RouteMismatch: fmt.Sprintf("the translated address %s is behind another Interface than the rule says", a.Dst),
	}[a.Reason]
	return fmt.Sprintf("(%s): %s", a.Reason, text)
}

// listPairs prints the RuleSets of every pair of Interfaces in the order in which they
// are asked (R-046.3), and the rules too when both sides are given.
func listPairs(m *compile.Model, from, to string, stdout, stderr io.Writer) int {
	for _, name := range []string{from, to} {
		if name != "" && m.Interface(name) == nil {
			_, _ = fmt.Fprintf(stderr, "songbird explain: no interface %s\n", name)
			return ExitUsage
		}
	}
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(stdout, format+"\n", args...) }
	without := 0
	for _, pair := range m.Pairs() {
		if (from != "" && pair.From.Name != from) || (to != "" && pair.To.Name != to) {
			continue
		}
		detailed := from != "" && to != ""
		if len(pair.RuleSets) == 0 && !pair.DefaultAccept() && !detailed {
			without++
			continue
		}
		p("%s -> %s", pair.From.Name, pair.To.Name)
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		for n, rs := range pair.RuleSets {
			_, _ = fmt.Fprintf(tw, "  %d. %s\t%s -> %s\t%s\n", n+1, rs.Metadata.Name, rs.Spec.From, rs.Spec.To, location(m.RuleSetOrigin(rs)))
			if !detailed {
				continue
			}
			_ = tw.Flush()
			for i := range rs.Spec.Rules {
				r := &rs.Spec.Rules[i]
				state := ""
				if r.Enabled != nil && !*r.Enabled {
					state = "\tdisabled"
				}
				_, _ = fmt.Fprintf(tw, "       %s\t%s\t%s -> %s\t%s%s\n", r.Name, r.Action, join(r.Source), join(r.Destination), join(r.Service), state)
			}
			_ = tw.Flush()
		}
		_ = tw.Flush()
		if pair.DefaultAccept() {
			p("  otherwise accepted: Zone %s allows traffic between its Interfaces", pair.IntraZone.Metadata.Name)
		} else {
			p("  otherwise dropped")
		}
	}
	if without > 0 {
		p("%d other pairs of Interfaces have no RuleSet: their traffic is dropped", without)
	}
	return ExitOK
}

func join(names []v1alpha1.ObjectName) string {
	var out []string
	for _, n := range names {
		out = append(out, string(n))
	}
	return strings.Join(out, ", ")
}
