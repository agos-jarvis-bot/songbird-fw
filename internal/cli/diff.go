package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/songbird-fw/songbird-fw/internal/compile"
	"github.com/songbird-fw/songbird-fw/internal/policy"
)

const diffUsage = `usage: songbird diff <old dir> <new dir>

Says which traffic the new configuration treats differently: what it opens, what it
closes, and what it translates differently. It compares what the configurations do,
not their text: moving rules between files or renaming them is no difference. It looks
at every address and every service, and needs no firewall.

"any" is every address that a route leads to through the Interface. Static routes are
not part of the configuration yet, so rules for addresses behind another router make
no difference here. Connections that are already open are not looked at, only new ones.

Exit status: 0 compared (with or without differences), 1 invalid configuration,
2 usage error.
`

// diffCommand implements `songbird diff` (R-062).
func diffCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dirs, err := parseInterspersed(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = io.WriteString(stdout, diffUsage)
		return ExitOK
	}
	if err == nil && len(dirs) != 2 {
		err = errors.New("two configuration directories are needed")
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "songbird diff: %v\n\n%s", err, diffUsage)
		return ExitUsage
	}
	old, code := loadModel("diff", dirs[0], stdout, stderr)
	if old == nil {
		return code
	}
	next, code := loadModel("diff", dirs[1], stdout, stderr)
	if next == nil {
		return code
	}
	writeDiff(stdout, old, next)
	return ExitOK
}

// change is a Difference in words, for all the ways where it is the same.
type change struct {
	kind          policy.Kind
	traffic, note string
	ways          []policy.Way
}

func writeDiff(w io.Writer, old, next *compile.Model) {
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format+"\n", args...) }
	networks := policy.Networks(old, next)
	if len(networks) > 0 {
		p("INTERFACES")
		for _, n := range networks {
			p("  %s", n)
		}
		p("")
	}

	names := policy.NewNames(old, next)
	var changes []*change
	for _, d := range policy.Diff(old, next) {
		c := &change{
			kind:    d.Kind,
			traffic: fmt.Sprintf("from %s to %s: %s", names.Source(d), names.Destination(d), names.Service(d)),
			note:    noteOn(old, next, d),
		}
		same := slices.IndexFunc(changes, func(x *change) bool {
			return x.kind == c.kind && x.traffic == c.traffic && x.note == c.note
		})
		if same < 0 {
			same = len(changes)
			changes = append(changes, c)
		}
		changes[same].ways = append(changes[same].ways, d.Way)
	}
	if len(changes) == 0 {
		p("No difference: both configurations treat all new connections in the same way.")
		return
	}
	titles := map[policy.Kind]string{policy.Opens: "OPENS", policy.Closes: "CLOSES", policy.Changes: "TRANSLATES DIFFERENTLY"}
	count := map[policy.Kind]int{}
	for _, c := range changes {
		if count[c.kind] == 0 {
			p("%s", titles[c.kind])
		}
		count[c.kind]++
		for _, way := range waysText(c.ways) {
			p("  %s", way)
		}
		p("    %s", c.traffic)
		p("    %s\n", c.note)
	}
	p("%d opened, %d closed, %d translated differently", count[policy.Opens], count[policy.Closes], count[policy.Changes])
}

// waysText joins ways with the same end, then those with the same beginnings.
func waysText(ways []policy.Way) []string {
	type group struct{ from, to []string }
	var byEnd []*group
	for _, w := range ways {
		end := w.To
		switch {
		case w.Local:
			end = "the firewall itself"
		case end == "":
			end = "a published address"
		}
		i := slices.IndexFunc(byEnd, func(g *group) bool { return g.to[0] == end })
		if i < 0 {
			i = len(byEnd)
			byEnd = append(byEnd, &group{to: []string{end}})
		}
		if !slices.Contains(byEnd[i].from, w.From) {
			byEnd[i].from = append(byEnd[i].from, w.From)
		}
	}
	var joined []*group
	for _, g := range byEnd {
		i := slices.IndexFunc(joined, func(x *group) bool { return slices.Equal(x.from, g.from) })
		if i < 0 {
			joined = append(joined, g)
			continue
		}
		joined[i].to = append(joined[i].to, g.to...)
	}
	var out []string
	for _, g := range joined {
		out = append(out, strings.Join(g.from, ", ")+" -> "+strings.Join(g.to, ", "))
	}
	return out
}

func noteOn(old, next *compile.Model, d policy.Difference) string {
	before, after := decision(old, d.Old), decision(next, d.New)
	if d.Kind == policy.Changes {
		return fmt.Sprintf("before: %s; now: %s", before+translation(d.Old), after+translation(d.New))
	}
	if d.Old.Target != "" {
		before += ", goes to " + d.Old.Target
	}
	return fmt.Sprintf("before: %s; now: %s", before, after+translation(d.New))
}

// decision says what decides, in one configuration.
func decision(m *compile.Model, r policy.Result) string {
	switch {
	case r.Access != nil:
		return fmt.Sprintf("accepted, %s (%s)", r.Access.Name, location(r.Access.Origin))
	case r.Rule == nil && r.Accept:
		return "accepted inside the Zone"
	case r.Rule == nil:
		return "no rule matches"
	}
	where := fmt.Sprintf("%s (%s)", r.Rule.Spec.Name, location(m.Origin(r.Rule)))
	switch {
	case r.Accept:
		return "accepted by " + where
	case r.Rule.Translation != nil:
		return "translated by " + where
	}
	return "dropped by " + where
}

func translation(r policy.Result) string {
	var out string
	if r.Target != "" {
		out += ", goes to " + r.Target
	}
	if r.Source != "" {
		out += ", source becomes " + r.Source
	}
	return out
}
