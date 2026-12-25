package classify_test

import (
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify/classifytest"
)

// Verifies-part: R-010, R-014.4
func TestEveryProtocol(t *testing.T) {
	for _, c := range classifytest.ProtocolCases() {
		for _, first := range []classify.Action{classify.ActionDrop, classify.ActionAccept} {
			rs := c.RuleSets(first)
			comp, err := classify.Compile(rs)
			if err != nil {
				t.Fatalf("%s: Compile: %v", c.Name, err)
			}
			got, ref, want := comp.Classify(c.Packet), classify.ReferenceClassify(rs, c.Packet), c.Want(first)
			if got.Action != want || ref.Action != want {
				t.Errorf("%s, first rule %d: tables %d, reference %d, want %d", c.Name, first, got.Action, ref.Action, want)
			}
		}
	}
}
