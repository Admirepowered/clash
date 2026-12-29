package rules

import (
	"testing"

	C "github.com/Dreamacro/clash/constant"
)

func TestLogicAndNetworkRules(t *testing.T) {
	parts := SplitRuleLine("AND,((DST-PORT,443),(NETWORK,UDP)),REJECT")
	if len(parts) != 3 || parts[0] != "AND" || parts[1] != "((DST-PORT,443),(NETWORK,UDP))" || parts[2] != "REJECT" {
		t.Fatalf("unexpected SplitRuleLine result: %#v", parts)
	}

	rule, err := ParseRule(parts[0], parts[1], parts[2], nil)
	if err != nil {
		t.Fatalf("ParseRule AND failed: %v", err)
	}
	if rule.Adapter() != "REJECT" {
		t.Fatalf("expected REJECT adapter, got %q", rule.Adapter())
	}

	if !rule.Match(&C.Metadata{NetWork: C.UDP, DstPort: C.Port(443)}) {
		t.Fatalf("expected UDP:443 to match")
	}
	if rule.Match(&C.Metadata{NetWork: C.TCP, DstPort: C.Port(443)}) {
		t.Fatalf("expected TCP:443 not to match")
	}
	if rule.Match(&C.Metadata{NetWork: C.UDP, DstPort: C.Port(80)}) {
		t.Fatalf("expected UDP:80 not to match")
	}

	orRule, err := ParseRule("OR", "((DST-PORT,80),(DST-PORT,443))", "DIRECT", nil)
	if err != nil {
		t.Fatalf("ParseRule OR failed: %v", err)
	}
	if !orRule.Match(&C.Metadata{DstPort: C.Port(80)}) || !orRule.Match(&C.Metadata{DstPort: C.Port(443)}) || orRule.Match(&C.Metadata{DstPort: C.Port(8080)}) {
		t.Fatalf("unexpected OR match behavior")
	}

	notRule, err := ParseRule("NOT", "((NETWORK,UDP))", "PROXY", nil)
	if err != nil {
		t.Fatalf("ParseRule NOT failed: %v", err)
	}
	if notRule.Match(&C.Metadata{NetWork: C.UDP}) || !notRule.Match(&C.Metadata{NetWork: C.TCP}) {
		t.Fatalf("unexpected NOT match behavior")
	}
}
