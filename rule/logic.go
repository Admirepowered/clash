package rules

import (
	"fmt"
	"strings"

	C "github.com/Dreamacro/clash/constant"
)

// SplitRuleLine splits a rule line by top-level commas, preserving commas inside parentheses.
func SplitRuleLine(line string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(line[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, strings.TrimSpace(line[start:]))
	return parts
}

type Logic struct {
	ruleType      C.RuleType
	payload       string
	adapter       string
	rules         []C.Rule
	needResolveIP bool
	needProcess   bool
}

func (l *Logic) RuleType() C.RuleType {
	return l.ruleType
}

func (l *Logic) Match(metadata *C.Metadata) bool {
	switch l.ruleType {
	case C.AND:
		for _, rule := range l.rules {
			if !rule.Match(metadata) {
				return false
			}
		}
		return len(l.rules) > 0
	case C.OR:
		for _, rule := range l.rules {
			if rule.Match(metadata) {
				return true
			}
		}
		return false
	case C.NOT:
		if len(l.rules) == 0 {
			return false
		}
		return !l.rules[0].Match(metadata)
	default:
		return false
	}
}

func (l *Logic) Adapter() string {
	return l.adapter
}

func (l *Logic) Payload() string {
	return l.payload
}

func (l *Logic) ShouldResolveIP() bool {
	return l.needResolveIP
}

func (l *Logic) ShouldFindProcess() bool {
	return l.needProcess
}

func NewLogic(ruleType C.RuleType, payload, adapter string) (*Logic, error) {
	trimmed := strings.TrimSpace(payload)
	if len(trimmed) < 2 || trimmed[0] != '(' || trimmed[len(trimmed)-1] != ')' {
		return nil, fmt.Errorf("invalid logic rule payload: %s", payload)
	}
	inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	rawSubRules := SplitRuleLine(inner)
	if len(rawSubRules) == 0 {
		return nil, fmt.Errorf("empty logic rule payload: %s", payload)
	}
	if ruleType == C.NOT && len(rawSubRules) != 1 {
		return nil, fmt.Errorf("NOT rule requires exactly 1 sub-rule, got %d", len(rawSubRules))
	}

	subRules := make([]C.Rule, 0, len(rawSubRules))
	needResolveIP := false
	needProcess := false
	for _, rawSub := range rawSubRules {
		sub := strings.TrimSpace(rawSub)
		if len(sub) < 2 || sub[0] != '(' || sub[len(sub)-1] != ')' {
			return nil, fmt.Errorf("invalid sub-rule in logic rule: %s", rawSub)
		}
		subInner := strings.TrimSpace(sub[1 : len(sub)-1])
		tokens := SplitRuleLine(subInner)
		if len(tokens) < 2 {
			return nil, fmt.Errorf("invalid sub-rule format: %s", rawSub)
		}
		tp := tokens[0]
		subPayload := tokens[1]
		var params []string
		if len(tokens) > 2 {
			params = tokens[2:]
		}
		parsed, err := ParseRule(tp, subPayload, "", params)
		if err != nil {
			return nil, err
		}
		if parsed.ShouldResolveIP() {
			needResolveIP = true
		}
		if parsed.ShouldFindProcess() {
			needProcess = true
		}
		subRules = append(subRules, parsed)
	}

	return &Logic{
		ruleType:      ruleType,
		payload:       trimmed,
		adapter:       adapter,
		rules:         subRules,
		needResolveIP: needResolveIP,
		needProcess:   needProcess,
	}, nil
}
