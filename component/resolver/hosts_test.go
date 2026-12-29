package resolver

import (
	"net"
	"testing"

	"github.com/Dreamacro/clash/component/trie"
)

func TestParseAndResolveHosts(t *testing.T) {
	tree := trie.New()

	ipVal, err := ParseHostValue("1.2.3.4")
	if err != nil {
		t.Fatalf("ParseHostValue IP failed: %v", err)
	}
	_ = tree.Insert("static.example.com", ipVal)

	listVal, err := ParseHostValue([]any{"10.0.0.1", "2001:db8::1"})
	if err != nil {
		t.Fatalf("ParseHostValue list failed: %v", err)
	}
	_ = tree.Insert("dual.example.com", listVal)

	cnameVal, err := ParseHostValue("target.bntennode.com")
	if err != nil {
		t.Fatalf("ParseHostValue domain failed: %v", err)
	}
	_ = tree.Insert("alias.bntennode.com", cnameVal)

	chainVal, err := ParseHostValue("domain:static.example.com.")
	if err != nil {
		t.Fatalf("ParseHostValue domain prefix failed: %v", err)
	}
	_ = tree.Insert("chain.example.com", chainVal)

	cycleA, _ := ParseHostValue("cycle-b.example.com")
	cycleB, _ := ParseHostValue("cycle-a.example.com")
	_ = tree.Insert("cycle-a.example.com", cycleA)
	_ = tree.Insert("cycle-b.example.com", cycleB)

	// Static IP
	ips, alias, ok := ResolveHosts(tree, "static.example.com")
	if !ok || alias != "" || len(ips) != 1 || !ips[0].Equal(net.ParseIP("1.2.3.4")) {
		t.Fatalf("unexpected static result: ips=%v alias=%q ok=%v", ips, alias, ok)
	}

	// Dual stack list
	ips, alias, ok = ResolveHosts(tree, "dual.example.com")
	if !ok || alias != "" || len(FilterIPv4(ips)) != 1 || len(FilterIPv6(ips)) != 1 {
		t.Fatalf("unexpected dual result: ips=%v alias=%q ok=%v", ips, alias, ok)
	}

	// Domain CNAME alias
	ips, alias, ok = ResolveHosts(tree, "alias.bntennode.com")
	if !ok || len(ips) != 0 || alias != "target.bntennode.com" {
		t.Fatalf("unexpected alias result: ips=%v alias=%q ok=%v", ips, alias, ok)
	}
	if ip, ok := LookupHostIP(tree, "alias.bntennode.com"); ok || ip != nil {
		t.Fatalf("expected no static IP for pure domain alias, got %v", ip)
	}

	// Chained alias resolving to static IP
	ips, alias, ok = ResolveHosts(tree, "chain.example.com")
	if !ok || alias != "" || len(ips) != 1 || !ips[0].Equal(net.ParseIP("1.2.3.4")) {
		t.Fatalf("unexpected chained result: ips=%v alias=%q ok=%v", ips, alias, ok)
	}
	if ip, ok := LookupHostIP(tree, "chain.example.com"); !ok || !ip.Equal(net.ParseIP("1.2.3.4")) {
		t.Fatalf("expected LookupHostIP to follow chain to 1.2.3.4, got %v (%v)", ip, ok)
	}

	// Cycle protection must terminate cleanly
	ips, alias, ok = ResolveHosts(tree, "cycle-a.example.com")
	if !ok || len(ips) != 0 || alias == "" {
		t.Fatalf("unexpected cycle result: ips=%v alias=%q ok=%v", ips, alias, ok)
	}

	// Invalid host target
	if _, err := ParseHostValue("bad host/path"); err == nil {
		t.Fatalf("expected error for invalid host target")
	}
}
