package resolver

import (
	"fmt"
	"net"
	"strings"

	"github.com/Dreamacro/clash/component/trie"
)

const maxHostAliasDepth = 8

// HostValue represents one or more static host targets (IP addresses and/or CNAME domain aliases).
type HostValue struct {
	IPs     []net.IP
	Domains []string
}

// ParseHostValue parses a raw YAML hosts value (single string or slice of strings)
// into IP addresses and/or CNAME domain aliases.
func ParseHostValue(raw any) (HostValue, error) {
	var items []string
	switch v := raw.(type) {
	case string:
		items = []string{v}
	case []string:
		items = v
	case []any:
		items = make([]string, 0, len(v))
		for _, item := range v {
			str, ok := item.(string)
			if !ok {
				return HostValue{}, fmt.Errorf("%v is not a valid host target", item)
			}
			items = append(items, str)
		}
	default:
		return HostValue{}, fmt.Errorf("%v is not a valid host target", raw)
	}

	var value HostValue
	for _, item := range items {
		target := strings.TrimSpace(item)
		target = strings.TrimPrefix(target, "domain:")
		target = strings.TrimSuffix(target, ".")
		if target == "" {
			continue
		}
		if ip := net.ParseIP(target); ip != nil {
			value.IPs = append(value.IPs, ip)
			continue
		}
		if !isValidHostDomain(target) {
			return HostValue{}, fmt.Errorf("%s is not a valid IP or domain", item)
		}
		value.Domains = append(value.Domains, target)
	}
	if len(value.IPs) == 0 && len(value.Domains) == 0 {
		return HostValue{}, fmt.Errorf("%v is not a valid IP or domain", raw)
	}
	return value, nil
}

func isValidHostDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	if strings.ContainsAny(domain, " \t\r\n/:*?") {
		return false
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// ExtractHostValue converts a trie node payload into a HostValue.
// Supports legacy net.IP / []net.IP values as well as HostValue and domain strings.
func ExtractHostValue(data any) (HostValue, bool) {
	switch v := data.(type) {
	case HostValue:
		if len(v.IPs) == 0 && len(v.Domains) == 0 {
			return HostValue{}, false
		}
		return v, true
	case *HostValue:
		if v == nil || (len(v.IPs) == 0 && len(v.Domains) == 0) {
			return HostValue{}, false
		}
		return *v, true
	case net.IP:
		if v == nil {
			return HostValue{}, false
		}
		return HostValue{IPs: []net.IP{v}}, true
	case []net.IP:
		if len(v) == 0 {
			return HostValue{}, false
		}
		return HostValue{IPs: v}, true
	case string:
		if v == "" {
			return HostValue{}, false
		}
		if ip := net.ParseIP(v); ip != nil {
			return HostValue{IPs: []net.IP{ip}}, true
		}
		return HostValue{Domains: []string{strings.TrimSuffix(v, ".")}}, true
	case []string:
		if len(v) == 0 {
			return HostValue{}, false
		}
		hv, err := ParseHostValue(v)
		if err != nil {
			return HostValue{}, false
		}
		return hv, true
	default:
		return HostValue{}, false
	}
}

// ResolveHosts resolves host against the hosts trie, following chained domain aliases
// with cycle protection. Returns either static IPs or the final alias domain target.
func ResolveHosts(tree *trie.DomainTrie, host string) (ips []net.IP, targetDomain string, matched bool) {
	if tree == nil {
		return nil, "", false
	}
	current := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if current == "" {
		return nil, "", false
	}
	visited := make(map[string]struct{}, 4)
	for depth := 0; depth < maxHostAliasDepth; depth++ {
		lower := strings.ToLower(current)
		if _, seen := visited[lower]; seen {
			break
		}
		visited[lower] = struct{}{}

		node := tree.Search(current)
		if node == nil {
			if depth == 0 {
				return nil, "", false
			}
			return nil, current, true
		}
		hv, ok := ExtractHostValue(node.Data)
		if !ok {
			if depth == 0 {
				return nil, "", false
			}
			return nil, current, true
		}
		if len(hv.IPs) > 0 {
			return hv.IPs, "", true
		}
		if len(hv.Domains) == 0 {
			if depth == 0 {
				return nil, "", false
			}
			return nil, current, true
		}
		nextDomain := strings.TrimSuffix(strings.TrimSpace(hv.Domains[0]), ".")
		if nextDomain == "" {
			if depth == 0 {
				return nil, "", false
			}
			return nil, current, true
		}
		current = nextDomain
	}
	return nil, current, true
}

// LookupHostIP returns a static IP from the hosts trie if host (or its alias chain)
// resolves to static IP entries.
func LookupHostIP(tree *trie.DomainTrie, host string) (net.IP, bool) {
	ips, _, matched := ResolveHosts(tree, host)
	if !matched || len(ips) == 0 {
		return nil, false
	}
	if v4 := FilterIPv4(ips); len(v4) > 0 {
		return v4[0], true
	}
	if !DisableIPv6 {
		if v6 := FilterIPv6(ips); len(v6) > 0 {
			return v6[0], true
		}
	}
	return ips[0], true
}

// FilterIPv4 returns all IPv4 addresses from ips normalized to 4-byte form.
func FilterIPv4(ips []net.IP) []net.IP {
	var out []net.IP
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, v4)
		}
	}
	return out
}

// FilterIPv6 returns all pure IPv6 addresses from ips.
func FilterIPv6(ips []net.IP) []net.IP {
	var out []net.IP
	for _, ip := range ips {
		if ip.To4() == nil && ip.To16() != nil {
			out = append(out, ip.To16())
		}
	}
	return out
}
