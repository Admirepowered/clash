package config

import (
	"testing"

	"github.com/Dreamacro/clash/component/resolver"
)

func TestParseHostsDomainAliasAndGroupDefaults(t *testing.T) {
	raw := []byte(`
hosts:
  68dab4cf-8263-47ef-954b-1fa61880dc90.bntennode.com: 4db5b140-9e80-4acc-94e0-d77d103e6d15.bntennode.com
  multi.example.com:
    - 1.1.1.1
    - 2606:4700:4700::1111
proxies:
  - name: demo-ss
    type: ss
    server: 68dab4cf-8263-47ef-954b-1fa61880dc90.bntennode.com
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Auto
    type: url-test
    url: http://cp.cloudflare.com/generate_204
    proxies:
      - demo-ss
  - name: Fallback
    type: fallback
    proxies:
      - demo-ss
rules:
  - MATCH,Auto
`)

	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	ips, alias, ok := resolver.ResolveHosts(cfg.Hosts, "68dab4cf-8263-47ef-954b-1fa61880dc90.bntennode.com")
	if !ok || len(ips) != 0 || alias != "4db5b140-9e80-4acc-94e0-d77d103e6d15.bntennode.com" {
		t.Fatalf("unexpected alias resolution: ips=%v alias=%q ok=%v", ips, alias, ok)
	}
	ips, alias, ok = resolver.ResolveHosts(cfg.Hosts, "multi.example.com")
	if !ok || alias != "" || len(ips) != 2 {
		t.Fatalf("unexpected multi-ip resolution: ips=%v alias=%q ok=%v", ips, alias, ok)
	}
	if _, ok := cfg.Proxies["Auto"]; !ok {
		t.Fatalf("expected Auto proxy group to be parsed")
	}
	if _, ok := cfg.Proxies["Fallback"]; !ok {
		t.Fatalf("expected Fallback proxy group to be parsed")
	}
}
