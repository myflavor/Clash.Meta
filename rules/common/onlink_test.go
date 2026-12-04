package common

import (
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

type stubFakeIPEnhancer struct {
	prefix netip.Prefix
	gw     netip.Addr
	bcast  netip.Addr
}

func (s *stubFakeIPEnhancer) FakeIPEnabled() bool  { return true }
func (s *stubFakeIPEnhancer) MappingEnabled() bool { return true }
func (s *stubFakeIPEnhancer) IsFakeIP(ip netip.Addr) bool {
	return s.prefix.Contains(ip) && ip != s.gw && ip != s.bcast
}
func (s *stubFakeIPEnhancer) IsFakeBroadcastIP(ip netip.Addr) bool {
	return ip == s.bcast
}
func (s *stubFakeIPEnhancer) IsExistFakeIP(ip netip.Addr) bool       { return s.IsFakeIP(ip) }
func (s *stubFakeIPEnhancer) FindHostByIP(netip.Addr) (string, bool) { return "", false }
func (s *stubFakeIPEnhancer) FlushFakeIP() error                     { return nil }
func (s *stubFakeIPEnhancer) InsertHostByIP(netip.Addr, string)      {}
func (s *stubFakeIPEnhancer) StoreFakePoolState()                    {}

func withMockInterfaces(t *testing.T, itfs map[string]*iface.Interface) {
	t.Helper()
	prev := getLocalInterfaces
	getLocalInterfaces = func() (map[string]*iface.Interface, error) {
		return itfs, nil
	}
	t.Cleanup(func() {
		getLocalInterfaces = prev
	})
}

func withMockFakeIP(t *testing.T, prefix string, gw, bcast string) {
	t.Helper()
	prev := resolver.DefaultHostMapper
	resolver.DefaultHostMapper = &stubFakeIPEnhancer{
		prefix: netip.MustParsePrefix(prefix),
		gw:     netip.MustParseAddr(gw),
		bcast:  netip.MustParseAddr(bcast),
	}
	t.Cleanup(func() {
		resolver.DefaultHostMapper = prev
	})
}

func TestParseRulePayloadOnLink(t *testing.T) {
	cases := []struct {
		raw        string
		needTarget bool
		payload    string
		target     string
		params     []string
	}{
		{"ON-LINK,192.168.6.0/24,DIRECT", true, "192.168.6.0/24", "DIRECT", nil},
		{"ON-LINK,192.168.6.0/24,DIRECT,no-resolve", true, "192.168.6.0/24", "DIRECT", []string{"no-resolve"}},
		{"ON-LINK,DIRECT", true, "DIRECT", "", nil},
		{"ON-LINK,192.168.6.0/24", false, "192.168.6.0/24", "", nil},
		{"ON-LINK,192.168.6.0/24,no-resolve", false, "192.168.6.0/24", "", []string{"no-resolve"}},
	}
	for _, c := range cases {
		t.Run(c.raw, func(t *testing.T) {
			tp, payload, target, params := ParseRulePayload(c.raw, c.needTarget)
			if tp != "ON-LINK" {
				t.Fatalf("tp = %q, want ON-LINK", tp)
			}
			if payload != c.payload {
				t.Fatalf("payload = %q, want %q", payload, c.payload)
			}
			if target != c.target {
				t.Fatalf("target = %q, want %q", target, c.target)
			}
			if !reflect.DeepEqual(params, c.params) {
				t.Fatalf("params = %v, want %v", params, c.params)
			}
		})
	}
}

func TestNewOnLinkCIDR(t *testing.T) {
	rule, err := NewOnLink("192.168.6.0/24", "DIRECT", false)
	if err != nil {
		t.Fatal(err)
	}
	if rule.Payload() != "192.168.6.0/24" {
		t.Fatalf("payload = %q", rule.Payload())
	}
	if rule.RuleType() != C.OnLink {
		t.Fatalf("rule type = %v, want OnLink", rule.RuleType())
	}

	if _, err := NewOnLink("", "DIRECT", false); err == nil {
		t.Fatal("expected empty CIDR error")
	}
	if _, err := NewOnLink("not-a-cidr", "DIRECT", false); err == nil {
		t.Fatal("expected invalid CIDR error")
	}

	metadata := &C.Metadata{DstIP: netip.MustParseAddr("10.0.0.1")}
	if matched, _ := rule.Match(metadata, C.RuleMatchHelper{}); matched {
		t.Fatal("destination outside the CIDR must not match")
	}
}

func TestOnLinkCIDRMatchAndFakeIP(t *testing.T) {
	withMockFakeIP(t, "198.18.0.0/16", "198.18.0.1", "198.18.255.255")

	rule, err := NewOnLink("192.168.6.0/24", "DIRECT", false)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("matches when host and destination are in CIDR", func(t *testing.T) {
		withMockInterfaces(t, map[string]*iface.Interface{
			"wlan0": {
				Name:      "wlan0",
				Flags:     net.FlagUp,
				Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.6.100/24")},
			},
		})
		md := &C.Metadata{DstIP: netip.MustParseAddr("192.168.6.10")}
		matched, adapter := rule.Match(md, C.RuleMatchHelper{})
		if !matched || adapter != "DIRECT" {
			t.Fatalf("got (%v, %q), want (true, DIRECT)", matched, adapter)
		}

		// IPv4-mapped IPv6 destination should also match.
		mdMapped := &C.Metadata{DstIP: netip.MustParseAddr("::ffff:192.168.6.10")}
		if matched, _ := rule.Match(mdMapped, C.RuleMatchHelper{}); !matched {
			t.Fatal("expected IPv4-mapped IPv6 destination in CIDR to match")
		}
	})

	t.Run("does not resolve DNS when host is off-subnet", func(t *testing.T) {
		withMockInterfaces(t, map[string]*iface.Interface{
			"wlan0": {
				Name:      "wlan0",
				Flags:     net.FlagUp,
				Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.50/24")},
			},
		})
		resolved := false
		md := &C.Metadata{Host: "google.com", DNSMode: C.DNSFakeIP}
		matched, _ := rule.Match(md, C.RuleMatchHelper{
			ResolveIP: func() {
				resolved = true
				md.DstIP = netip.MustParseAddr("192.168.6.10")
			},
		})
		if matched {
			t.Fatal("must not match when host is outside CIDR")
		}
		if resolved {
			t.Fatal("ResolveIP must not be called when host is outside CIDR")
		}
	})

	t.Run("resolves fake-ip domain when host is on-subnet", func(t *testing.T) {
		withMockInterfaces(t, map[string]*iface.Interface{
			"wlan0": {
				Name:      "wlan0",
				Flags:     net.FlagUp,
				Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.6.100/24")},
			},
		})
		resolved := false
		md := &C.Metadata{Host: "nas.example.com", DNSMode: C.DNSFakeIP}
		matched, adapter := rule.Match(md, C.RuleMatchHelper{
			ResolveIP: func() {
				resolved = true
				md.DstIP = netip.MustParseAddr("192.168.6.10")
			},
		})
		if !resolved || !matched || adapter != "DIRECT" {
			t.Fatalf("got resolved=%v matched=%v adapter=%q, want true/true/DIRECT", resolved, matched, adapter)
		}
	})

	t.Run("respects no-resolve when host is on-subnet", func(t *testing.T) {
		withMockInterfaces(t, map[string]*iface.Interface{
			"wlan0": {
				Name:      "wlan0",
				Flags:     net.FlagUp,
				Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.6.100/24")},
			},
		})
		noResolveRule, err := NewOnLink("192.168.6.0/24", "DIRECT", true)
		if err != nil {
			t.Fatal(err)
		}
		resolved := false
		md := &C.Metadata{Host: "nas.example.com", DNSMode: C.DNSFakeIP}
		matched, _ := noResolveRule.Match(md, C.RuleMatchHelper{
			ResolveIP: func() {
				resolved = true
				md.DstIP = netip.MustParseAddr("192.168.6.10")
			},
		})
		if resolved || matched {
			t.Fatalf("no-resolve rule must not resolve or match unresolved domain (resolved=%v, matched=%v)", resolved, matched)
		}
	})

	t.Run("excludes fake-ip and broadcast fake-ip even if CIDR matches", func(t *testing.T) {
		withMockInterfaces(t, map[string]*iface.Interface{
			"eth0": {
				Name:      "eth0",
				Flags:     net.FlagUp,
				Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.0.50/16")},
			},
		})
		fakeRangeRule, err := NewOnLink("198.18.0.0/16", "DIRECT", false)
		if err != nil {
			t.Fatal(err)
		}
		for _, ip := range []string{"198.18.0.10", "198.18.255.255"} {
			md := &C.Metadata{DstIP: netip.MustParseAddr(ip)}
			if matched, _ := fakeRangeRule.Match(md, C.RuleMatchHelper{}); matched {
				t.Fatalf("fake IP %s must not match ON-LINK", ip)
			}
		}

		// Also reject if DNS resolution returns a fake IP.
		md := &C.Metadata{Host: "fake.example.com"}
		matched, _ := fakeRangeRule.Match(md, C.RuleMatchHelper{
			ResolveIP: func() {
				md.DstIP = netip.MustParseAddr("198.18.0.10")
			},
		})
		if matched {
			t.Fatal("resolved fake IP must not match ON-LINK")
		}
	})

	t.Run("ignores loopback and down interfaces", func(t *testing.T) {
		withMockInterfaces(t, map[string]*iface.Interface{
			"lo": {
				Name:      "lo",
				Flags:     net.FlagUp | net.FlagLoopback,
				Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.6.2/24")},
			},
			"eth0": {
				Name:      "eth0",
				Flags:     0,
				Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.6.3/24")},
			},
		})
		md := &C.Metadata{DstIP: netip.MustParseAddr("192.168.6.10")}
		if matched, _ := rule.Match(md, C.RuleMatchHelper{}); matched {
			t.Fatal("loopback and down interfaces must not satisfy ON-LINK")
		}
	})
}

func TestInterfaceHasAddrInPrefix(t *testing.T) {
	itf := &iface.Interface{
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("192.168.6.100/24"),
		},
	}
	if !interfaceHasAddrInPrefix(itf, netip.MustParsePrefix("192.168.6.0/24")) {
		t.Fatal("interface address is inside the prefix")
	}
	if interfaceHasAddrInPrefix(itf, netip.MustParsePrefix("192.168.7.0/24")) {
		t.Fatal("interface address is outside the prefix")
	}
}
