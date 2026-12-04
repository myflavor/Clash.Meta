package logic_test

import (
	"testing"

	"github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/rules/logic"
	"github.com/metacubex/mihomo/rules/provider"
)

func TestOnLinkInLogicRule(t *testing.T) {
	if _, err := logic.NewAND("((ON-LINK,192.168.6.0/24),(DST-PORT,443))", "DIRECT", rules.ParseRule); err != nil {
		t.Fatalf("valid ON-LINK with CIDR failed: %v", err)
	}
	if _, err := logic.NewAND("((ON-LINK,192.168.6.0/24,no-resolve),(DST-PORT,443))", "DIRECT", rules.ParseRule); err != nil {
		t.Fatalf("valid ON-LINK with CIDR and no-resolve failed: %v", err)
	}
	if _, err := logic.NewAND("((ON-LINK),(DST-PORT,443))", "DIRECT", rules.ParseRule); err == nil {
		t.Fatal("bare ON-LINK without CIDR must return an error")
	}
	if _, err := logic.NewAND("((ON-LINK,192.168.6.1),(DST-PORT,443))", "DIRECT", rules.ParseRule); err == nil {
		t.Fatal("invalid CIDR in logic ON-LINK must return an error")
	}
}

func TestOnLinkInClassicalRuleSet(t *testing.T) {
	s := provider.NewClassicalStrategy(rules.ParseRule)
	s.Insert("ON-LINK,192.168.6.0/24")
	s.Insert("ON-LINK,192.168.6.0/24,no-resolve")
	if s.Count() != 2 {
		t.Fatalf("count = %d, want 2", s.Count())
	}

	// Missing or invalid CIDR must be rejected.
	s.Insert("ON-LINK")
	s.Insert("ON-LINK,192.168.6.1")
	if s.Count() != 2 {
		t.Fatalf("missing/invalid CIDR must not be accepted, count = %d", s.Count())
	}
}
