package common

import (
	"net"
	"net/netip"

	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

var getLocalInterfaces = iface.Interfaces

// OnLink matches when the host currently has an active non-loopback interface
// address inside cidr and the destination IP is inside cidr as well, e.g.
// ON-LINK,192.168.6.0/24,DIRECT.
type OnLink struct {
	Base
	adapter     string
	cidr        netip.Prefix
	noResolveIP bool
}

func NewOnLink(cidr, adapter string, noResolveIP bool) (*OnLink, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, errPayload
	}
	return &OnLink{
		adapter:     adapter,
		cidr:        prefix.Masked(),
		noResolveIP: noResolveIP,
	}, nil
}

func (o *OnLink) RuleType() C.RuleType {
	return C.OnLink
}

func (o *OnLink) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	ip := metadata.DstIP
	if ip.IsValid() {
		ip = ip.Unmap().WithZone("")
		if isFakeIPAddr(ip) || !o.cidr.Contains(ip) {
			return false, o.adapter
		}
		return localInterfaceInPrefix(o.cidr), o.adapter
	}

	if o.noResolveIP || helper.ResolveIP == nil {
		return false, o.adapter
	}
	// Check local interface membership before triggering DNS resolution so
	// fake-ip domains are not unnecessarily resolved when off-subnet.
	if !localInterfaceInPrefix(o.cidr) {
		return false, o.adapter
	}

	helper.ResolveIP()
	ip = metadata.DstIP
	if !ip.IsValid() {
		return false, o.adapter
	}
	ip = ip.Unmap().WithZone("")
	if isFakeIPAddr(ip) {
		return false, o.adapter
	}
	return o.cidr.Contains(ip), o.adapter
}

func isFakeIPAddr(ip netip.Addr) bool {
	// Fake IPs only exist inside the TUN, they are not real on-link addresses.
	return resolver.IsFakeIP(ip) || resolver.IsFakeBroadcastIP(ip)
}

func localInterfaceInPrefix(prefix netip.Prefix) bool {
	itfs, err := getLocalInterfaces()
	if err != nil {
		return false
	}
	for _, itf := range itfs {
		if itf.Flags&net.FlagUp == 0 || itf.Flags&net.FlagLoopback != 0 {
			continue
		}
		if interfaceHasAddrInPrefix(itf, prefix) {
			return true
		}
	}
	return false
}

func interfaceHasAddrInPrefix(itf *iface.Interface, prefix netip.Prefix) bool {
	for _, addr := range itf.Addresses {
		if prefix.Contains(addr.Addr().Unmap()) {
			return true
		}
	}
	return false
}

func (o *OnLink) Adapter() string {
	return o.adapter
}

func (o *OnLink) Payload() string {
	return o.cidr.String()
}

var _ C.Rule = (*OnLink)(nil)
