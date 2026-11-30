// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package intel

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsconf"
	"codeberg.org/miekg/dns/dnsutil"
)

func (f *feed) resolveCrawler(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cfg := f.crawlerResolverConfig
	if cfg == nil {
		var err error
		cfg, err = dnsconf.FromFile("/etc/resolv.conf")
		if err != nil {
			return nil, fmt.Errorf("read crawler DNS resolver configuration: %w", err)
		}
	}
	var expiresAt time.Time
	addresses := make(map[netip.Addr]struct{})
	preferredServer := 0
	for _, host := range f.crawlerDNSNames {
		usable := false
		for _, family := range []uint16{dns.TypeA, dns.TypeAAAA} {
			started := time.Now()
			answer, err := queryCrawlerDNS(ctx, cfg, host, family, &preferredServer)
			if err != nil {
				return nil, fmt.Errorf("resolve %s %s: %w", host, dns.TypeToString[family], err)
			}
			records, ttl, err := crawlerDNSRecords(answer, host, family)
			if err != nil {
				return nil, fmt.Errorf("resolve %s %s: %w", host, dns.TypeToString[family], err)
			}
			expiry := started.Add(time.Duration(ttl) * time.Second)
			if expiresAt.IsZero() || expiry.Before(expiresAt) {
				expiresAt = expiry
			}
			for _, addr := range records {
				addr = addr.Unmap()
				if publicCrawlerAddr(addr) {
					usable = true
					addresses[addr] = struct{}{}
					if len(addresses) > maxCrawlerPrefixes {
						return nil, fmt.Errorf("crawler DNS exceeds %d addresses", maxCrawlerPrefixes)
					}
				}
			}
		}
		if !usable {
			return nil, fmt.Errorf("no public crawler addresses for %s", host)
		}
	}
	lines := make([]string, 0, len(addresses))
	for addr := range addresses {
		lines = append(lines, addr.String())
	}
	slices.Sort(lines)
	// Persist the absolute expiry with the addresses. Restarts cannot refresh
	// the TTL of a cached snapshot, and older address-only files are unusable.
	return []byte(expiresAt.Format(time.RFC3339Nano) + "\n" + strings.Join(lines, "\n") + "\n"), nil
}

// Query one family at a time so a successful A answer cannot mask a failed
// AAAA answer (or vice versa). Only NOERROR, including NODATA, is usable.
func queryCrawlerDNS(ctx context.Context, cfg *dnsconf.Config, host string, family uint16, preferredServer *int) (*dns.Msg, error) {
	request := dns.NewMsg(host, family)
	client := dns.NewClient()
	network := cfg.Network
	if network == "" {
		network = "udp"
	}
	err := fmt.Errorf("no usable DNS resolver configured")
	for offset := range cfg.Servers {
		index := (*preferredServer + offset) % len(cfg.Servers)
		address := net.JoinHostPort(cfg.Servers[index], cfg.Port)
		var answer *dns.Msg
		answer, err = exchangeCrawlerDNS(ctx, client, request, network, address)
		if err == nil && network == "udp" && answer.Truncated {
			answer, err = exchangeCrawlerDNS(ctx, client, request, "tcp", address)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		if !answer.Response || answer.Truncated || answer.Opcode != dns.OpcodeQuery || len(answer.Question) != 1 ||
			!strings.EqualFold(answer.Question[0].Header().Name, request.Question[0].Header().Name) ||
			dns.RRToType(answer.Question[0]) != family || answer.Question[0].Header().Class != dns.ClassINET {
			err = fmt.Errorf("invalid DNS response")
			continue
		}
		if answer.Rcode != dns.RcodeSuccess {
			err = fmt.Errorf("DNS response code %d (%s)", answer.Rcode, dns.RcodeToString[answer.Rcode])
			continue
		}
		// Keep using the working resolver for this refresh, including when
		// its valid answer has no records for the requested family.
		*preferredServer = index
		return answer, nil
	}
	return nil, err
}

func exchangeCrawlerDNS(ctx context.Context, client *dns.Client, request *dns.Msg, network, address string) (*dns.Msg, error) {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// The client's socket deadlines are per read and write. Also enforce the
	// overall refresh deadline if the connection is already waiting for DNS.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	answer, _, err := client.ExchangeWithConn(ctx, request, conn)
	return answer, err
}

func crawlerDNSRecords(answer *dns.Msg, host string, family uint16) ([]netip.Addr, uint32, error) {
	owner := dnsutil.Canonical(host)
	ttl := ^uint32(0)
	// Follow only the aliases and records for the requested name. Include
	// alias TTLs, since an alias rotation can also change the address set.
	for range len(answer.Answer) + 1 {
		var alias string
		var addresses []netip.Addr
		for _, record := range answer.Answer {
			header := record.Header()
			if header.Class != dns.ClassINET || dnsutil.Canonical(header.Name) != owner {
				continue
			}
			switch rr := record.(type) {
			case *dns.CNAME:
				alias = dnsutil.Canonical(rr.Target)
			case *dns.A:
				if family != dns.TypeA {
					continue
				}
				addresses = append(addresses, rr.Addr)
			case *dns.AAAA:
				if family != dns.TypeAAAA {
					continue
				}
				addresses = append(addresses, rr.Addr)
			default:
				continue
			}
			ttl = min(ttl, header.TTL)
		}
		if len(addresses) > 0 {
			return addresses, ttl, nil
		}
		if alias == "" {
			// RFC 2308 caps NODATA caching at the lesser of the SOA's TTL
			// and MINIMUM. Without an SOA the absence cannot be cached.
			for _, record := range answer.Ns {
				if soa, ok := record.(*dns.SOA); ok && soa.Hdr.Class == dns.ClassINET && dnsutil.IsBelow(dnsutil.Canonical(soa.Hdr.Name), owner) {
					return nil, min(ttl, soa.Hdr.TTL, soa.Minttl), nil
				}
			}
			return nil, 0, nil
		}
		owner = alias
	}
	return nil, 0, fmt.Errorf("cyclic DNS alias chain")
}
