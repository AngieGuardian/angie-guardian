// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package intel

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"html"
	"net/netip"
	"regexp"
	"time"
)

// CrawlerFormat describes the publisher's address list format. The zero
// value uses JSON with ipv4Prefix and ipv6Prefix fields.
type CrawlerFormat uint8

const (
	CrawlerPlainText CrawlerFormat = iota + 1
	CrawlerAmazonHTML
	CrawlerLumarJSON
)

// Lumar links a release-dated file from its crawler page. Resolve the current
// link on refresh and restrict it to Lumar's own IP-list publication path.
var lumarListLink = regexp.MustCompile(`href="(https://www\.lumar\.io/wp-content/uploads/[0-9]{4}/[0-9]{2}/lumar_ip_list_[a-z0-9_]+\.json)"`)

const (
	maxCrawlerBody     = 1 << 20
	maxCrawlerPrefixes = 4096
	crawlerRefresh     = 12 * time.Hour
	crawlerFreshFor    = 14 * time.Hour
	crawlerUsableFor   = 48 * time.Hour
)

// CrawlerSource describes addresses published by a built-in crawler operator.
// DNSNames, when set, supplies the exact names to resolve and URL identifies
// the publisher's documentation. Other sources are fetched over HTTPS.
type CrawlerSource struct {
	Name     string
	URL      string
	DNSNames []string
	Format   CrawlerFormat
}

// CrawlerStatus reports whether an IP list is available for verification.
type CrawlerStatus struct {
	Name        string     `json:"name"`
	Source      string     `json:"source"`
	Usable      bool       `json:"usable"`
	LoadedFrom  string     `json:"loaded_from,omitempty"`
	Entries     int        `json:"entries"`
	LastRefresh *time.Time `json:"last_refresh,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

func (f *feed) crawlerStatus(now time.Time) CrawlerStatus {
	status := CrawlerStatus{Name: f.cfg.Name, Source: f.cfg.URL}
	st := f.state.Load()
	if st == nil {
		return status
	}
	status.LastError = st.lastError
	if st.set != nil {
		status.Usable = st.crawlerUsable(now)
		status.LoadedFrom = st.source
		status.Entries = st.entries
		status.LastRefresh = &st.refreshed
	}
	return status
}

// CrawlerMatch checks a local snapshot. A match is definitive while the list
// is usable. Only a fresh live list with no later error can prove a miss.
func (p *Provider) CrawlerMatch(source string, addr netip.Addr) (matches, definitive bool) {
	if p == nil || !addr.IsValid() {
		return false, false
	}
	f := p.crawlers[source]
	if f == nil {
		return false, false
	}
	return f.crawlerMatch(addr, time.Now())
}

func (f *feed) crawlerMatch(addr netip.Addr, now time.Time) (matches, definitive bool) {
	st := f.state.Load()
	if !st.crawlerUsable(now) {
		return false, false
	}
	if st.set.Contains(addr.Unmap()) {
		return true, true
	}
	return false, st.liveCrawlerSnapshot() && (!st.dnsExpiresAt.IsZero() || now.Sub(st.refreshed) <= crawlerFreshFor)
}

func (st *feedState) liveCrawlerSnapshot() bool {
	return st != nil && (st.source == "url" || st.source == "dns") && st.lastError == ""
}

func (st *feedState) crawlerUsable(now time.Time) bool {
	if st == nil || st.set == nil || st.refreshed.After(now) {
		return false
	}
	if !st.dnsExpiresAt.IsZero() {
		return now.Before(st.dnsExpiresAt)
	}
	return now.Sub(st.refreshed) <= crawlerUsableFor
}

func parseCrawlerPrefixes(raw []byte, format CrawlerFormat) ([]netip.Prefix, error) {
	if format == CrawlerAmazonHTML {
		// Amazon publishes one JSON listing in a code block on each bot's
		// official address page. Reject a changed or ambiguous document.
		opening := []byte(`<pre><code class="container">`)
		_, block, found := bytes.Cut(raw, opening)
		listing, rest, closed := bytes.Cut(block, []byte(`</code></pre>`))
		if !found || !closed || bytes.Contains(rest, opening) || bytes.Contains(listing, opening) {
			return nil, fmt.Errorf("expected one crawler address code block")
		}
		raw = []byte(html.UnescapeString(string(listing)))
	}
	var document struct {
		Prefixes []map[string]string `json:"prefixes"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, fmt.Errorf("invalid crawler prefix list: %w", err)
	}
	if n := len(document.Prefixes); n == 0 || n > maxCrawlerPrefixes {
		return nil, fmt.Errorf("crawler list must contain 1 to %d prefixes, got %d", maxCrawlerPrefixes, n)
	}
	prefixes := make([]netip.Prefix, 0, len(document.Prefixes))
	for i, entry := range document.Prefixes {
		if format == CrawlerLumarJSON {
			if kind := entry["type"]; kind != "static" && kind != "regional" {
				return nil, fmt.Errorf("unsupported Lumar address type at index %d", i)
			}
			delete(entry, "type")
			delete(entry, "region")
		}
		v4, isV4 := entry["ipv4Prefix"]
		rawPrefix := entry["ipv6Prefix"]
		if isV4 {
			rawPrefix = v4
		}
		if format == CrawlerAmazonHTML {
			if value, ok := entry["ip_prefix"]; ok {
				rawPrefix, isV4 = value, true
			}
			if addr, err := netip.ParseAddr(rawPrefix); err == nil && addr.Zone() == "" {
				rawPrefix = netip.PrefixFrom(addr, addr.BitLen()).String()
			}
		}
		prefix, err := netip.ParsePrefix(rawPrefix)
		if len(entry) != 1 || err != nil || prefix.Addr().Is4() != isV4 {
			return nil, fmt.Errorf("invalid crawler prefix at index %d", i)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return validateCrawlerPrefixes(prefixes)
}

func validateCrawlerPrefixes(prefixes []netip.Prefix) ([]netip.Prefix, error) {
	if n := len(prefixes); n == 0 || n > maxCrawlerPrefixes {
		return nil, fmt.Errorf("crawler list must contain 1 to %d prefixes, got %d", maxCrawlerPrefixes, n)
	}
	mappedBase := netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff})
	for i, prefix := range prefixes {
		switch {
		case !prefix.IsValid() || prefix.Bits() == 0:
			return nil, fmt.Errorf("invalid or default crawler prefix at index %d", i)
		case prefix.Addr().Is4In6() && prefix.Bits() > 96:
			prefixes[i] = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked()
		case prefix.Contains(mappedBase):
			return nil, fmt.Errorf("crawler prefix at index %d covers all mapped IPv4 addresses", i)
		}
	}
	return prefixes, nil
}

var nonPublicCrawlerRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func publicCrawlerAddr(addr netip.Addr) bool {
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Zone() != "" {
		return false
	}
	for _, prefix := range nonPublicCrawlerRanges {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
