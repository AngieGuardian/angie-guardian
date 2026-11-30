// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package intel

import (
	"encoding/json/v2"
	"fmt"
	"net/netip"
	"time"
)

const (
	maxCrawlerBody     = 1 << 20
	maxCrawlerPrefixes = 4096
	crawlerRefresh     = 12 * time.Hour
	crawlerFreshFor    = 14 * time.Hour
	crawlerUsableFor   = 48 * time.Hour
)

// CrawlerSource describes a built-in published prefix list.
type CrawlerSource struct {
	Name string
	URL  string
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
	return false, st.source == "url" && st.lastError == "" && now.Sub(st.refreshed) <= crawlerFreshFor
}

func (st *feedState) crawlerUsable(now time.Time) bool {
	return st != nil && st.set != nil && !st.refreshed.After(now) && now.Sub(st.refreshed) <= crawlerUsableFor
}

func parseCrawlerPrefixes(raw []byte) ([]netip.Prefix, error) {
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
	mappedBase := netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff})
	for i, entry := range document.Prefixes {
		v4, isV4 := entry["ipv4Prefix"]
		rawPrefix := entry["ipv6Prefix"]
		if isV4 {
			rawPrefix = v4
		}
		prefix, err := netip.ParsePrefix(rawPrefix)
		if len(entry) != 1 || err != nil || prefix.Bits() == 0 || prefix.Addr().Is4() != isV4 {
			return nil, fmt.Errorf("invalid crawler prefix at index %d", i)
		}
		switch {
		case prefix.Addr().Is4In6() && prefix.Bits() > 96:
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		case !isV4 && prefix.Contains(mappedBase):
			return nil, fmt.Errorf("crawler prefix at index %d covers all mapped IPv4 addresses", i)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}
