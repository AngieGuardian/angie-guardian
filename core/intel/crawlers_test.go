// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package intel

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/melroy89/angie-guardian/internal/jitter"
)

const crawlerFixture = `{"creationTime":"2026-09-01T12:44:58","prefixes":[{"ipv4Prefix":"192.0.2.25/32"},{"ipv6Prefix":"2001:db8::/48"},{"ipv6Prefix":"::ffff:198.51.100.0/120"}]}`

func TestCrawlerAmazonAddressPages(t *testing.T) {
	const open = `<pre><code class="container">`
	const close = `</code></pre>`
	const amazon = open + `{"prefixes":[{"ipv4Prefix":"192.0.2.25"}]}` + close
	const search = open + `{&quot;prefixes&quot;:[{&quot;ip_prefix&quot;:&quot;198.51.100.25/32&quot;}]}` + close
	f := &feed{crawler: true, crawlerFormat: CrawlerAmazonHTML}
	now := time.Now()
	for _, tc := range []struct{ page, ip string }{{amazon, "192.0.2.25"}, {search, "198.51.100.25"}} {
		if _, err := f.install([]byte(tc.page), "url", now); err != nil {
			t.Fatal(err)
		}
		if match, definitive := f.crawlerMatch(netip.MustParseAddr(tc.ip), now); !match || !definitive {
			t.Fatalf("publisher address %s did not verify", tc.ip)
		}
	}
	for _, page := range []string{crawlerFixture, amazon + search, strings.TrimSuffix(amazon, close),
		open + `{"prefixes":[{"ip_prefix":"0.0.0.0/0"}]}` + close} {
		if _, err := f.install([]byte(page), "url", now); err == nil {
			t.Fatalf("accepted invalid address page %q", page)
		}
	}
	if match, _ := f.crawlerMatch(netip.MustParseAddr("198.51.100.25"), now); !match {
		t.Fatal("invalid page displaced the last good list")
	}
}

func TestCrawlerLumarAddressList(t *testing.T) {
	const publisher = `https://www.lumar.io/wp-content/uploads/2026/02/lumar_ip_list_feb_2026.json`
	page := []byte(`<a href="` + publisher + `">addresses</a><a href="https://example.com/wp-content/uploads/2026/02/lumar_ip_list_feb_2026.json">other</a>`)
	links := lumarListLink.FindAllSubmatch(page, 2)
	if len(links) != 1 || string(links[0][1]) != publisher {
		t.Fatalf("selected %q, want the publisher list", links)
	}
	const listing = `{"prefixes":[{"ipv4Prefix":"192.0.2.25/32","region":"us","type":"regional"}]}`
	if _, err := parseCrawlerPrefixes([]byte(listing), CrawlerLumarJSON); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCrawlerPrefixes([]byte(strings.Replace(listing, "regional", "stealth", 1)), CrawlerLumarJSON); err == nil {
		t.Fatal("accepted a shared stealth address")
	}
}

func TestCrawlerTextFeedRejectsInvalidUpdates(t *testing.T) {
	f := &feed{crawler: true, crawlerFormat: CrawlerPlainText}
	now := time.Now()
	if _, err := f.install([]byte("192.0.2.25\n2001:db8::25\n"), "url", now); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", "0.0.0.0/0\n", "::/1\n", "203.0.113.1\nbad-address\n"} {
		if _, err := f.install([]byte(invalid), "url", now); err == nil {
			t.Fatalf("accepted invalid text list %q", invalid)
		}
	}
	if match, definitive := f.crawlerMatch(netip.MustParseAddr("2001:db8::25"), now); !match || !definitive {
		t.Fatal("rejected refresh lost the previous list")
	}
}

func TestCrawlerDNSRefreshDelay(t *testing.T) {
	for _, ttl := range []time.Duration{500 * time.Millisecond, 2 * time.Second, 10 * time.Minute} {
		delay := dnsRefreshDelay(ttl)
		latest := delay + time.Duration(float64(delay)*jitter.Fraction)
		if delay <= 0 || latest >= ttl {
			t.Errorf("with %v left, refresh can start as late as %v", ttl, latest)
		}
	}
	if delay := dnsRefreshDelay(0); delay != 5*time.Second {
		t.Errorf("expired DNS snapshot retry delay = %v, want 5s", delay)
	}
}

func TestCrawlerSnapshotLifetime(t *testing.T) {
	f := &feed{crawler: true}
	now := time.Now()
	if _, err := f.install([]byte(crawlerFixture), "url", now); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.25", "::ffff:192.0.2.25", "2001:db8::4", "198.51.100.5"} {
		if matched, definitive := f.crawlerMatch(netip.MustParseAddr(ip), now); !matched || !definitive {
			t.Errorf("%s = %t/%t, want a definitive match", ip, matched, definitive)
		}
	}
	miss := netip.MustParseAddr("192.0.2.26")
	if matched, definitive := f.crawlerMatch(miss, now); matched || !definitive {
		t.Fatalf("live miss = %t/%t", matched, definitive)
	}
	if _, definitive := f.crawlerMatch(miss, now.Add(crawlerFreshFor+time.Second)); definitive {
		t.Fatal("aging list proved a miss")
	}
	if matches, definitive := f.crawlerMatch(netip.MustParseAddr("192.0.2.25"), now.Add(crawlerUsableFor+time.Second)); matches || definitive {
		t.Fatal("expired list verified a crawler")
	}
	for _, invalid := range []string{
		`{}`, `{"prefixes":[]}`, `{"prefixes":[`, `{"prefixes":[{}]}`,
		`{"prefixes":[{"ipv4Prefix":"192.0.2.0/0"}]}`,
		`{"prefixes":[{"ipv6Prefix":"::/1"}]}`,
		`{"prefixes":[{"ipv4Prefix":"2001:db8::/48"}]}`,
		`{"prefixes":[{"ipv4Prefix":"192.0.2.25/32","ipv6Prefix":"2001:db8::/48"}]}`,
		`{"prefixes":[{"ipv4Prefix":"192.0.2.25/32"},{"ipv4Prefix":"bad"}]}`,
		`{"prefixes":[` + strings.Repeat(`{"ipv4Prefix":"192.0.2.25/32"},`, maxCrawlerPrefixes) + `{"ipv4Prefix":"192.0.2.25/32"}]}`,
	} {
		if _, err := f.install([]byte(invalid), "url", now); err == nil {
			t.Errorf("invalid prefix list accepted (size %d)", len(invalid))
		}
	}
	if matched, _ := f.crawlerMatch(netip.MustParseAddr("192.0.2.25"), now); !matched {
		t.Fatal("rejected list displaced the last good list")
	}
}

func TestCrawlerCacheAndSourceIsolation(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.25")
	miss := netip.MustParseAddr("192.0.2.26")
	dir := t.TempDir()
	first := CrawlerSource{Name: "first", URL: "https://first.test/prefixes"}
	second := CrawlerSource{Name: "second", URL: "https://second.test/prefixes"}
	newProvider := func(sources ...CrawlerSource) *Provider {
		t.Helper()
		p, err := New(Config{CacheDir: dir, Crawlers: sources}, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return p
	}
	p := newProvider(first, second)
	f := p.crawlers[first.Name]
	if err := os.WriteFile(f.cachePath(dir), []byte(crawlerFixture), 0600); err != nil {
		t.Fatal(err)
	}
	if f.loadCache(dir).IsZero() {
		t.Fatal("restart did not seed crawler cache")
	}
	if matched, definitive := p.CrawlerMatch(first.Name, addr); !matched || !definitive {
		t.Fatal("cached address did not verify")
	}
	if _, definitive := p.CrawlerMatch(first.Name, miss); definitive {
		t.Fatal("cached list proved a miss")
	}
	if matched, definitive := p.CrawlerMatch(second.Name, addr); matched || definitive {
		t.Fatal("one source verified an address for another")
	}
	if _, found := p.FeedMatch(addr, FeedActionDeny); found || len(p.FeedHits(addr)) != 0 {
		t.Fatal("crawler list appeared in reputation lookups")
	}
	if _, err := f.install([]byte(crawlerFixture), "url", time.Now()); err != nil {
		t.Fatal(err)
	}
	failed := *f.state.Load()
	failed.lastError = "remote unavailable"
	f.state.Store(&failed)
	reloaded := newProvider(first)
	reloaded.SeedURLFeedsFrom(p)
	if status := reloaded.Status().Crawlers[0]; !status.Usable || status.LastError == "" || status.LastRefresh == nil {
		t.Fatalf("reloaded status lost last-good/error information: %+v", status)
	}
	if matched, _ := reloaded.CrawlerMatch(first.Name, addr); !matched {
		t.Fatal("reload lost the last good list during an outage")
	}
	if _, definitive := reloaded.CrawlerMatch(first.Name, miss); definitive {
		t.Fatal("reload lost the failure and proved a miss")
	}
	if _, err := reloaded.crawlers[first.Name].install([]byte(crawlerFixture), "url", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, definitive := reloaded.CrawlerMatch(first.Name, miss); !definitive {
		t.Fatal("fresh fetch did not restore definitive misses")
	}
	first.URL = "https://first.test/replacement"
	changed := newProvider(first)
	changed.SeedURLFeedsFrom(p)
	if !changed.crawlers[first.Name].loadCache(dir).IsZero() {
		t.Fatal("replacement origin reused the old disk cache")
	}
	if matched, definitive := changed.CrawlerMatch(first.Name, addr); matched || definitive {
		t.Fatal("replacement origin reused the old in-memory list")
	}
}

func TestCrawlerFetcher(t *testing.T) {
	var reached atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/target":
			reached.Store(true)
		case "/oversize":
			io.WriteString(w, strings.Repeat(" ", maxCrawlerBody+1))
		case "/valid":
			io.WriteString(w, crawlerFixture)
		}
	}))
	defer server.Close()
	p, err := New(Config{Crawlers: []CrawlerSource{
		{Name: "redirect", URL: server.URL + "/redirect"},
		{Name: "oversize", URL: server.URL + "/oversize"},
		{Name: "valid", URL: server.URL + "/valid"},
	}}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.crawlerClient.Transport = server.Client().Transport
	for _, name := range []string{"redirect", "oversize"} {
		if err := p.crawlers[name].fetch(t.Context(), p.crawlerClient, "", testLogger()); err == nil {
			t.Errorf("%s did not fail", name)
		}
	}
	if reached.Load() {
		t.Fatal("crawler followed a redirect")
	}
	dir := t.TempDir()
	f := p.crawlers["valid"]
	if err := f.fetch(t.Context(), p.crawlerClient, dir, testLogger()); err != nil {
		t.Fatal(err)
	}
	if st := f.crawlerStatus(time.Now()); !st.Usable || st.LoadedFrom != "url" || st.Entries != 3 {
		t.Fatalf("successful fetch status = %+v", st)
	}
	restarted := &feed{crawler: true, cfg: f.cfg}
	if restarted.loadCache(dir).IsZero() {
		t.Fatal("successful fetch did not persist a usable cache")
	}
}

func TestCrawlerRefreshesDiskSnapshotAfterRestartAndReload(t *testing.T) {
	requested := make(chan struct{})
	reply := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case requested <- struct{}{}:
		case <-r.Context().Done():
			return
		}
		select {
		case <-reply:
			io.WriteString(w, crawlerFixture)
		case <-r.Context().Done():
		}
	}))
	defer server.Close()

	dir := t.TempDir()
	source := CrawlerSource{Name: "fixture", URL: server.URL}
	newProvider := func() *Provider {
		t.Helper()
		p, err := New(Config{CacheDir: dir, Crawlers: []CrawlerSource{source}}, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		p.crawlerClient.Transport = server.Client().Transport
		return p
	}
	initial := newProvider()
	defer initial.Close()
	if err := os.WriteFile(initial.crawlers[source.Name].cachePath(dir), []byte(crawlerFixture), 0600); err != nil {
		t.Fatal(err)
	}

	listed := netip.MustParseAddr("192.0.2.25")
	unlisted := netip.MustParseAddr("192.0.2.26")
	checkPendingRefresh := func(phase string, p *Provider) {
		t.Helper()
		select {
		case <-requested:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not promptly refresh the crawler's disk cache", phase)
		}
		if match, definitive := p.CrawlerMatch(source.Name, listed); !match || !definitive {
			t.Fatalf("%s cached match while refresh is pending = %t/%t", phase, match, definitive)
		}
		if _, definitive := p.CrawlerMatch(source.Name, unlisted); definitive {
			t.Fatalf("%s cached list proved a miss while refresh was pending", phase)
		}
	}

	initial.Start()
	checkPendingRefresh("restart", initial)

	// Reload before the initial fetch returns. The new provider inherits
	// a disk snapshot and must do its own prompt live refresh.
	p := newProvider()
	defer p.Close()
	p.SeedURLFeedsFrom(initial)
	p.Start()
	initial.Close()
	checkPendingRefresh("reload", p)

	close(reply)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if match, definitive := p.CrawlerMatch(source.Name, unlisted); !match && definitive {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("successful refresh did not restore definitive misses")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
