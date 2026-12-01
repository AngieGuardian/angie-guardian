// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package intel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"codeberg.org/miekg/dns/dnsconf"
	"github.com/melroy89/angie-guardian/internal/safefile"
)

// Feed actions. A deny feed rejects matching IPs outright; a challenge feed
// makes them prove work first (only meaningful on PoW-enabled domains).
const (
	FeedActionDeny      = "deny"
	FeedActionChallenge = "challenge"
)

// FeedConfig describes one reputation feed: a plain-text list of IPs/CIDRs,
// pulled from a URL on a refresh interval or read from a local file (which is
// hot-reloaded like the WAF rules files). Exactly one of URL/File is set.
type FeedConfig struct {
	Name    string
	URL     string
	File    string
	Refresh time.Duration
	Action  string // FeedActionDeny or FeedActionChallenge
}

// maxFeedBody caps a fetched feed. The biggest common feeds (full FireHOL
// level sets) are a few MB; anything past this is a misconfigured URL (an
// HTML page, a tarball) and must not OOM the daemon.
const maxFeedBody = 64 << 20

// feedRetryInterval is how long after a failed fetch the next attempt runs,
// capped by the feed's own refresh interval.
const feedRetryInterval = 5 * time.Minute

// feed is one live feed: config plus the atomically swapped parsed state.
type feed struct {
	cfg     FeedConfig
	crawler bool
	state   atomic.Pointer[feedState]
	lastErr atomic.Pointer[string]

	crawlerFormat         CrawlerFormat
	crawlerDNSNames       []string
	crawlerResolverConfig *dnsconf.Config // nil uses the system resolver configuration

	// Last attempted file content, cleared on read failure so the file is
	// revalidated when it becomes readable again. Owned by the file poller.
	fileHash *uint64
}

// feedState is the immutable result of one successful load.
type feedState struct {
	set          *rangeSet
	entries      int
	refreshed    time.Time
	source       string // "url", "dns", "file" or "cache"
	lastError    string // crawler refresh error, published with the list it affects
	dnsExpiresAt time.Time
}

// FeedStatus is the admin-API view of one feed.
type FeedStatus struct {
	Name        string     `json:"name"`
	Action      string     `json:"action"`
	Source      string     `json:"source"` // configured origin: the URL or file path
	Loaded      bool       `json:"loaded"`
	LoadedFrom  string     `json:"loaded_from,omitempty"` // url | file | cache
	Entries     int        `json:"entries"`
	LastRefresh *time.Time `json:"last_refresh,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

func (f *feed) status() FeedStatus {
	origin := f.cfg.URL
	if origin == "" {
		origin = f.cfg.File
	}
	s := FeedStatus{Name: f.cfg.Name, Action: f.cfg.Action, Source: origin}
	if st := f.state.Load(); st != nil {
		s.Loaded, s.LoadedFrom, s.Entries = true, st.source, st.entries
		t := st.refreshed
		s.LastRefresh = &t
	}
	if e := f.lastErr.Load(); e != nil {
		s.LastError = *e
	}
	return s
}

// install parses raw and swaps it in as the feed's current state. A body with
// lines but not a single valid entry is rejected: that is an error page or a
// format we don't speak, and keeping the previous state beats matching nothing.
//
// An entry-less body (empty, or only comments) is rejected too. An origin
// serving an empty file during maintenance, a truncated cache copy, or a
// half-written local edit would otherwise swap a live deny list for a set that
// matches nothing, silently and with no error anywhere. The one case where
// nothing is suspicious is an operator's own local file on its very first load:
// an empty file: feed is a legitimate "nothing listed yet".
func (f *feed) install(raw []byte, source string, now time.Time) (int, error) {
	var prefixes []netip.Prefix
	var invalid int
	var dnsExpiresAt time.Time
	if f.crawler {
		var err error
		if len(f.crawlerDNSNames) != 0 {
			var header []byte
			header, raw, _ = bytes.Cut(raw, []byte{'\n'})
			dnsExpiresAt, err = time.Parse(time.RFC3339Nano, string(header))
			if err != nil || dnsExpiresAt.IsZero() {
				return 0, fmt.Errorf("crawler DNS snapshot has no valid expiry")
			}
		}
		if f.crawlerFormat == CrawlerPlainText || len(f.crawlerDNSNames) != 0 {
			prefixes, invalid = ParseList(raw)
			if invalid != 0 {
				return 0, fmt.Errorf("crawler list has %d invalid lines", invalid)
			}
			prefixes, err = validateCrawlerPrefixes(prefixes)
		} else {
			prefixes, err = parseCrawlerPrefixes(raw, f.crawlerFormat)
		}
		if err != nil {
			return 0, err
		}
		if len(f.crawlerDNSNames) != 0 {
			for _, prefix := range prefixes {
				addr := prefix.Addr()
				if prefix.Bits() != addr.BitLen() || !publicCrawlerAddr(addr) {
					return 0, fmt.Errorf("crawler DNS snapshot contains a non-public or non-host prefix")
				}
			}
		}
	} else {
		prefixes, invalid = ParseList(raw)
	}
	if len(prefixes) == 0 && invalid > 0 {
		return 0, fmt.Errorf("no valid entries (%d invalid lines): not an IP list?", invalid)
	}
	if len(prefixes) == 0 {
		prev := f.state.Load()
		switch {
		case prev != nil && prev.entries > 0:
			return 0, fmt.Errorf("no entries at all, but %d are currently loaded: refusing to replace a live list with an empty one", prev.entries)
		case source != "file":
			return 0, fmt.Errorf("no entries at all: an empty %s body is a fetch or cache fault, not a list", source)
		}
	}
	f.state.Store(&feedState{
		set:          newRangeSet(prefixes),
		entries:      len(prefixes),
		refreshed:    now,
		source:       source,
		dnsExpiresAt: dnsExpiresAt,
	})
	return invalid, nil
}

func (f *feed) contains(addr netip.Addr) bool {
	st := f.state.Load()
	return st != nil && st.set.Contains(addr)
}

// contentHash fingerprints feed bytes so file polling reloads on content
// change, independent of mtime resolution (same approach as the rules cache).
func contentHash(raw []byte) uint64 {
	h := fnv.New64a()
	h.Write(raw)
	return h.Sum64()
}

// cachePath is where a URL feed's last good body is persisted, so a restart
// serves yesterday's list instead of nothing while the first fetch runs.
func (f *feed) cachePath(cacheDir string) string {
	if cacheDir == "" || f.cfg.URL == "" {
		return ""
	}
	if f.crawler {
		return filepath.Join(cacheDir, f.crawlerCacheName())
	}
	// The same name can be repointed to another publisher on reload.
	origin := sha256.Sum256([]byte(f.cfg.URL))
	return filepath.Join(cacheDir, fmt.Sprintf("%s-%x.feed", f.cfg.Name, origin[:8]))
}

func (f *feed) crawlerCacheName() string {
	source, extension := f.cfg.URL, "json"
	if f.crawlerFormat == CrawlerPlainText || len(f.crawlerDNSNames) != 0 {
		extension = "txt"
		source += "\n" + strings.Join(f.crawlerDNSNames, "\n")
	}
	if f.crawlerFormat == CrawlerAmazonHTML {
		extension = "html"
	}
	origin := sha256.Sum256([]byte(source))
	return fmt.Sprintf("%s-crawler-%x.%s", f.cfg.Name, origin[:8], extension)
}

// fetch refreshes a feed from its source and persists a successful snapshot.
func (f *feed) fetch(ctx context.Context, client *http.Client, cacheDir string, log *slog.Logger) error {
	var raw []byte
	var err error
	source := "url"
	if len(f.crawlerDNSNames) != 0 {
		source = "dns"
		raw, err = f.resolveCrawler(ctx)
	} else {
		raw, err = f.fetchHTTP(ctx, client, f.cfg.URL)
		if err == nil && f.crawlerFormat == CrawlerLumarJSON {
			links := lumarListLink.FindAllSubmatch(raw, 2)
			if len(links) != 1 {
				return fmt.Errorf("expected one Lumar crawler IP list link")
			}
			raw, err = f.fetchHTTP(ctx, client, string(links[0][1]))
		}
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	invalid, err := f.install(raw, source, time.Now())
	if err != nil {
		return err
	}
	if invalid > 0 {
		log.Warn("feed has invalid lines", "feed", f.cfg.Name, "invalid", invalid)
	}
	if path := f.cachePath(cacheDir); path != "" {
		if err := writeFileAtomic(path, raw); err != nil {
			log.Warn("feed cache write failed", "feed", f.cfg.Name, "path", path, "err", err)
		}
	}
	return nil
}

func (f *feed) fetchHTTP(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "angie-guardian feed fetcher (+https://angieguardian.org/)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", resp.Status)
	}
	limit := f.bodyLimit()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("body exceeds %d bytes", limit)
	}
	return raw, nil
}

// loadCache seeds a URL feed from its persisted copy at startup. Returns the
// cache file's mtime (zero when there is no usable cache).
func (f *feed) loadCache(cacheDir string) time.Time {
	// A reload may have inherited a newer in-memory list from the previous
	// provider. The cache is only a startup seed, never a replacement for it.
	if f.state.Load() != nil {
		return time.Time{}
	}
	path := f.cachePath(cacheDir)
	if path == "" {
		return time.Time{}
	}
	raw, info, err := safefile.ReadWithInfo(path, f.bodyLimit())
	if err != nil {
		return time.Time{}
	}
	if f.crawler && info.ModTime().After(time.Now()) {
		return time.Time{}
	}
	if _, err := f.install(raw, "cache", info.ModTime()); err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func (f *feed) bodyLimit() int64 {
	if f.crawler {
		return maxCrawlerBody
	}
	return maxFeedBody
}

// loadFile reports an attempt when reading fails or the file needs parsing.
// The initial load (force=true) always attempts to load the file.
func (f *feed) loadFile(force bool, log *slog.Logger) (attempted bool, err error) {
	raw, err := safefile.Read(f.cfg.File, maxFeedBody)
	if err != nil {
		f.fileHash = nil
		if !force {
			log.Warn("feed file unreadable, keeping loaded entries", "feed", f.cfg.Name, "err", err)
		}
		return true, err
	}
	hash := contentHash(raw)
	if !force && f.fileHash != nil && *f.fileHash == hash {
		return false, nil
	}
	// Remember rejected content too, to avoid retrying it on every poll.
	f.fileHash = &hash
	invalid, err := f.install(raw, "file", time.Now())
	if err != nil {
		if !force {
			log.Error("feed file reload failed, keeping previous entries", "feed", f.cfg.Name, "err", err)
		}
		return true, fmt.Errorf("feed %s: %s: %w", f.cfg.Name, f.cfg.File, err)
	}
	if invalid > 0 {
		log.Warn("feed has invalid lines", "feed", f.cfg.Name, "invalid", invalid)
	}
	if !force {
		log.Info("feed file reloaded", "feed", f.cfg.Name, "entries", f.state.Load().entries)
	}
	return true, nil
}

// writeFileAtomic publishes data at path via a temp file and a rename. The
// fsync before the rename is what makes the cache trustworthy after a crash:
// without it the rename can be durable while the contents are not, leaving a
// zero-length cache file that the next start would load as a feed matching
// nothing (install rejects that now, but the cache should not produce it).
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".feed-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
