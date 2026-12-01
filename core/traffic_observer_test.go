// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melroy89/angie-guardian/core/intel/inteltest"
	"github.com/melroy89/angie-guardian/core/pow"
	"github.com/melroy89/angie-guardian/core/store"
	"github.com/melroy89/angie-guardian/core/traffic"
)

func TestObserverCompiledScopesAndReload(t *testing.T) {
	raw := `domains:
  shop.test:
    paths: {"/api/": {}, "/api/private": {}, "/api/v2/": {}}
traffic_pressure:
  mode: observe
  checkpoint_dir: %q
  scopes: [{host: shop.test}, {host: shop.test, path: /api/}, {host: shop.test, path: /api/private}]
`
	cfg := loadTestConfig(t, fmt.Sprintf(raw, t.TempDir()))
	st := store.NewMemory()
	defer st.Close()
	e, err := NewEngine(cfg, st, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	snap := e.snap.Load()
	k := traffic.Selector{Host: "shop.test", Path: "/api/"}
	scope := snap.observer.Scope(k)
	for path, want := range map[string]string{"/api/": "/api/", "/api": "/api/", "/api%2Fv2/foo?q=x": "/api/", "/api/private": "/api/private", "/api/../else": ""} {
		tgs := snap.observed[cfg.ConfigFor("SHOP.test:443", path)]
		if tgs.host == nil || (want == "" && tgs.route != nil) || (want != "" && tgs.route != snap.observer.Scope(traffic.Selector{Host: "shop.test", Path: want})) {
			t.Errorf("path %s resolved incorrectly", path)
		}
	}
	if snap.observed[cfg.ConfigFor("unknown", "/api")].host != nil {
		t.Fatal("unconfigured host tracked")
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 1000 {
			e.Evaluate(t.Context(), req("shop.test", "192.0.2.1", "/api/v2/x", "test"))
			e.TrafficReport()
		}
	})
	err = e.Reload(cfg)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if e.snap.Load().observer.Scope(k) != scope {
		t.Fatal("reload discarded compatible scope")
	}
}

func TestObserverLeavesDecisionsIntact(t *testing.T) {
	e, mgr := wafEngine(t)
	ip, ua := "198.51.100.23", "Mozilla/5.0"
	token := mintTestToken(t, mgr, "pow.test", ip, ua, 8)
	if err := e.BlockIP(t.Context(), "192.0.2.8", "manual", time.Hour); err != nil {
		t.Fatal(err)
	}
	run := func() []string {
		var result []string
		for _, tc := range []struct{ ip, path string }{{ip, "/ok"}, {ip, "/.env"}, {"192.0.2.8", "/"}, {"203.0.113.1", "/"}} {
			r := req("pow.test", tc.ip, tc.path, ua)
			r.Cookie = pow.CookieName + "=" + token
			d := e.Evaluate(t.Context(), r)
			result = append(result, string(d.Action)+"/"+d.Reason)
		}
		return result
	}
	before := run()
	cfg := *e.Config()
	cfg.TrafficPressure = traffic.Config{Mode: traffic.ModeObserve, CheckpointDir: t.TempDir(), Scopes: []traffic.Selector{{Host: "pow.test"}}}
	if err := e.Reload(&cfg); err != nil {
		t.Fatal(err)
	}
	if got := run(); fmt.Sprint(got) != fmt.Sprint(before) || before[0] != "allow/pow:token" {
		t.Fatalf("before %v after %v", before, got)
	}
}

func TestObserverInvalidConfig(t *testing.T) {
	for _, fields := range []string{"mode: mitigate", "enabled: true", "mode: observe", "mode: observe, scopes: [{host: other.test}]", "scopes: [{host: shop.test, path: /missing}]", "scopes: [{host: shop.test}, {host: SHOP.test}]"} {
		p := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(p, []byte("domains: {shop.test: {}}\ntraffic_pressure: {"+fields+"}"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(p); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
}

type unavailableObserverStore struct {
	store.Store
	reads int
}

func (s *unavailableObserverStore) Get(context.Context, string) ([]byte, bool, error) {
	s.reads++
	return nil, false, errors.New("store unavailable")
}

func TestObserverDuringStoreOutage(t *testing.T) {
	cfg := loadTestConfig(t, fmt.Sprintf("domains: {shop.test: {}}\ntraffic_pressure: {mode: observe, checkpoint_dir: %q, scopes: [{host: shop.test}]}\n", t.TempDir()))
	st := &unavailableObserverStore{Store: store.NewMemory()}
	defer st.Close()
	e, err := NewEngine(cfg, st, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if d := e.Evaluate(t.Context(), req("shop.test", "192.0.2.1", "/", "test")); d.Action != ActionAllow {
		t.Fatal(d)
	}
	r := e.TrafficReport()
	if len(r.Scopes) != 1 || st.reads != 1 {
		t.Fatal("expected local reporting and only the existing block read", r, st.reads)
	}
}

func TestTrafficPressureDefaultsOff(t *testing.T) {
	for _, block := range []string{"", "traffic_pressure: {scopes: [{host: shop.test}]}", "traffic_pressure: {mode: off, scopes: [{host: shop.test}]}"} {
		cfg := loadTestConfig(t, "domains: {shop.test: {}}\n"+block)
		if cfg.TrafficPressure.Mode != traffic.ModeOff || traffic.Start(cfg.TrafficPressure, nil) != nil {
			t.Fatalf("expected off for %q", block)
		}
	}
}

func TestObservedASNWithoutGeoPolicy(t *testing.T) {
	db := inteltest.WriteASNDB(t, t.TempDir(), map[string]uint32{"192.0.2.0/24": 64500, "198.51.100.0/24": 64501})
	cfg := loadTestConfig(t, fmt.Sprintf("geoip: {asn_db: %q}\ndomains: {shop.test: {denylist: {ips: [192.0.2.1]}}}\ntraffic_pressure: {mode: observe, checkpoint_dir: %q, scopes: [{host: shop.test}]}\n", db, t.TempDir()))
	synctest.Test(t, func(t *testing.T) {
		st := store.NewMemory()
		defer st.Close()
		e, err := NewEngine(cfg, st, nil, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		synctest.Wait()
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		for ip, want := range map[string]Action{"192.0.2.1": ActionDeny, "198.51.100.1": ActionAllow, "203.0.113.1": ActionAllow} {
			if got := e.Evaluate(t.Context(), req("shop.test", ip, "/", "test")); got.Action != want {
				t.Fatal(got)
			}
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		got := e.TrafficReport().Scopes[0]
		if got.Requests != 3 || got.KnownASN != 2 || got.ASNs != 2 {
			t.Fatal(got)
		}
	})
}
