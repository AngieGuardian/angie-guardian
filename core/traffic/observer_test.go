// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Simulate complete quiet minutes, the attack and its recovery in UTC, without
// touching a network or relying on wall-clock waits.
func TestReplayPressure(t *testing.T) {
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC).Unix() / 60
	for _, tc := range []struct {
		name      string
		src, asns int
	}{{"distributed", 600, 300}, {"flash crowd", 600, 300}, {"shared NAT", 1, 1}, {"missing ASN", 600, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newScope(Selector{"example.org", "/search"}, start-4*day)
			host := newScope(Selector{"example.org", ""}, start-4*day)
			for d := 1; d <= 3; d++ {
				for i := -45; i <= 45; i++ {
					m := start - int64(d*day) + int64(i)
					for _, pair := range []struct {
						s *Scope
						n uint64
					}{{s, 20}, {host, 1000}} {
						pair.s.history[m%retention] = sample{m, pair.n}
					}
				}
			}
			s.lastTick = start
			for i := range 10 {
				m := start + int64(i)
				n := 600
				if i >= 5 {
					n = 20
				}
				for j := range n {
					asn := uint32(0)
					if tc.asns > 0 {
						asn = uint32(j%tc.asns + 1)
					}
					s.Record(m, uint64(j%tc.src), true, asn, true)
				}
				ev := s.tick(m + 1)
				host.finish(Window{Minute: m, Requests: 1000, Allows: 1000})
				if host.view.State != "normal" {
					t.Fatal(host.view)
				}
				if i == 2 {
					if s.view.State != "observing" || s.view.Expected != 20 || s.view.Threshold != 40 || s.view.Since != start || s.view.IPs != min(tc.src, 256) || s.view.ASNs != min(tc.asns, 256) || s.view.Allows != 600 {
						t.Fatal(s.view)
					}
					if (s.view.KnownASN == 0) != (tc.asns == 0) {
						t.Fatal(s.view)
					}
				}
				if i == 9 && (ev == nil || ev.End != start+10 || ev.Peak != 600 || s.view.State != "normal") {
					t.Fatalf("recovery %+v, view %+v", ev, s.view)
				}
				if s.history[m%retention].Minute == m {
					t.Fatal("trained on excursion")
				}
			}
		})
	}
}

func TestSeasonalAndSparseHistory(t *testing.T) {
	m := time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC).Unix() / 60
	s := newScope(Selector{}, m)
	for i := 1; i <= retention; i++ {
		at := m - int64(i)
		n := uint64(10)
		if weekend(at) {
			n = 50
		}
		s.history[at%retention] = sample{at, n}
	}
	mid, limit, days := s.baseline(m)
	if mid != 50 || limit != 100 || days != 4 {
		t.Fatalf("weekend baseline %v %v %v", mid, limit, days)
	}
	s = newScope(Selector{}, m)
	for d := 1; d <= 3; d++ {
		at := m - int64(d*day)
		s.history[at%retention] = sample{at, 900}
	}
	s.finish(Window{Minute: m, Requests: 900})
	if s.view.State != "learning" {
		t.Fatal(s.view)
	}
}

func TestObserverGaps(t *testing.T) {
	s := newScope(Selector{}, 100)
	s.Record(100, 1, true, 1, true)
	s.tick(101)
	if s.view.Total != 0 || s.history[100].Minute != 0 {
		t.Fatal("trained on partial startup minute")
	}
	s.tick(102)
	if s.history[101] != (sample{101, 0}) {
		t.Fatal("lost covered idle minute")
	}
	s.tick(114)
	if s.history[113].Minute != 0 || s.history[110].Minute != 0 {
		t.Fatal("trained on downtime")
	}
	s.tick(115)
	s.tick(116)
	if s.history[115].Minute != 115 {
		t.Fatal("failed to resume")
	}
}

func TestObserverCheckpoint(t *testing.T) {
	dir := t.TempDir()
	key := Selector{"example.org", ""}
	cfg := Config{Mode: ModeObserve, CheckpointDir: dir, Scopes: []Selector{key}}
	o := Start(cfg, nil)
	if o.Report().Checkpoint != "missing checkpoint" {
		t.Fatal(o.Report())
	}
	m := time.Now().Unix()/60 - 4
	s := o.Scope(key)
	s.stateMu.Lock()
	s.history[m%retention] = sample{m, 99}
	s.stateMu.Unlock()
	o.Stop()
	o = Start(cfg, nil)
	if o.Report().Checkpoint != "restored" || o.Scope(key).history[m%retention].Count != 99 {
		t.Fatal("failed to restore")
	}
	if err := o.restore(m + retention + 10); err == nil {
		t.Fatal("accepted stale checkpoint")
	}
	o.Stop()
	if err := os.WriteFile(filepath.Join(dir, "traffic-observer.bin"), []byte("truncated"), 0600); err != nil {
		t.Fatal(err)
	}
	o = Start(cfg, nil)
	defer o.Stop()
	if o.Report().Checkpoint != "invalid checkpoint" || o.Scope(key).history[m%retention].Minute != 0 {
		t.Fatal(o.Report())
	}
}

func BenchmarkMaxScopes(b *testing.B) {
	cfg := Config{Mode: ModeObserve, CheckpointDir: b.TempDir()}
	for i := range 64 {
		cfg.Scopes = append(cfg.Scopes, Selector{Host: fmt.Sprint(i)})
	}
	b.ReportAllocs()
	for b.Loop() {
		scopes := make([]*Scope, 0, 64)
		for _, k := range cfg.Scopes {
			s := newScope(k, 100)
			for minute := int64(100); minute < 102; minute++ {
				for j := 1; j <= capSources; j++ {
					s.Record(minute, uint64(j), true, uint32(j), true)
				}
			}
			scopes = append(scopes, s)
		}
		runtime.KeepAlive(scopes)
	}
}

func TestConcurrentSourceCounts(t *testing.T) {
	s := newScope(Selector{}, 100)
	for _, n := range []int{100, 300} {
		m := int64(101 + n)
		var wg sync.WaitGroup
		for range 12 {
			wg.Go(func() {
				for i := range n {
					s.Record(m, uint64(i+1), true, uint32(i+1), true)
				}
			})
		}
		wg.Wait()
		w := s.buckets[m%2].Load().finish()
		if w.IPs != min(n, capSources) || w.ASNs != min(n, capSources) || w.Requests != uint64(12*n) || w.Allows != w.Requests || w.KnownASN != w.Requests {
			t.Fatal(w)
		}
	}
}

func TestUnevenReplicasAndSustainedShift(t *testing.T) {
	m := int64(30000)
	busy, quiet := newScope(Selector{}, m), newScope(Selector{}, m)
	for i := 1; i <= 4*day; i++ {
		at := m - int64(i)
		busy.history[at%retention] = sample{at, 100}
		quiet.history[at%retention] = sample{at, 10}
	}
	for i := range day {
		at := m + int64(i)
		busy.finish(Window{Minute: at, Requests: 250})
		quiet.finish(Window{Minute: at, Requests: 12})
	}
	if busy.view.State != "observing" || busy.view.Expected != 100 || quiet.view.State != "normal" {
		t.Fatal(busy.view, quiet.view)
	}
}

func TestReloadProcessesPendingMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := Selector{Host: "shop.test"}
		cfg := Config{Mode: ModeObserve, CheckpointDir: t.TempDir(), Scopes: []Selector{key}}
		prev := Start(cfg, nil)
		synctest.Wait()
		time.Sleep(time.Minute + 59*time.Second)
		synctest.Wait()
		prev.Stop()
		s := prev.Scope(key)
		m := time.Now().Unix() / 60
		s.view.State = "observing"
		s.view.Since = m - 5
		s.view.Expected = 10
		s.view.Threshold = 20
		s.view.Peak = 50
		s.Record(m, 1, true, 1, true)
		time.Sleep(time.Second)
		next := Start(cfg, prev)
		defer next.Stop()
		synctest.Wait()
		got := next.Report().Scopes[0]
		if got.Minute != m || got.Total != 1 || got.State != "observing" {
			t.Fatalf("pending window after reload: %+v", got)
		}
		time.Sleep(4*time.Minute + time.Second)
		synctest.Wait()
		r := next.Report()
		if len(r.Recent) != 1 || r.Recent[0].End != m+5 || r.Scopes[0].Total != 1 {
			t.Fatalf("recovery after reload: %+v", r)
		}
	})
}
