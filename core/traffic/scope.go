// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package traffic observes completed evaluations independently of enforcement.
package traffic

import (
	"hash/maphash"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const day = 1440
const retention = 14 * day
const capSources = 256

var seed = maphash.MakeSeed()

type Selector struct {
	Host string `yaml:"host" json:"host"`
	Path string `yaml:"path" json:"path,omitempty"`
}

type Window struct {
	Minute   int64  `json:"minute"` // UTC Unix minute
	Requests uint64 `json:"requests"`
	Allows   uint64 `json:"allows"`
	KnownASN uint64 `json:"known_asn"`
	IPs      int    `json:"ips"`
	ASNs     int    `json:"asns"`
}

type View struct {
	Selector
	Window
	State     string  `json:"state"`
	Expected  float64 `json:"expected"`
	Threshold float64 `json:"threshold"`
	Days      int     `json:"history_days"`
	Since     int64   `json:"since,omitempty"`
	Peak      uint64  `json:"peak,omitempty"`
	Total     uint64  `json:"total"`
}

type Event struct {
	Selector
	Start int64  `json:"start"`
	End   int64  `json:"end"`
	Peak  uint64 `json:"peak"`
}

// A minute owns its source tables until it is retired. A hash can claim
// exactly one slot; the table stops accepting new values once it is full.
type sources struct {
	slots [capSources]atomic.Uint64
	count atomic.Uint32
}

func (s *sources) add(hash uint64) {
	if s.count.Load() == capSources {
		return
	}
	if hash == 0 {
		hash = 1
	}
	for i := range capSources {
		slot := &s.slots[(hash+uint64(i))%capSources]
		old := slot.Load()
		if old == hash {
			return
		}
		if old == 0 {
			if slot.CompareAndSwap(0, hash) {
				s.count.Add(1)
				return
			}
			if slot.Load() == hash {
				return
			}
		}
	}
}

// Spread writers independently of source identity: a shared NAT can be just
// as busy as a distributed route. A minute snapshot takes all lanes once.
type lane struct {
	sync.Mutex
	requests, allows, known uint64
	_                       [32]byte // avoid false sharing between adjacent writers
}

type bucket struct {
	minute    int64
	lanes     [8]lane
	ips, asns sources
	closed    bool // read under one lane lock, written under all lane locks
}

func (b *bucket) finish() Window {
	w := Window{Minute: b.minute}
	for i := range b.lanes {
		l := &b.lanes[i]
		l.Lock()
		w.Requests += l.requests
		w.Allows += l.allows
		w.KnownASN += l.known
	}
	b.closed = true
	w.IPs = int(b.ips.count.Load())
	w.ASNs = int(b.asns.count.Load())
	for i := range b.lanes {
		b.lanes[i].Unlock()
	}
	return w
}

type sample struct {
	Minute int64
	Count  uint64
}

type Scope struct {
	buckets             [2]atomic.Pointer[bucket]
	stateMu             sync.Mutex
	history             [retention]sample
	view                View
	firstFull, lastTick int64
	above, below        int
	candidatePeak       uint64
}

func newScope(key Selector, now int64) *Scope {
	return &Scope{view: View{Selector: key, State: "learning"}, firstFull: now + 1, lastTick: now}
}

func (s *Scope) Record(minute int64, ip uint64, valid bool, asn uint32, allow bool) {
	slot := &s.buckets[minute%2]
	b := slot.Load()
	for b == nil || b.minute != minute {
		if b != nil && b.minute > minute {
			return
		}
		next := &bucket{minute: minute}
		if slot.CompareAndSwap(b, next) {
			b = next
			break
		}
		b = slot.Load()
	}
	l := &b.lanes[rand.Uint32()%uint32(len(b.lanes))]
	l.Lock()
	defer l.Unlock()
	if b.closed {
		return
	}
	l.requests++
	if allow {
		l.allows++
	}
	if valid {
		b.ips.add(ip)
	}
	if asn != 0 {
		l.known++
		b.asns.add(maphash.Comparable(seed, asn))
	}

}

func Source(addr netip.Addr) uint64 {
	return maphash.Comparable(seed, addr.Unmap())
}

func (s *Scope) snapshot() View {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.view
}

func median(v []float64) float64 {
	slices.Sort(v)
	return (v[len(v)/2] + v[(len(v)-1)/2]) / 2
}

func weekend(minute int64) bool {
	d := time.Unix(minute*60, 0).UTC().Weekday()
	return d == time.Saturday || d == time.Sunday
}

func (s *Scope) baseline(m int64) (float64, float64, int) {
	var all, seasonal []float64
	days, seasonDays := 0, 0
	oldest := false
	for d := 1; d <= 14; d++ {
		center := m - int64(d*day)
		start := len(all)
		for t := center - 30; t <= center+30; t++ {
			if t <= 0 || t < m-retention {
				continue
			}
			v := s.history[t%retention]
			if v.Minute == t {
				all = append(all, float64(v.Count))
			}
		}
		if len(all)-start < 30 {
			all = all[:start]
			continue
		}
		days++
		if d == 14 {
			oldest = true
		}
		if weekend(center) == weekend(m) {
			seasonDays++
			seasonal = append(seasonal, all[start:]...)
		}
	}
	if oldest && seasonDays >= 3 && days-seasonDays >= 3 {
		all, days = seasonal, seasonDays
	}
	if days < 3 {
		return 0, 0, days
	}
	mid := median(all)
	for i, v := range all {
		all[i] = math.Abs(v - mid)
	}
	return mid, max(2*mid, mid+6*1.4826*median(all), mid+10), days
}

func (s *Scope) tick(now int64) *Event {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if now == s.lastTick {
		return nil
	}
	m := now - 1
	if now < s.lastTick {
		// A repeated wall-clock minute cannot contribute twice to history.
		for i, v := range s.history {
			if v.Minute >= now {
				s.history[i] = sample{}
			}
		}
		for i := range s.buckets {
			s.buckets[i].Store(nil)
		}
	}
	if now != s.lastTick+1 {
		s.above, s.below = 0, 0
		s.view = View{Selector: s.view.Selector, Total: s.view.Total, State: "learning"}
		s.firstFull = now + 1
	}
	s.lastTick = now
	if m < s.firstFull {
		return nil
	}
	w := Window{Minute: m}
	if b := s.buckets[m%2].Load(); b != nil && b.minute == m {
		w = b.finish()
	}
	return s.finish(w)
}

// finish runs once per complete minute under stateMu.
func (s *Scope) finish(w Window) *Event {
	v := &s.view
	v.Window = w
	v.Total += w.Requests
	rate := float64(w.Requests)
	if v.State == "observing" {
		v.Peak = max(v.Peak, w.Requests)
		if rate < (v.Expected+v.Threshold)/2 {
			s.below++
		} else {
			s.below = 0
		}
		if s.below < 5 {
			return nil
		}
		ev := &Event{v.Selector, v.Since, w.Minute + 1, v.Peak}
		v.State = "normal"
		v.Since = 0
		v.Peak = 0
		s.above = 0
		s.below = 0
		return ev
	}
	v.Expected, v.Threshold, v.Days = s.baseline(w.Minute)
	if v.Days < 3 {
		v.State = "learning"
	} else {
		v.State = "normal"
		if rate > v.Threshold {
			if s.above == 0 {
				s.candidatePeak = 0
			}
			s.above++
			s.candidatePeak = max(s.candidatePeak, w.Requests)
			if s.above == 3 {
				v.State = "observing"
				v.Since = w.Minute - 2
				v.Peak = s.candidatePeak
			}
			return nil
		}
	}
	s.above = 0
	s.history[w.Minute%retention] = sample{w.Minute, w.Requests}
	return nil
}
