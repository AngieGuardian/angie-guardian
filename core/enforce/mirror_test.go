// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package enforce

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func addr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return a.Unmap()
}

func TestMirrorHitMissAndTTL(t *testing.T) {
	mr := newMirror(1024)
	now := time.Now().UnixNano()
	a := addr(t, "203.0.113.9")

	if _, ok := mr.get(a, now); ok {
		t.Fatal("empty mirror reported a hit")
	}
	mr.set(a, entry{reason: "threshold:tamper", expiresAt: now + int64(time.Minute)}, now)
	reason, ok := mr.get(a, now)
	if !ok || reason != "threshold:tamper" {
		t.Fatalf("get = %q, %v; want threshold:tamper, true", reason, ok)
	}
	// Expired entries read as absent even before the sweep removes them.
	if _, ok := mr.get(a, now+int64(2*time.Minute)); ok {
		t.Fatal("expired entry still reported as a hit")
	}
	// No-expiry entries (expiresAt 0) never expire.
	b := addr(t, "2001:db8::1")
	mr.set(b, entry{reason: "manual"}, now)
	if _, ok := mr.get(b, now+int64(365*24*time.Hour)); !ok {
		t.Fatal("no-expiry entry expired")
	}
}

func TestMirrorRemove(t *testing.T) {
	mr := newMirror(1024)
	now := time.Now().UnixNano()
	a := addr(t, "203.0.113.9")
	mr.set(a, entry{reason: "x"}, now)
	mr.remove(a)
	if _, ok := mr.get(a, now); ok {
		t.Fatal("removed entry still present")
	}
}

// A removal landing after a reconcile's store scan started is newer truth
// than the scan snapshot: the upsert pass must not resurrect the block.
func TestMirrorReconcileDoesNotResurrectFreshRemoval(t *testing.T) {
	mr := newMirror(1024)
	now := time.Now().UnixNano()
	blocked := addr(t, "203.0.113.9")
	other := addr(t, "203.0.113.10")
	mr.set(blocked, entry{reason: "x", expiresAt: now + int64(time.Hour)}, now-10)
	mr.set(other, entry{reason: "y", expiresAt: now + int64(time.Hour)}, now-10)

	scan := mr.sequence.Load()
	// Scan snapshot still contains both blocks; the unblock lands mid-scan.
	active := map[netip.Addr]entry{
		blocked: {reason: "x", expiresAt: now + int64(time.Hour)},
		other:   {reason: "y", expiresAt: now + int64(time.Hour)},
	}
	mr.remove(blocked)

	if !mr.reconcile(active, scan, true, now) {
		t.Fatal("reconcile reported incomplete")
	}
	if _, ok := mr.get(blocked, now+2); ok {
		t.Fatal("stale scan snapshot resurrected a freshly removed block")
	}
	if _, ok := mr.get(other, now+2); !ok {
		t.Fatal("untouched block lost during reconcile")
	}

	// A later scan (started after the removal) reflects post-removal store
	// state; if the block reappears there it was re-added and must be honoured.
	if !mr.reconcile(active, mr.sequence.Load(), true, now+5) {
		t.Fatal("second reconcile reported incomplete")
	}
	if _, ok := mr.get(blocked, now+6); !ok {
		t.Fatal("re-added block vetoed by a stale tombstone")
	}
	tombs := len(mr.shards[shardOf(blocked)].removed)
	if tombs != 0 {
		t.Fatalf("tombstones not pruned after reconcile: %d left", tombs)
	}
}

func TestMirrorCapacityOverflow(t *testing.T) {
	// Capacity is per shard; fill far past the bound and verify the count
	// stays bounded, drops are counted, and existing entries still update.
	const maxEntries = shardCount * 4
	mr := newMirror(maxEntries)
	now := time.Now().UnixNano()
	for i := range 100 * shardCount {
		mr.set(addr(t, fmt.Sprintf("10.0.%d.%d", i/256, i%256)),
			entry{reason: "x", expiresAt: now + int64(time.Hour)}, now)
	}
	if got := mr.count(); got > maxEntries {
		t.Fatalf("count %d exceeds bound %d", got, maxEntries)
	}
	if mr.dropped.Load() == 0 {
		t.Fatal("no drops recorded despite overflow")
	}

	// A full shard sheds expired entries to make room for a live one.
	mr2 := newMirror(shardCount) // one entry per shard
	victim := addr(t, "192.0.2.1")
	mr2.set(victim, entry{reason: "old", expiresAt: now - 1}, now-10)
	// Find another address in the same shard so the insert must evict.
	for i := range 10000 {
		a := addr(t, fmt.Sprintf("192.0.%d.%d", i/256, i%256))
		if a != victim && shardOf(a) == shardOf(victim) {
			if !mr2.set(a, entry{reason: "new", expiresAt: now + int64(time.Hour)}, now) {
				t.Fatal("insert into full shard did not evict the expired entry")
			}
			if _, ok := mr2.get(victim, now); ok {
				t.Fatal("expired victim survived eviction")
			}
			return
		}
	}
	t.Fatal("no shard collision found")
}

func TestMirrorReconcile(t *testing.T) {
	mr := newMirror(1024)
	base := time.Now().UnixNano()
	stale := addr(t, "203.0.113.1")   // in mirror, absent from scan: removed
	updated := addr(t, "203.0.113.2") // in both: expiry corrected
	fresh := addr(t, "203.0.113.3")   // written through after scan start: kept
	scanned := addr(t, "203.0.113.4") // only in scan: added

	mr.set(stale, entry{reason: "gone"}, base-100)
	mr.set(updated, entry{reason: "prov", expiresAt: base + int64(time.Second)}, base-100)
	scan := mr.sequence.Load()
	mr.set(fresh, entry{reason: "new-block", expiresAt: base + int64(time.Hour)}, base+50)

	if !mr.reconcile(map[netip.Addr]entry{
		updated: {reason: "real", expiresAt: base + int64(time.Hour)},
		scanned: {reason: "scanned", expiresAt: base + int64(time.Hour)},
	}, scan, true, base) {
		t.Fatal("small authoritative set did not fit in mirror")
	}

	if _, ok := mr.get(stale, base); ok {
		t.Fatal("stale entry survived reconcile")
	}
	if reason, ok := mr.get(updated, base+int64(time.Minute)); !ok || reason != "real" {
		t.Fatalf("updated entry = %q, %v; want real (corrected expiry), true", reason, ok)
	}
	if _, ok := mr.get(fresh, base); !ok {
		t.Fatal("write-through entry newer than the scan was removed")
	}
	if _, ok := mr.get(scanned, base); !ok {
		t.Fatal("scanned entry was not added")
	}
}

func TestRemovalHistoryOverflowNeedsFreshScan(t *testing.T) {
	m := New(Config{}, nil, nil, nil)
	first := netip.MustParseAddr("10.0.0.0")
	active := map[netip.Addr]entry{first: {reason: "stale"}}
	scan := m.mir.sequence.Load()
	for i, removes := 0, 0; removes <= removalsPerShard; i++ {
		a := netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		if shardOf(a) == shardOf(first) {
			m.mir.remove(a)
			removes++
		}
	}
	m.seeded.Store(true)
	m.publishMirrorReconcile(0, m.mir.reconcile(active, scan, true, 1))
	if !m.ReadThrough() {
		t.Fatal("stale scan claimed authority after removal history overflowed")
	}
	if _, ok := m.mir.get(first, 1); ok {
		t.Fatal("stale scan restored a removed block")
	}
	m.publishMirrorReconcile(0, m.mir.reconcile(nil, m.mir.sequence.Load(), true, 1))
	if m.ReadThrough() {
		t.Fatal("fresh complete scan failed to restore authority")
	}
}

func TestFullShardPacesExpirySweeps(t *testing.T) {
	m := newMirror(shardCount)
	a := netip.MustParseAddr("192.0.2.1")
	b := a.Next()
	for shardOf(b) != shardOf(a) {
		b = b.Next()
	}
	now := time.Now().UnixNano()
	if !m.set(a, entry{expiresAt: now + 1}, now) || m.set(b, entry{}, now) {
		t.Fatal("expected second admission to find the shard full")
	}
	// The resident expires immediately after the first sweep. A premature
	// second sweep would admit b even though the pacing interval is live.
	for range 10 {
		if m.set(b, entry{}, now+2) {
			t.Fatal("repeated admission swept the shard again")
		}
	}
	mergeTime := now + int64(time.Second)
	if m.reconcile(map[netip.Addr]entry{b: {reason: "active"}}, m.sequence.Load(), false, mergeTime) {
		t.Fatal("partial scan reported completeness")
	}
	if _, ok := m.get(b, mergeTime); !ok {
		t.Fatal("partial scan did not reclaim expired capacity at merge time")
	}
}

func TestFullShardRefreshesResidentDuringRejectedAdmission(t *testing.T) {
	m := newMirror(shardCount)
	resident := netip.MustParseAddr("203.0.113.1")
	incoming := resident.Next()
	for shardOf(incoming) != shardOf(resident) {
		incoming = incoming.Next()
	}
	const now = int64(100)
	m.set(resident, entry{reason: "permanent"}, now)
	scan := m.sequence.Load()
	if m.set(incoming, entry{reason: "other"}, now) {
		t.Fatal("expected a full shard")
	}
	active := map[netip.Addr]entry{resident: {reason: "shortened", expiresAt: now + 1}}
	if m.reconcile(active, scan, false, now) {
		t.Fatal("partial scan claimed completeness")
	}
	if _, ok := m.get(resident, now+1); ok {
		t.Fatal("capacity pressure prevented the resident block from expiring")
	}
}
