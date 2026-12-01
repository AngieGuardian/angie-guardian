// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package enforce

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const shardCount = 32

type entry struct {
	reason      string
	owner       string // store write identity for learned and scanned blocks
	provisional bool
	expiresAt   int64  // unix nanos; 0 = no expiry
	version     uint64 // sequence of the local write, zero for entries installed by a scan
}

func (e entry) sameStoredBlock(other entry) bool {
	return e.reason == other.reason && e.owner == other.owner
}

type shard struct {
	mu      sync.RWMutex
	m       map[netip.Addr]entry
	removed map[netip.Addr]uint64
	// Scans older than this sequence cannot safely merge after history was lost.
	discardedThrough uint64
	nextSweep        int64
}

// mirror is the bounded, sharded in-process view of the active block set.
// Lookups on the auth hot path vastly outnumber writes (blocks are rare), so
// sharded RWMutex maps win over a copy-on-write structure, which would pay a
// full map copy per insert during a block storm.
type mirror struct {
	shards      [shardCount]shard
	maxPerShard int
	dropped     atomic.Uint64

	sequence atomic.Uint64
}

const removalsPerShard = 4096 / shardCount

func newMirror(maxEntries int) *mirror {
	mr := &mirror{maxPerShard: max(maxEntries/shardCount, 1)}
	for i := range mr.shards {
		mr.shards[i].m = make(map[netip.Addr]entry)
		mr.shards[i].removed = make(map[netip.Addr]uint64)
	}
	return mr
}

// shardOf spreads addresses over shards with FNV-1a so v4 and v6 rotation
// both distribute; the map key hash alone does not pick the shard.
func shardOf(a netip.Addr) int {
	b := a.As16()
	h := uint32(2166136261)
	for _, c := range b {
		h = (h ^ uint32(c)) * 16777619
	}
	return int(h % shardCount)
}

// get returns the block reason for a live entry. Expired entries read as
// absent; the reconcile sweep removes them physically.
func (mr *mirror) get(a netip.Addr, now int64) (string, bool) {
	s := &mr.shards[shardOf(a)]
	s.mu.RLock()
	e, ok := s.m[a]
	s.mu.RUnlock()
	if !ok || (e.expiresAt != 0 && e.expiresAt <= now) {
		return "", false
	}
	return e.reason, true
}

// set records a local write. A full shard sweeps expired entries at most
// once per second; a failed admission keeps the IP on the store path.
func (mr *mirror) set(a netip.Addr, e entry, now int64) bool {
	s := &mr.shards[shardOf(a)]
	s.mu.Lock()
	defer s.mu.Unlock()
	// Between the lookup miss and the store reply, a scan or local commit
	// may have installed a live block. Keep its known expiry. A delayed
	// observation of the exact same tagged write cannot revive it either.
	if e.provisional {
		if current, ok := s.m[a]; ok && !current.provisional {
			if current.expiresAt == 0 || current.expiresAt > now || (e.owner != "" && current.sameStoredBlock(e)) {
				return true
			}
		}
	}
	e.version = mr.sequence.Add(1)
	if !mr.setLocked(s, a, e, now) {
		// The store has a newer block that this shard could not retain.
		s.discardedThrough = e.version
		return false
	}
	return true
}

func (mr *mirror) setLocked(s *shard, a netip.Addr, e entry, now int64) bool {
	if _, exists := s.m[a]; !exists && len(s.m) >= mr.maxPerShard {
		if now >= s.nextSweep {
			s.nextSweep = now + int64(time.Second)
			for k, old := range s.m {
				if old.expiresAt != 0 && old.expiresAt <= now {
					s.discardedThrough = max(s.discardedThrough, old.version)
					delete(s.m, k)
				}
			}
		}
		if len(s.m) >= mr.maxPerShard {
			mr.dropped.Add(1)
			return false
		}
	}
	s.m[a] = e
	return true
}

func (mr *mirror) remove(a netip.Addr) {
	s := &mr.shards[shardOf(a)]
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, a)
	version := mr.sequence.Add(1)
	if _, exists := s.removed[a]; !exists && len(s.removed) >= removalsPerShard {
		clear(s.removed)
		s.discardedThrough = version
	}
	s.removed[a] = version
}

// reconcile compares and applies each scanned value under its shard lock.
// Only a complete scan can remove missing entries. A scan that predates
// discarded history cannot add missing entries or establish authority.
func (mr *mirror) reconcile(active map[netip.Addr]entry, scan uint64, scannedAll bool, now int64) bool {
	complete := scannedAll
	for i := range mr.shards {
		s := &mr.shards[i]
		s.mu.Lock()
		for a, version := range s.removed {
			if version <= scan {
				delete(s.removed, a)
			}
		}
		if s.discardedThrough > scan {
			complete = false
		}
		if scannedAll {
			for a, e := range s.m {
				if _, exists := active[a]; !exists && e.version <= scan {
					delete(s.m, a)
				}
			}
		}
		s.mu.Unlock()
	}
	for a, e := range active {
		s := &mr.shards[shardOf(a)]
		s.mu.Lock()
		resident, present := s.m[a]
		// A store read during this scan knows the reason and owner, but uses
		// a provisional expiry. The same stored block has an exact expiry
		// in the scan. Separate writes can share a reason.
		sameObservation := resident.provisional && resident.owner != "" && resident.sameStoredBlock(e)
		// Lost history may hide a removal of a missing address. A resident
		// still has its own version, so unrelated drops cannot delay its expiry.
		if !present && s.discardedThrough > scan {
			complete = false
		} else if s.removed[a] <= scan && (resident.version <= scan || sameObservation) {
			if !mr.setLocked(s, a, e, now) || s.discardedThrough > scan {
				complete = false
			}
		}
		s.mu.Unlock()
	}
	return complete
}

func (mr *mirror) count() int {
	n := 0
	for i := range mr.shards {
		s := &mr.shards[i]
		s.mu.RLock()
		n += len(s.m)
		s.mu.RUnlock()
	}
	return n
}
