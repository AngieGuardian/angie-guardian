// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/melroy89/angie-guardian/core/traffic"
)

func (c *Config) validateTrafficPressure() error {
	cfg := &c.TrafficPressure
	switch cfg.Mode {
	case "":
		cfg.Mode = traffic.ModeOff
	case traffic.ModeOff, traffic.ModeObserve:
	default:
		return fmt.Errorf("traffic_pressure.mode must be off or observe, got %q", cfg.Mode)
	}
	if len(cfg.Scopes) > 64 || (cfg.Mode == traffic.ModeObserve && len(cfg.Scopes) == 0) {
		return fmt.Errorf("traffic_pressure: select between 1 and 64 scopes when enabled")
	}
	if cfg.CheckpointDir == "" {
		cfg.CheckpointDir = "/var/lib/guardian"
	}
	if !filepath.IsAbs(cfg.CheckpointDir) {
		return fmt.Errorf("traffic_pressure.checkpoint_dir must be absolute")
	}
	seen := map[traffic.Selector]bool{}
	for i, key := range cfg.Scopes {
		key.Host = normalizeHost(key.Host)
		dc := c.resolved[key.Host]
		if dc == nil {
			return fmt.Errorf("traffic_pressure: unknown configured host %q", key.Host)
		}
		if seen[key] {
			return fmt.Errorf("traffic_pressure: duplicate scope %v", key)
		}
		if key.Path != "" {
			found := false
			for _, o := range dc.pathOverrides {
				if key.Path == o.key {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("traffic_pressure: unknown configured path %q on %s", key.Path, key.Host)
			}
		}
		seen[key] = true
		cfg.Scopes[i] = key
	}
	return nil
}

type observationTargets struct{ host, route *traffic.Scope }

func (s *engineSnapshot) startObserver(old *traffic.Observer) {
	s.observer = traffic.Start(s.cfg.TrafficPressure, old)
	if s.observer == nil {
		return
	}
	s.observed = make(map[*DomainConfig]observationTargets)
	hosts := make(map[string]bool)
	for _, selector := range s.cfg.TrafficPressure.Scopes {
		hosts[selector.Host] = true
	}
	for host := range hosts {
		dc := s.cfg.resolved[host]
		base := s.observer.Scope(traffic.Selector{Host: host})
		s.observed[dc] = observationTargets{host: base}
		// Keep the config's specificity order, scanning at most 64 selected
		// candidates per overlay even if the host has many other policies.
		var selected []pathOverride
		for _, o := range dc.pathOverrides {
			if s.observer.Scope(traffic.Selector{Host: host, Path: o.key}) != nil {
				selected = append(selected, o)
			}
		}
		for _, o := range dc.pathOverrides {
			t := observationTargets{host: base}
			for _, candidate := range selected {
				if candidate.key == o.key || candidate.prefix && (strings.HasPrefix(o.key, candidate.key) || o.key == candidate.bare) {
					t.route = s.observer.Scope(traffic.Selector{Host: host, Path: candidate.key})
					break
				}
			}
			s.observed[o.cfg] = t
		}
	}
}

func (s *engineSnapshot) observe(dc *DomainConfig, req *RequestContext, env *stageEnv, allow bool) {
	t := s.observed[dc]
	if t.host == nil && t.route == nil {
		return
	}
	addr, err := netip.ParseAddr(req.RemoteAddr)
	valid := err == nil
	var ip uint64
	var asn uint32
	if valid {
		ip = traffic.Source(addr)
		if env.origin != nil {
			asn = env.origin.ASN
		} else {
			asn, _ = env.intel.LookupASN(addr)
		}
	}
	m := time.Now().Unix() / 60
	if t.host != nil {
		t.host.Record(m, ip, valid, asn, allow)
	}
	if t.route != nil {
		t.route.Record(m, ip, valid, asn, allow)
	}
}

func (e *Engine) TrafficReport() traffic.Report {
	if snap := e.snap.Load(); snap != nil {
		return snap.observer.Report()
	}
	return traffic.Report{}
}
