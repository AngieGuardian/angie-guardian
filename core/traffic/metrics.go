// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package traffic

import "github.com/prometheus/client_golang/prometheus"

type Collector func() Report

func metric(name, help string) *prometheus.Desc {
	return prometheus.NewDesc("guardian_traffic_observer_"+name, help, []string{"domain", "path"}, nil)
}

var (
	requests  = metric("requests_total", "Evaluations in complete observed minutes on this replica.")
	expected  = metric("expected_requests_per_minute", "Median requests per minute in comparable historical windows.")
	threshold = metric("threshold_requests_per_minute", "Upper threshold in requests per minute after learning.")
	active    = metric("active", "One while sustained pressure is observed on this replica.")
)

func (c Collector) Describe(out chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{requests, expected, threshold, active} {
		out <- d
	}
}

func (c Collector) Collect(out chan<- prometheus.Metric) {
	for _, v := range c().Scopes {
		emit := func(d *prometheus.Desc, typ prometheus.ValueType, value float64) {
			out <- prometheus.MustNewConstMetric(d, typ, value, v.Host, v.Path)
		}
		emit(requests, prometheus.CounterValue, float64(v.Total))
		if v.State != "learning" {
			emit(expected, prometheus.GaugeValue, v.Expected)
			emit(threshold, prometheus.GaugeValue, v.Threshold)
		}
		a := 0.
		if v.State == "observing" {
			a = 1
		}
		emit(active, prometheus.GaugeValue, a)
	}
}
