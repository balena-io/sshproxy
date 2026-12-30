package main

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// Labels with unbounded values (e.g. client addresses) would use more and more memory
func TestMetricsHaveNoLabels(t *testing.T) {
	expected := map[string]bool{"active_sessions": true, "connections_total": true, "sessions_total": true}
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if !expected[family.GetName()] {
			continue
		}
		delete(expected, family.GetName())
		if metrics := family.GetMetric(); len(metrics) != 1 || len(metrics[0].GetLabel()) != 0 {
			t.Errorf("%s should be a single metric without labels, got %v", family.GetName(), metrics)
		}
	}
	if len(expected) != 0 {
		t.Errorf("missing metrics: %v", expected)
	}
}
