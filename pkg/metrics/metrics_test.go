// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package metrics

import (
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/source"
)

func TestGaugeWithThreshold(t *testing.T) {
	logger := hivetest.Logger(t)
	threshold := 1.0
	underThreshold := threshold - 0.5
	overThreshold := threshold + 0.5
	reg := NewAgentRegistry(RegistryParams{
		Logger:       logger,
		DaemonConfig: &option.DaemonConfig{},
	})

	gauge := reg.NewGaugeWithThreshold(
		"test_metric",
		"test_subsystem",
		"test_metric",
		map[string]string{
			"test_label": "test_value",
		},
		threshold,
	)

	metrics, err := reg.inner.Gather()
	require.NoError(t, err)
	initMetricLen := len(metrics)

	gauge.Set(underThreshold)
	metrics, err = reg.inner.Gather()
	require.NoError(t, err)
	require.Len(t, metrics, initMetricLen)
	require.Equal(t, underThreshold, GetGaugeValue(gauge.gauge))

	gauge.Set(overThreshold)
	metrics, err = reg.inner.Gather()
	require.NoError(t, err)
	require.Len(t, metrics, initMetricLen+1)
	require.Equal(t, overThreshold, GetGaugeValue(gauge.gauge))

	gauge.Set(threshold)
	metrics, err = reg.inner.Gather()
	require.NoError(t, err)
	require.Len(t, metrics, initMetricLen)
	require.Equal(t, threshold, GetGaugeValue(gauge.gauge))

	gauge.Set(overThreshold)
	metrics, err = reg.inner.Gather()
	require.NoError(t, err)
	require.Len(t, metrics, initMetricLen+1)
	require.Equal(t, overThreshold, GetGaugeValue(gauge.gauge))

	gauge.Set(underThreshold)
	metrics, err = reg.inner.Gather()
	require.NoError(t, err)
	require.Len(t, metrics, initMetricLen)
	require.Equal(t, underThreshold, GetGaugeValue(gauge.gauge))
}

// TestPolicyImplementationDelayBuckets guards the histogram bucketing of
// policy_implementation_delay. The buckets must have resolution across the
// 0.05-2s realization SLO region; decade-spaced buckets (…0.1, 1, 10…) leave a
// gap there, which makes histogram_quantile interpolate any sub-second tail up
// towards 1s and report meaningless p90/p99 (observed as 0.798/0.986 in CL2).
func TestPolicyImplementationDelayBuckets(t *testing.T) {
	lm := NewLegacyMetrics()

	reg := prometheus.NewPedanticRegistry()
	require.NoError(t, reg.Register(lm.PolicyImplementationDelay))
	lm.PolicyImplementationDelay.WithLabelValues(string(source.Kubernetes)).Observe(0.3)

	mfs, err := reg.Gather()
	require.NoError(t, err)
	require.Len(t, mfs, 1)

	// Collect the distinct bucket upper bounds (the metric pre-initializes one
	// series per policy source, all sharing the same bucketing).
	bounds := map[float64]struct{}{}
	for _, m := range mfs[0].GetMetric() {
		for _, b := range m.GetHistogram().GetBucket() {
			bounds[b.GetUpperBound()] = struct{}{}
		}
	}
	require.NotEmpty(t, bounds)

	// The realization SLO lives around 0.1-1s, and that is exactly where the
	// old decade-spaced buckets (…0.1, 1, 10…) had no boundary: a p90/p99 in
	// that decade was interpolated across the whole [0.1, 1] bucket and came
	// out meaningless. Require at least one boundary strictly inside (0.1, 1)
	// so quantiles there are resolved by a real bucket edge.
	var inSubSecondGap int
	for ub := range bounds {
		if ub > 0.1 && ub < 1.0 {
			inSubSecondGap++
		}
	}
	require.Positivef(t, inSubSecondGap,
		"policy_implementation_delay needs a bucket boundary in (0.1, 1)s to resolve sub-second quantiles, got bounds %v", bounds)
}
