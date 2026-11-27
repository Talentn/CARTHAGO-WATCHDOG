// Package metrics is a small registry of counters, gauges and histograms that writes the
// Prometheus text exposition format (version 0.0.4). It exists so the gateway can be
// scraped without taking the Prometheus client library and its dependencies into the
// module: the gateway needs a dozen series, not a metrics framework.
//
// Label values must come from a closed set the code names (a result, a reason class).
// Nothing a client or a game server chooses may become a label value: every distinct
// value is a series kept for the life of the process.
package metrics

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// maxSeriesPerFamily bounds the label combinations one family keeps. A value past the
// bound is counted under the label value "other", so a mistake in the calling code shows
// up as a series instead of as memory growth.
const maxSeriesPerFamily = 64

type Registry struct {
	mu       sync.Mutex
	families map[string]*family
}

type family struct {
	name, help, typ string
	labels          []string
	buckets         []float64

	mu     sync.Mutex
	series map[string]*series
	fn     func() float64
}

type series struct {
	values []string
	// bits holds a float64 for counters and gauges.
	bits atomic.Uint64
	// Histogram state: counts per bucket (not cumulative), the +Inf count and the sum.
	counts []atomic.Uint64
	total  atomic.Uint64
	sum    atomic.Uint64
}

func New() *Registry { return &Registry{families: map[string]*family{}} }

func (r *Registry) family(name, help, typ string, labels []string, buckets []float64) *family {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f, ok := r.families[name]; ok {
		if f.typ != typ || len(f.labels) != len(labels) {
			panic("metrics: " + name + " registered twice with different shapes")
		}
		return f
	}
	f := &family{name: name, help: help, typ: typ, labels: labels, buckets: buckets, series: map[string]*series{}}
	r.families[name] = f
	return f
}

func (f *family) with(values []string) *series {
	if len(values) != len(f.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d label values, got %d", f.name, len(f.labels), len(values)))
	}
	key := strings.Join(values, "\xff")
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.series[key]; ok {
		return s
	}
	if len(f.series) >= maxSeriesPerFamily {
		other := make([]string, len(values))
		for i := range other {
			other[i] = "other"
		}
		key, values = strings.Join(other, "\xff"), other
		if s, ok := f.series[key]; ok {
			return s
		}
	}
	s := &series{values: append([]string(nil), values...)}
	if f.typ == "histogram" {
		s.counts = make([]atomic.Uint64, len(f.buckets))
	}
	f.series[key] = s
	return s
}

func addFloat(a *atomic.Uint64, d float64) {
	for {
		old := a.Load()
		if a.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+d)) {
			return
		}
	}
}

// Counter is a value that only goes up.
type Counter struct{ s *series }

func (c Counter) Inc()          { addFloat(&c.s.bits, 1) }
func (c Counter) Add(d float64) { addFloat(&c.s.bits, d) }
func (c Counter) Value() float64 {
	return math.Float64frombits(c.s.bits.Load())
}

// CounterVec is a counter with labels.
type CounterVec struct{ f *family }

func (v CounterVec) With(values ...string) Counter { return Counter{v.f.with(values)} }

// Counter registers a counter. With label names it returns a family whose series appear
// as they are first used; without, the single series is exported from the start at 0.
func (r *Registry) Counter(name, help string, labels ...string) CounterVec {
	f := r.family(name, help, "counter", labels, nil)
	if len(labels) == 0 {
		f.with(nil)
	}
	return CounterVec{f}
}

// Gauge is a value that goes up and down.
type Gauge struct{ s *series }

func (g Gauge) Set(v float64) { g.s.bits.Store(math.Float64bits(v)) }
func (g Gauge) Add(d float64) { addFloat(&g.s.bits, d) }
func (g Gauge) Value() float64 {
	return math.Float64frombits(g.s.bits.Load())
}

func (r *Registry) Gauge(name, help string) Gauge {
	return Gauge{r.family(name, help, "gauge", nil, nil).with(nil)}
}

// GaugeFunc and CounterFunc export a value read when the registry is scraped. f must be
// safe to call from any goroutine and must not block.
func (r *Registry) GaugeFunc(name, help string, f func() float64) {
	r.family(name, help, "gauge", nil, nil).setFunc(f)
}

func (r *Registry) CounterFunc(name, help string, f func() float64) {
	r.family(name, help, "counter", nil, nil).setFunc(f)
}

func (f *family) setFunc(fn func() float64) {
	f.mu.Lock()
	f.fn = fn
	f.mu.Unlock()
}

// Histogram counts observations in buckets.
type Histogram struct {
	f *family
	s *series
}

// Observe records one value.
func (h Histogram) Observe(v float64) {
	for i, le := range h.f.buckets {
		if v <= le {
			h.s.counts[i].Add(1)
			break
		}
	}
	h.s.total.Add(1)
	addFloat(&h.s.sum, v)
}

// Count is the number of observations so far.
func (h Histogram) Count() uint64 { return h.s.total.Load() }

// Histogram registers a histogram with the given upper bounds, which must be sorted.
func (r *Registry) Histogram(name, help string, buckets []float64) Histogram {
	if !sort.Float64sAreSorted(buckets) {
		panic("metrics: " + name + " buckets are not sorted")
	}
	f := r.family(name, help, "histogram", nil, append([]float64(nil), buckets...))
	return Histogram{f, f.with(nil)}
}

// LatencyBuckets are upper bounds in seconds from one millisecond to a minute.
var LatencyBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
var helpEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`)

func labelSet(names, values []string, extra ...string) string {
	if len(names) == 0 && len(extra) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(n + `="` + labelEscaper.Replace(values[i]) + `"`)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if len(names) > 0 || i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(extra[i] + `="` + labelEscaper.Replace(extra[i+1]) + `"`)
	}
	b.WriteByte('}')
	return b.String()
}

// WriteText writes every family in the text exposition format, sorted by name.
func (r *Registry) WriteText(w io.Writer) error {
	r.mu.Lock()
	fams := make([]*family, 0, len(r.families))
	for _, f := range r.families {
		fams = append(fams, f)
	}
	r.mu.Unlock()
	sort.Slice(fams, func(i, j int) bool { return fams[i].name < fams[j].name })
	var b strings.Builder
	for _, f := range fams {
		f.mu.Lock()
		fn := f.fn
		list := make([]*series, 0, len(f.series))
		for _, s := range f.series {
			list = append(list, s)
		}
		f.mu.Unlock()
		sort.Slice(list, func(i, j int) bool {
			return strings.Join(list[i].values, "\xff") < strings.Join(list[j].values, "\xff")
		})
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", f.name, helpEscaper.Replace(f.help), f.name, f.typ)
		if fn != nil {
			fmt.Fprintf(&b, "%s %s\n", f.name, formatFloat(fn()))
			continue
		}
		for _, s := range list {
			if f.typ != "histogram" {
				fmt.Fprintf(&b, "%s%s %s\n", f.name, labelSet(f.labels, s.values), formatFloat(math.Float64frombits(s.bits.Load())))
				continue
			}
			// The total is read first: a concurrent Observe can only make the buckets
			// add up to more than it, and the +Inf bucket is never below the others.
			total, cum := s.total.Load(), uint64(0)
			for i, le := range f.buckets {
				cum += s.counts[i].Load()
				fmt.Fprintf(&b, "%s_bucket%s %d\n", f.name, labelSet(f.labels, s.values, "le", formatFloat(le)), cum)
			}
			if cum > total {
				total = cum
			}
			fmt.Fprintf(&b, "%s_bucket%s %d\n", f.name, labelSet(f.labels, s.values, "le", "+Inf"), total)
			fmt.Fprintf(&b, "%s_sum%s %s\n", f.name, labelSet(f.labels, s.values), formatFloat(math.Float64frombits(s.sum.Load())))
			fmt.Fprintf(&b, "%s_count%s %d\n", f.name, labelSet(f.labels, s.values), total)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Handler serves the registry for a Prometheus scrape.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = r.WriteText(w)
	})
}
