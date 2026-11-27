package metrics

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func text(t *testing.T, r *Registry) string {
	t.Helper()
	var b strings.Builder
	if err := r.WriteText(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestTextFormat(t *testing.T) {
	r := New()
	r.Counter("app_requests_total", "Requests.", "result").With("ok").Add(3)
	r.Counter("app_requests_total", "Requests.", "result").With("refused").Inc()
	r.Counter("app_plain_total", "No labels.")
	g := r.Gauge("app_open", "Open things.")
	g.Set(7)
	g.Add(-2)
	r.GaugeFunc("app_depth", "Read on scrape.", func() float64 { return 42 })
	h := r.Histogram("app_seconds", "A duration.", []float64{0.1, 1})
	h.Observe(0.05)
	h.Observe(0.5)
	h.Observe(30)

	want := `# HELP app_depth Read on scrape.
# TYPE app_depth gauge
app_depth 42
# HELP app_open Open things.
# TYPE app_open gauge
app_open 5
# HELP app_plain_total No labels.
# TYPE app_plain_total counter
app_plain_total 0
# HELP app_requests_total Requests.
# TYPE app_requests_total counter
app_requests_total{result="ok"} 3
app_requests_total{result="refused"} 1
# HELP app_seconds A duration.
# TYPE app_seconds histogram
app_seconds_bucket{le="0.1"} 1
app_seconds_bucket{le="1"} 2
app_seconds_bucket{le="+Inf"} 3
app_seconds_sum 30.55
app_seconds_count 3
`
	if got := text(t, r); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// Every line a scraper reads is a comment or `name{labels} value`.
func TestEveryLineParses(t *testing.T) {
	r := New()
	r.Counter("a_total", "A \\ help\nwith a newline.", "why").With("quote\" back\\slash\nnewline").Inc()
	r.Histogram("b_seconds", "B.", LatencyBuckets).Observe(0.2)
	line := regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\\n]|\\\\|\\"|\\n)*",?)*\})? \S+$`)
	sc := bufio.NewScanner(strings.NewReader(text(t, r)))
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "# HELP ") || strings.HasPrefix(l, "# TYPE ") {
			continue
		}
		if !line.MatchString(l) {
			t.Errorf("not a sample line: %q", l)
			continue
		}
		v := l[strings.LastIndexByte(l, ' ')+1:]
		if _, err := strconv.ParseFloat(v, 64); err != nil {
			t.Errorf("value of %q: %v", l, err)
		}
	}
}

// A label value the code did not foresee cannot grow the process without bound.
func TestSeriesAreBounded(t *testing.T) {
	r := New()
	c := r.Counter("c_total", "C.", "reason")
	for i := 0; i < 10*maxSeriesPerFamily; i++ {
		c.With("reason-" + strconv.Itoa(i)).Inc()
	}
	out := text(t, r)
	if n := strings.Count(out, "c_total{"); n > maxSeriesPerFamily+1 {
		t.Fatalf("%d series kept, the bound is %d and one for the rest", n, maxSeriesPerFamily)
	}
	if !strings.Contains(out, `c_total{reason="other"} `+strconv.Itoa(9*maxSeriesPerFamily)) {
		t.Fatalf("the values past the bound are not counted under \"other\":\n%s", out)
	}
}

func TestConcurrentUse(t *testing.T) {
	r := New()
	c := r.Counter("n_total", "N.", "k")
	h := r.Histogram("d_seconds", "D.", []float64{1})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				c.With("a").Inc()
				h.Observe(0.5)
				if j%100 == 0 {
					_ = r.WriteText(&strings.Builder{})
				}
			}
		}()
	}
	wg.Wait()
	if v := c.With("a").Value(); v != 8000 {
		t.Fatalf("counter = %v, want 8000", v)
	}
	if h.Count() != 8000 {
		t.Fatalf("histogram count = %d, want 8000", h.Count())
	}
}

func TestHandler(t *testing.T) {
	r := New()
	r.Counter("x_total", "X.").With().Inc()
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()
	res, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("status %d, content type %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	res, err = http.Post(srv.URL, "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: status %d, want 405", res.StatusCode)
	}
}
