package main

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// requests counts what this service was asked, and what it answered. The labels are the route as it is written in routes.go, never the path that somebody asked
// for, and the status. What the outcome worker has to say of the payments stands at its own /metrics (pkg/outcome/numbers): this service may not read all of it.
type requests struct {
	list   *prometheus.Registry
	count  *prometheus.CounterVec
	routes []string // the longest first
}

func newRequests() *requests {
	r := &requests{prometheus.NewRegistry(), prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "certen", Subsystem: "proof_service", Name: "http_requests_total",
		Help: "Requests by route and status. The status is `aborted` when the answer was broken off."}, []string{"route", "status"}), nil}
	r.list.MustRegister(r.count)
	return r
}

// give answers in the text form of Prometheus.
func (r *requests) give(w http.ResponseWriter, q *http.Request) {
	promhttp.HandlerFor(r.list, promhttp.HandlerOpts{}).ServeHTTP(w, q)
}

// know is told the routes before the first request.
func (r *requests) know(list []route) {
	for _, x := range list {
		r.routes = append(r.routes, x.pattern)
	}
	slices.SortFunc(r.routes, func(a, b string) int { return len(b) - len(a) })
}

func (r *requests) of(path string) string {
	for _, p := range r.routes {
		if path == p || strings.HasSuffix(p, "/") && strings.HasPrefix(path, p) {
			return p
		}
	}
	return "other"
}

// over counts the requests to next. It stands outside everything, so that what is refused before it reaches a route is counted, too.
func (r *requests) over(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		about, status := r.of(q.URL.Path), "aborted"
		answer := &answered{ResponseWriter: w}
		defer func() { r.count.WithLabelValues(about, status).Inc() }()
		next.ServeHTTP(answer, q)
		status = strconv.Itoa(answer.code())
	})
}

// answered remembers the status of an answer.
type answered struct {
	http.ResponseWriter
	status int
}

func (a *answered) code() int {
	if a.status == 0 {
		return http.StatusOK // as net/http does
	}
	return a.status
}

func (a *answered) WriteHeader(status int) {
	if a.status == 0 && status >= 200 {
		a.status = status
	}
	a.ResponseWriter.WriteHeader(status)
}

func (a *answered) Write(raw []byte) (int, error) {
	a.status = a.code()
	return a.ResponseWriter.Write(raw)
}

func (a *answered) Flush() { _ = http.NewResponseController(a.ResponseWriter).Flush() }

// Unwrap is for http.ResponseController.
func (a *answered) Unwrap() http.ResponseWriter { return a.ResponseWriter }
