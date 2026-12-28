package main

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestsAreCountedByRouteAndStatusAndNobodyIsNamed(t *testing.T) {
	r := newRequests()
	mux := http.NewServeMux()
	list := []route{{"/health", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }}, {"/metrics", r.give},
		{"/api/v1/intent/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404); w.WriteHeader(200) }},
		{"/api/v1/intent/tx/", func(http.ResponseWriter, *http.Request) { panic("a fault") }},
		{"/api/v1/proofs/", func(w http.ResponseWriter, _ *http.Request) {
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}}}
	for _, x := range list {
		mux.HandleFunc(x.pattern, x.handle)
	}
	r.know(list)
	quiet := log.New(io.Discard, "", 0)
	open := httptest.NewServer(r.over(recoverMiddleware(quiet)(mux)))
	defer open.Close()
	ask := func(at, path string) string {
		t.Helper()
		a, err := http.Get(at + path)
		if err != nil {
			return ""
		}
		defer a.Body.Close()
		raw, _ := io.ReadAll(a.Body)
		return string(raw)
	}
	secret := strings.Repeat("ab", 32)
	for _, path := range []string{"/health", "/health", "/api/v1/intent/kernel:" + secret, "/api/v1/intent/tx/" + secret, "/api/v1/proofs/" + secret, "/" + secret, "/healthy"} {
		ask(open.URL, path)
	}
	said := ask(open.URL, "/metrics")
	for _, want := range []string{`route="/health",status="200"} 2`, `route="/api/v1/intent/",status="404"} 1`, `route="/api/v1/intent/tx/",status="500"} 1`,
		`route="/api/v1/proofs/",status="aborted"} 1`, `route="other",status="404"} 2`} {
		if !strings.Contains(said, "certen_proof_service_http_requests_total{"+want+"\n") {
			t.Errorf("there is no %s in\n%s", want, said)
		}
	}
	if strings.Contains(said, secret) || strings.Contains(said, "healthy") {
		t.Errorf("a path is told:\n%s", said)
	}
	if strings.Contains(said, `route="/metrics"`) || !strings.Contains(ask(open.URL, "/metrics"), `route="/metrics",status="200"} 1`) {
		t.Error("the questions for the numbers are not counted")
	}

	// It stands outside the login: /metrics is as open as /health, and nothing else is. What the login refuses is counted.
	t.Setenv("APP_ENV", "production")
	shut := httptest.NewServer(r.over(authMiddleware(quiet)(mux)))
	defer shut.Close()
	if said := ask(shut.URL, "/metrics"); !strings.Contains(said, "http_requests_total") || ask(shut.URL, "/health") != "ok" {
		t.Errorf("without a login: %s", said)
	}
	for _, path := range []string{"/api/v1/intent/x", "/metrics/", "/metrics/x", "/api/v1/metrics"} {
		if a, err := http.Get(shut.URL + path); err != nil || a.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s is given without a login: %v %v", path, a, err)
		}
	}
	if said := ask(shut.URL, "/metrics"); !strings.Contains(said, `route="/api/v1/intent/",status="401"} 1`) {
		t.Errorf("a refused request is not counted:\n%s", said)
	}
}
