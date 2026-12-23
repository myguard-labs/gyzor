package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/myguard-labs/gyzor/pyzor"
)

func clientFor(t *testing.T, addrs ...string) *pyzor.Client {
	t.Helper()
	servers, err := parseServersArg(strings.Join(addrs, ","))
	if err != nil {
		t.Fatal(err)
	}
	return pyzor.New(pyzor.Config{Servers: servers, Timeout: time.Second, Log: func(string) {}})
}

func testClient(t *testing.T, count, wl int) *pyzor.Client {
	return clientFor(t, startFake(t, okResp(count, wl)))
}

const probe = "From: a@b.c\r\nSubject: hi\r\n\r\nthe quick brown fox jumps over the lazy dog today here now\r\n"

func TestServeCheckReject(t *testing.T) {
	cli := testClient(t, 10, 0)
	m := newMetrics()
	cfg := serveConfig{rCount: 5, wlCount: 0}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/check", strings.NewReader(probe))
	checkHandler(cli, cfg, m)(rec, req)
	var out checkResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	if out.Action != "reject" || !out.Hit {
		t.Errorf("want reject/hit, got %+v", out)
	}
	if out.Count != 10 {
		t.Errorf("count = %d, want 10", out.Count)
	}
}

func TestServeCheckAcceptWhitelist(t *testing.T) {
	cli := testClient(t, 10, 3) // whitelisted clears the hit
	m := newMetrics()
	cfg := serveConfig{rCount: 5, wlCount: 0}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/check", strings.NewReader(probe))
	checkHandler(cli, cfg, m)(rec, req)
	var out checkResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Action != "accept" || out.Hit {
		t.Errorf("want accept/!hit, got %+v", out)
	}
}

func TestServeReport(t *testing.T) {
	cli := testClient(t, 0, 0)
	m := newMetrics()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/report", strings.NewReader(probe))
	reportHandler(cli, m)(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "\"reported\":true") {
		t.Errorf("report: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestServeRevoke(t *testing.T) {
	cli := testClient(t, 0, 0)
	m := newMetrics()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/revoke", strings.NewReader(probe))
	revokeHandler(cli, m)(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "\"revoked\":true") {
		t.Errorf("revoke: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestServeCheckGETRejected(t *testing.T) {
	cli := testClient(t, 0, 0)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/check", nil)
	checkHandler(cli, serveConfig{}, newMetrics())(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /check code = %d, want 405", rec.Code)
	}
}

func TestServeAuth(t *testing.T) {
	called := false
	h := serveConfig{token: "sek"}.auth(func(w http.ResponseWriter, r *http.Request) { called = true })

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest("POST", "/check", nil))
	if rec.Code != http.StatusUnauthorized || called {
		t.Errorf("no token: code=%d called=%v", rec.Code, called)
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/check", nil)
	req.Header.Set("X-GYZOR-Token", "sek")
	h(rec, req)
	if !called {
		t.Error("valid X-GYZOR-Token should pass")
	}

	called = false
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/check", nil)
	req.Header.Set("Authorization", "Bearer sek")
	h(rec, req)
	if !called {
		t.Error("valid Bearer token should pass")
	}
}

func TestMetricsExposition(t *testing.T) {
	m := newMetrics()
	m.inc(&m.checkTotal)
	m.verdictInc("reject")
	m.observe(0.02)
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"gyzor_check_total 1",
		"gyzor_verdict_total{verdict=\"reject\"} 1",
		"gyzor_latency_seconds_count 1",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q\n%s", want, body)
		}
	}
}
