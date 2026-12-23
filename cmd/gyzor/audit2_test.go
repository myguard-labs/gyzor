package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestServeCheckPartialFailureIsUnknown has one server that answers with a hit and one
// that is gone or refuses: half an answer is not a verdict.
func TestServeCheckPartialFailureIsUnknown(t *testing.T) {
	good := startFake(t, okResp(10, 0))
	refusing := startFake(t, func(req []byte) []byte {
		return []byte("Code: 403\nDiag: Forbidden\nPV: 2.1\nThread: " + threadOf(req) + "\n")
	})
	for name, bad := range map[string]string{"gone": "127.0.0.1:" + deadPort(t), "refusing": refusing} {
		m := newMetrics()
		rec := httptest.NewRecorder()
		checkHandler(clientFor(t, good, bad), serveConfig{}, m)(rec, httptest.NewRequest("POST", "/check", strings.NewReader(probe)))
		var out checkResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusBadGateway || out.Action != "unknown" || out.Hit || len(out.Servers) != 2 || out.Servers[0].Count != 10 {
			t.Errorf("%s: %d %+v", name, rec.Code, out)
		}
		if (name == "gone") != (out.Servers[1].Err != "") || (name == "refusing") != (out.Servers[1].Code == 403) {
			t.Errorf("%s: %+v", name, out.Servers[1])
		}
		if m.errorTotal != 1 || m.verdict.unknown != 1 {
			t.Errorf("%s: %d errors and %d unknown verdicts counted, want 1 and 1", name, m.errorTotal, m.verdict.unknown)
		}
	}
}

func TestSafetyCheck(t *testing.T) {
	if err := (serveConfig{listen: ":8078"}).safetyCheck(); err == nil {
		t.Error(":8078 without token should be refused")
	}
	if err := (serveConfig{listen: "127.0.0.1:8078"}).safetyCheck(); err != nil {
		t.Errorf("loopback without token should be allowed: %v", err)
	}
	if err := (serveConfig{listen: ":8078", token: "x"}).safetyCheck(); err != nil {
		t.Errorf("token set should allow any bind: %v", err)
	}
	if err := (serveConfig{unix: "/tmp/s"}).safetyCheck(); err != nil {
		t.Errorf("unix-only should be allowed: %v", err)
	}
}

func TestIsLoopbackListen(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8078": true, "localhost:8078": true, "[::1]:8078": true,
		":8078": false, "0.0.0.0:8078": false, "10.0.0.5:8078": false,
	} {
		if got := isLoopbackListen(addr); got != want {
			t.Errorf("isLoopbackListen(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestReadCapped(t *testing.T) {
	if b, err := readCapped(strings.NewReader("12345"), 5); err != nil || len(b) != 5 {
		t.Errorf("exact max: %d bytes err %v", len(b), err)
	}
	if _, err := readCapped(strings.NewReader("123456"), 5); err != errTooLarge {
		t.Errorf("over max: want errTooLarge, got %v", err)
	}
}
