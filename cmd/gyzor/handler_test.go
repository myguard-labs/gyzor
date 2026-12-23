package main

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/myguard-labs/gyzor/pyzor"
)

func quietLog() *log.Logger { return log.New(io.Discard, "", 0) }

func post(h http.Handler, path, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// deadPort is a UDP port nobody listens on.
func deadPort(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port)
}

func TestHandlerVerdicts(t *testing.T) {
	for _, tc := range []struct {
		count, wl int
		cfg       serveConfig
		body      string
		status    int
		want      string
	}{
		{10, 0, serveConfig{rCount: 5}, probe, 200, `{"action":"reject","hit":true,"count":10,"whitelist":0,"servers":[{`},
		{5, 0, serveConfig{rCount: 5}, probe, 200, `{"action":"accept","hit":false,"count":5,`},
		{10, 1, serveConfig{}, probe, 200, `{"action":"accept","hit":false,"count":10,"whitelist":1,`},
		{10, 1, serveConfig{wlCount: 1}, probe, 200, `{"action":"reject",`},
		{10, 0, serveConfig{}, "Subject: x\n\nhi\n", 200, `{"action":"accept","hit":false,"count":0,"whitelist":0,"no_digest":true}`},
	} {
		m := newMetrics()
		rec := post(newHandler(testClient(t, tc.count, tc.wl), tc.cfg, m, quietLog()), "/check", tc.body)
		if rec.Code != tc.status || !strings.HasPrefix(rec.Body.String(), tc.want) {
			t.Errorf("%+v: %d %s", tc, rec.Code, rec.Body)
		}
		if m.count != 1 {
			t.Errorf("%d latency samples, want 1", m.count)
		}
	}
}

func TestHandlerReportAndRevoke(t *testing.T) {
	for path, field := range map[string]string{"/report": "reported", "/revoke": "revoked"} {
		var mu sync.Mutex
		var op string
		answer := okResp(0, 0)
		addr := startFake(t, func(req []byte) []byte {
			mu.Lock()
			op, _, _ = strings.Cut(string(req), "\n")
			mu.Unlock()
			return answer(req)
		})
		h := newHandler(clientFor(t, addr), serveConfig{}, newMetrics(), quietLog())
		if rec := post(h, path, probe); rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"`+field+`":true}` {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
		mu.Lock()
		if want := map[string]string{"/report": "Op: report", "/revoke": "Op: whitelist"}[path]; op != want {
			t.Errorf("%s sent %q", path, op)
		}
		mu.Unlock()
		if rec := post(h, path, "Subject: x\n\nhi\n"); rec.Code != http.StatusUnprocessableEntity || strings.TrimSpace(rec.Body.String()) != `{"`+field+`":false}` {
			t.Errorf("%s without text: %d %s", path, rec.Code, rec.Body)
		}
		h = newHandler(clientFor(t, "127.0.0.1:"+deadPort(t)), serveConfig{}, newMetrics(), quietLog())
		if rec := post(h, path, probe); rec.Code != http.StatusBadGateway || strings.TrimSpace(rec.Body.String()) != `{"`+field+`":false}` {
			t.Errorf("%s without a server: %d %s", path, rec.Code, rec.Body)
		}
	}
}

// TestHandlerLimit holds the only slot with a server that never answers.
func TestHandlerLimit(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := clientFor(t, conn.LocalAddr().String())
	c.Timeout = time.Minute
	h := newHandler(c, serveConfig{maxConc: 1}, newMetrics(), quietLog())

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/check", strings.NewReader(probe)).WithContext(ctx))
		first <- rec.Code
	}()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, _, err := conn.ReadFromUDP(make([]byte, 2048)); err != nil {
		t.Fatal("no request reached the server: ", err)
	}
	if rec := post(h, "/check", probe); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("second request = %d, want 503", rec.Code)
	}

	// The caller going away must end the backend work and free the slot.
	start := time.Now()
	cancel()
	if code := <-first; code != http.StatusBadGateway {
		t.Errorf("cancelled request = %d, want 502", code)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the slot was held for %s after the caller left", d)
	}
	if rec := post(h, "/check", ""); rec.Code != http.StatusOK {
		t.Error("the slot was not freed")
	}
}

func TestHandlerMethodsAndOrigin(t *testing.T) {
	h := newHandler(clientFor(t, "127.0.0.1:"+deadPort(t)), serveConfig{}, newMetrics(), quietLog())
	for _, c := range []struct {
		method, path string
		code         int
		allow        string
	}{
		{"GET", "/healthz", 200, ""},
		{"HEAD", "/metrics", 200, ""},
		{"POST", "/healthz", 405, "GET, HEAD"},
		{"POST", "/metrics", 405, "GET, HEAD"},
		{"GET", "/check", 405, "POST"},
		{"GET", "/report", 405, "POST"},
		{"GET", "/revoke", 405, "POST"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != c.code || rec.Header().Get("Allow") != c.allow {
			t.Errorf("%s %s = %d, Allow %q", c.method, c.path, rec.Code, rec.Header().Get("Allow"))
		}
	}
	for _, p := range []string{"/check", "/report", "/revoke"} {
		if rec := post(h, p, probe, "Origin", "https://evil.example"); rec.Code != http.StatusForbidden {
			t.Errorf("%s from a web page = %d, want 403", p, rec.Code)
		}
		if rec := post(h, p, probe); rec.Code == http.StatusForbidden {
			t.Errorf("%s without Origin was refused", p)
		}
	}
}

func TestHandlerTokenOnEveryMessageEndpoint(t *testing.T) {
	h := newHandler(clientFor(t, "127.0.0.1:"+deadPort(t)), serveConfig{token: "sek"}, newMetrics(), quietLog())
	for _, p := range []string{"/check", "/report", "/revoke"} {
		for tok, want := range map[string]int{"": 401, "se": 401, "sekk": 401, "sek": 502} {
			if rec := post(h, p, probe, "X-GYZOR-Token", tok); rec.Code != want {
				t.Errorf("%s with token %q = %d, want %d", p, tok, rec.Code, want)
			}
			if rec := post(h, p, probe, "Authorization", "Bearer "+tok); rec.Code != want {
				t.Errorf("%s with bearer token %q = %d, want %d", p, tok, rec.Code, want)
			}
		}
	}
}

func TestRemoveStaleSocket(t *testing.T) {
	dir := t.TempDir()
	if err := removeStaleSocket(filepath.Join(dir, "none")); err != nil {
		t.Errorf("missing path: %v", err)
	}

	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeStaleSocket(file); err == nil {
		t.Error("a regular file must be refused")
	}
	if b, _ := os.ReadFile(file); string(b) != "keep" {
		t.Error("the regular file was touched")
	}

	sock := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock})
	if err != nil {
		t.Fatal(err)
	}
	if err := removeStaleSocket(sock); err == nil {
		t.Error("a live socket must be refused")
	}
	ln.SetUnlinkOnClose(false)
	_ = ln.Close()
	if err := removeStaleSocket(sock); err != nil {
		t.Errorf("stale socket: %v", err)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Error("the stale socket is still there")
	}
}

func TestCLIUsageHidesSecrets(t *testing.T) {
	t.Setenv("GYZOR_TOKEN", "tok-XYZZY")
	t.Setenv("GYZOR_KEY", "key-XYZZY")
	t.Setenv("GYZOR_SALT", "salt-XYZZY")
	code, out, errb := runCLI(t, []string{"--help"}, "")
	if code != 0 {
		t.Errorf("--help: exit %d", code)
	}
	if !strings.Contains(errb, "-token") {
		t.Fatalf("no usage text: %q", errb)
	}
	if strings.Contains(out+errb, "XYZZY") {
		t.Error("the usage text shows a secret")
	}
}

func TestCLITokenFromEnvironment(t *testing.T) {
	// A wildcard bind is refused without a token, and an unusable port shows that
	// the token check was passed.
	t.Setenv("GYZOR_TOKEN", "")
	args := []string{"serve", "--listen", "0.0.0.0:99999"}
	if code, _, _ := runCLI(t, args, ""); code != 2 {
		t.Errorf("without a token: exit %d, want 2", code)
	}
	t.Setenv("GYZOR_TOKEN", "sek")
	if code, _, _ := runCLI(t, args, ""); code != 1 {
		t.Errorf("with GYZOR_TOKEN: exit %d, want 1", code)
	}
	if code, _, _ := runCLI(t, append(args, "--token="), ""); code != 2 {
		t.Errorf("an explicit empty --token must win over GYZOR_TOKEN: exit %d, want 2", code)
	}
}

func TestEmptyHomedirIsNotTheWorkingDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("servers", []byte("planted.example:1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := chosenServers("", false, "")
	if err != nil || len(got) != 1 || got[0] != pyzor.DefaultServer {
		t.Errorf("servers %v, %v; want only the default server", got, err)
	}
	if got, err = chosenServers("", false, "."); err != nil || len(got) != 1 || got[0].Host != "planted.example" {
		t.Errorf("homedir \".\": servers %v, %v", got, err)
	}
}

func TestCLISaltSources(t *testing.T) {
	for _, tc := range []struct {
		name, envUser string
		args          []string
		want          string
	}{
		{"environment", "bob", []string{"--key", "bbbb"}, "eeee"},
		{"environment without a user", "", []string{"--key", "bbbb"}, "eeee"},
		{"environment of another user", "eve", []string{"--key", "bbbb"}, ""},
		{"combined key", "bob", []string{"--key", "cccc,bbbb"}, "cccc"},
		{"flag", "bob", []string{"--key", "bbbb", "--salt", "dddd"}, "dddd"},
		{"empty flag", "bob", []string{"--key", "bbbb", "--salt="}, ""},
	} {
		t.Setenv("GYZOR_USER", tc.envUser)
		t.Setenv("GYZOR_SALT", "eeee")
		args := append([]string{"register", "--homedir", t.TempDir(), "--user", "bob"}, tc.args...)
		code, out, errb := runCLI(t, args, "")
		if code != 0 || !strings.Contains(out, "GYZOR_SALT="+tc.want+"\n") {
			t.Errorf("%s: exit %d, want salt %q in %q %q", tc.name, code, tc.want, out, errb)
		}
	}
}

func TestCLIArguments(t *testing.T) {
	if code, _, errb := runCLI(t, []string{"digest", "extra"}, probe); code != 2 || !strings.Contains(errb, "extra") {
		t.Errorf("trailing argument: exit %d, %q", code, errb)
	}
	if code, out, _ := runCLI(t, []string{"digest", "--version"}, probe); code != 0 || !strings.HasPrefix(out, "gyzor ") {
		t.Errorf("digest --version: exit %d, %q", code, out)
	}
	for _, args := range [][]string{
		{"--servers", "mail.example:0", "check"},
		{"--servers", "mail.example:65536", "check"},
		{"--servers", ":24441", "check"},
		{"--servers=", "check"},
		{"--r-count", "-1", "check"},
		{"--wl-count", "-1", "check"},
		{"--user", "b\nob", "--key", "k", "check"},
	} {
		if code, _, errb := runCLI(t, append([]string{"--homedir", t.TempDir()}, args...), probe); code != 2 || errb == "" {
			t.Errorf("%v: exit %d, %q", args, code, errb)
		}
	}
}

func TestCLIBadEnvironmentIsReported(t *testing.T) {
	for key, val := range map[string]string{
		"GYZOR_TIMEOUT": "500", "GYZOR_R_COUNT": "x", "GYZOR_WL_COUNT": "-1", "GYZOR_VERBOSE": "maybe",
		"GYZOR_MAX_CONCURRENT": "2147483648", "GYZOR_LOG_STDOUT": "2",
	} {
		t.Run(key, func(t *testing.T) {
			if _, _, errb := runCLI(t, []string{"digest"}, probe); errb != "" {
				t.Fatalf("control: %q", errb)
			}
			t.Setenv(key, val)
			if _, _, errb := runCLI(t, []string{"digest"}, probe); !strings.Contains(errb, key) {
				t.Errorf("no warning for %s=%s: %q", key, val, errb)
			}
		})
	}
}

// TestCLIUnusableFiles: a servers or accounts file that cannot be used stops the
// commands that need it, and only those.
func TestCLIUnusableFiles(t *testing.T) {
	for _, name := range []string{"servers", "accounts"} {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, name), 0o700); err != nil { // opens, but cannot be read
			t.Fatal(err)
		}
		if name == "accounts" {
			servers := []byte("127.0.0.1:" + deadPort(t) + "\n")
			if err := os.WriteFile(filepath.Join(home, "servers"), servers, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, op := range []string{"check", "report", "revoke", "ping", "serve"} {
			if code, _, errb := runCLI(t, []string{"--homedir", home, op}, probe); code != 2 || !strings.Contains(errb, filepath.Join(home, name)) {
				t.Errorf("%s with an unusable %s file: exit %d, %q", op, name, code, errb)
			}
		}
		if code, _, errb := runCLI(t, []string{"--homedir", home, "digest"}, probe); code != 0 {
			t.Errorf("digest with an unusable %s file: exit %d, %q", name, code, errb)
		}
	}
}

func TestCLIServerTextIsEscaped(t *testing.T) {
	addr := startFake(t, func(req []byte) []byte {
		return []byte("Code: 200\nDiag: it's \"\x1b[2K\rOK\nPV: 2.1\nThread: " + threadOf(req) + "\nCount: 1\nWL-Count: 0\n")
	})
	_, out, _ := runCLI(t, []string{"--servers", addr, "check"}, probe)
	if want := addr + "\t(200, 'it\\'s \"\\x1b[2K\\rOK')\t1\t0\n"; out != want {
		t.Errorf("%q, want %q", out, want)
	}
}

func TestCLIMessageWithoutText(t *testing.T) {
	addr := startFake(t, func([]byte) []byte { t.Error("a server was asked"); return nil })
	for _, op := range []string{"check", "report", "revoke"} {
		if code, _, errb := runCLI(t, []string{"--servers", addr, "--timeout", "100ms", op}, "Subject: x\n\nhi\n"); code != 1 || !strings.Contains(errb, "no text") {
			t.Errorf("%s: exit %d, %q", op, code, errb)
		}
	}
}

// TestCLIIdentity checks which user and key sign a request.
func TestCLIIdentity(t *testing.T) {
	var mu sync.Mutex
	var user string
	answer := okResp(0, 0)
	addr := startFake(t, func(req []byte) []byte {
		mu.Lock()
		_, rest, _ := strings.Cut(string(req), "\nUser: ")
		user, _, _ = strings.Cut(rest, "\n")
		mu.Unlock()
		return answer(req)
	})
	for _, tc := range []struct {
		envUser, envKey string
		args            []string
		want            string // "" = usage error
	}{
		{"", "", nil, "anonymous"},
		{"ann", "k", nil, "ann"},
		{"", "k", []string{"--user", "bob"}, "bob"},
		{"bob", "k", []string{"--user", "bob"}, "bob"},
		{"ann", "k", []string{"--user", "bob"}, ""}, // the key belongs to ann
		{"ann", "k", []string{"--user", "bob", "--key", "k2"}, "bob"},
		{"ann", "", nil, ""},
		{"ann", "k", []string{"--user=", "--key="}, "anonymous"},
	} {
		t.Setenv("GYZOR_USER", tc.envUser)
		t.Setenv("GYZOR_KEY", tc.envKey)
		mu.Lock()
		user = ""
		mu.Unlock()
		code, _, errb := runCLI(t, append([]string{"--homedir", t.TempDir(), "--servers", addr, "ping"}, tc.args...), "")
		mu.Lock()
		if user != tc.want || (tc.want == "") != (code == 2) {
			t.Errorf("%+v: signed by %q, exit %d, %q", tc, user, code, errb)
		}
		mu.Unlock()
	}
}

func TestCLIRegisterKeepsSaltAndKeyApart(t *testing.T) {
	home := t.TempDir()
	args := []string{"--homedir", home, "--servers", "h.example:1", "--user", "bob", "--salt", "cc", "--key", "aa,bb", "register"}
	if code, _, errb := runCLI(t, args, ""); code != 0 {
		t.Fatalf("exit %d, %q", code, errb)
	}
	data, err := os.ReadFile(filepath.Join(home, "accounts"))
	if err != nil || string(data) != "h.example : 1 : bob : cc,bb\n" {
		t.Errorf("%q, %v", data, err)
	}
	args[3] = "[::1]:24441"
	if code, _, errb := runCLI(t, args, ""); code != 1 || errb == "" {
		t.Errorf("an address the file cannot hold: exit %d, %q", code, errb)
	}
}

func TestCLIPing(t *testing.T) {
	if code, out, _ := runCLI(t, []string{"--servers", startFake(t, okResp(0, 0)), "ping"}, ""); code != 0 || out != "ok\n" {
		t.Errorf("exit %d, %q", code, out)
	}
	if code, out, errb := runCLI(t, []string{"--servers", "127.0.0.1:" + deadPort(t), "ping"}, ""); code != 1 || out != "" || errb == "" {
		t.Errorf("no server: exit %d, %q, %q", code, out, errb)
	}
}

func TestHandlerBodyLimit(t *testing.T) {
	h := newHandler(testClient(t, 0, 0), serveConfig{}, newMetrics(), quietLog())
	for size, want := range map[int]int{maxBody: 200, maxBody + 1: http.StatusRequestEntityTooLarge} {
		if rec := post(h, "/check", probe+strings.Repeat("\n", size-len(probe))); rec.Code != want {
			t.Errorf("%d bytes: %d, want %d", size, rec.Code, want)
		}
	}
}
