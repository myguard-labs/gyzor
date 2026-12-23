package pyzor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// startMulti is a server that sends all packets of reply for each request.
func startMulti(t *testing.T, reply func(req []byte) []string) Server {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, maxPacketSize)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			for _, p := range reply(buf[:n]) {
				_, _ = conn.WriteToUDP([]byte(p), from)
			}
		}
	}()
	s, err := ParseServer(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func quiet(cfg Config) *Client {
	cfg.Log = func(string) {}
	if cfg.Timeout == 0 {
		cfg.Timeout = 300 * time.Millisecond
	}
	return New(cfg)
}

func answer(code int, thread string, rest string) string {
	return fmt.Sprintf("Code: %d\nDiag: OK\nPV: 2.1\nThread: %s\n%s\n", code, thread, rest)
}

// strays are packets that do not answer the request; each promises a hit.
func strays(req []byte) []string {
	const hit = "Count: 99999\nWL-Count: 0\n"
	other := "2000"
	if threadOf(req) == other {
		other = "2001"
	}
	return []string{
		"", "\x00\xff", "Count: 9\nWL-Count: 0\n",
		"Code: 200\nDiag: OK\nThread: " + threadOf(req) + "\n" + hit,
		"Code: 200\nPV: 2.1\nThread: " + threadOf(req) + "\n" + hit,
		"Diag: OK\nPV: 2.1\nThread: " + threadOf(req) + "\n" + hit,
		answer(200, other, hit),            // another request
		answer(200, "0", hit),              // success needs our thread
		answer(200, "1023", hit),           //
		answer(400, "-1", hit),             //
		answer(400, other, hit),            // an error too, from 1024 on
		answer(200, "x", hit),              //
		"\n" + answer(200, "9", hit),       // no header at all
		"Code: x\nDiag: \nPV: \nThread: 0", // not even an error
	}
}

func TestStrayPacketsAreSkipped(t *testing.T) {
	s := startMulti(t, func(req []byte) []string {
		return append(strays(req), answer(200, threadOf(req), "Count: 3\nWL-Count: 1\n"))
	})
	r := quiet(Config{Servers: []Server{s}, Timeout: 5 * time.Second}).CheckDigest("d")
	if !r.AllOK() || r.Count != 3 || r.Whitelist != 1 {
		t.Errorf("%+v", r)
	}
}

func TestOnlyStrayPacketsIsNoAnswer(t *testing.T) {
	for i := range strays(nil) {
		s := startMulti(t, func(req []byte) []string { return strays(req)[i : i+1] })
		r := quiet(Config{Servers: []Server{s}, Timeout: 50 * time.Millisecond}).CheckDigest("d")
		if err := r.Servers[0].Err; !errors.Is(err, os.ErrDeadlineExceeded) || !errors.Is(err, errNotOurs) || r.AllOK() || r.Count != 0 {
			t.Errorf("%q: %+v", strays(nil)[i], r)
		}
	}
}

// An answer to our request that is wrong ends the wait at once: no better one will
// come.
func TestUnusableAnswers(t *testing.T) {
	for _, body := range []string{
		"", "Count: 3\n", "WL-Count: 0\n", "Count: x\nWL-Count: 0\n", "Count: -1\nWL-Count: 0\n",
		"Count: 1\nWL-Count: -1\n", "Count: 99999999999999999999\nWL-Count: 0\n", "\nCount: 1\nWL-Count: 0\n",
	} {
		s := startMulti(t, func(req []byte) []string { return []string{answer(200, threadOf(req), body)} })
		start := time.Now()
		r := quiet(Config{Servers: []Server{s}, Timeout: 10 * time.Second}).CheckDigest("d")
		if r.Servers[0].Err == nil || r.AllOK() || r.Hit(0, 0) {
			t.Errorf("%q: %+v", body, r)
		}
		if time.Since(start) > 5*time.Second {
			t.Errorf("%q: waited for another answer", body)
		}
		// The other operations have no counts.
		if !quiet(Config{Servers: []Server{s}, Timeout: 10 * time.Second}).ReportDigest("d") {
			t.Errorf("%q: report failed", body)
		}
	}
	s := startMulti(t, func(req []byte) []string {
		return []string{"Code: OK\nDiag: x\nPV: 2.1\nThread: " + threadOf(req) + "\n"}
	})
	if r := quiet(Config{Servers: []Server{s}, Timeout: 10 * time.Second}).CheckDigest("d"); r.Servers[0].Err == nil || !strings.Contains(r.Servers[0].Err.Error(), "Code") {
		t.Errorf("Code: OK gave %+v", r)
	}
}

func TestServerErrors(t *testing.T) {
	for _, thread := range []string{"ours", "0", "1023"} {
		s := startMulti(t, func(req []byte) []string {
			id := thread
			if id == "ours" {
				id = threadOf(req)
			}
			return []string{answer(400, id, "")}
		})
		var log []string
		c := New(Config{Servers: []Server{s}, Timeout: 10 * time.Second, Log: func(l string) { log = append(log, l) }})
		if r := c.CheckDigest("d"); r.AllOK() || r.Servers[0].Err != nil || r.Servers[0].Code != 400 {
			t.Errorf("thread %s: %+v", thread, r)
		}
		if len(log) != 1 || !strings.Contains(log[0], "400") {
			t.Errorf("thread %s: a refusal has to be logged: %q", thread, log)
		}
		if err := c.ReportContext(context.Background(), []byte("\nsome text to report\n")); err == nil || !strings.Contains(err.Error(), `400 "OK"`) {
			t.Errorf("thread %s: %v", thread, err)
		}
	}
}

// As in Python's email package, the first of two equal keys counts and case does not
// matter.
func TestResponseFields(t *testing.T) {
	r, err := parseResponse([]byte("CODE: 200\r\ndiag: a:b\r\njunk\r\nPv: 2.1\r\nThread: 5000\r\ncount: 7\r\nCount: 8\r\nwl-count: 1\r\n\r\nCount: 9\r\n"), 5000, opCheck)
	if err != nil || r != (response{200, "a:b", 7, 1}) {
		t.Errorf("%+v, %v", r, err)
	}
}

func TestDeadlineCoversNameLookup(t *testing.T) {
	defer func(f func(context.Context, string, string) ([]netip.Addr, error)) { lookupIP = f }(lookupIP)
	lookupIP = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	// More servers than one wave: all waves share the budget.
	servers := make([]Server, maxFanout*3)
	for i := range servers {
		servers[i] = Server{Host: "slow.example", Port: 1}
	}
	start := time.Now()
	r := quiet(Config{Servers: servers, Timeout: 100 * time.Millisecond}).CheckDigest("d")
	if d := time.Since(start); d > 250*time.Millisecond || r.AllOK() {
		t.Errorf("took %s, %d servers ok %v", d, len(r.Servers), r.AllOK())
	}
	for _, s := range r.Servers {
		if s.Err == nil {
			t.Fatalf("%+v", s)
		}
	}
}

func TestCancelEndsTheWait(t *testing.T) {
	asked := make(chan struct{}, 1)
	s := startMulti(t, func([]byte) []string { asked <- struct{}{}; return nil })
	c := quiet(Config{Servers: []Server{s}, Timeout: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-asked; cancel() }()
	start := time.Now()
	r := c.CheckDigestContext(ctx, "d")
	if !errors.Is(r.Servers[0].Err, context.Canceled) || time.Since(start) > 10*time.Second {
		t.Errorf("%+v after %s", r, time.Since(start))
	}
}

func TestResolve(t *testing.T) {
	defer func(f func(context.Context, string, string) ([]netip.Addr, error)) { lookupIP = f }(lookupIP)
	calls := 0
	addrs := []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")}
	lookupIP = func(context.Context, string, string) ([]netip.Addr, error) { calls++; return addrs, nil }
	c := &Client{}
	for range 2 {
		if a, err := c.resolve(context.Background(), Server{"h", 5}); err != nil || a.String() != "192.0.2.1:5" {
			t.Errorf("%v, %v", a, err)
		}
	}
	if calls != 1 {
		t.Errorf("%d lookups, want 1", calls)
	}
	for _, port := range []int{0, 65536, 65541, -1} {
		if a, err := c.resolve(context.Background(), Server{"h", port}); err == nil {
			t.Errorf("port %d: %v", port, a)
		}
	}
	addrs = nil
	if a, err := c.resolve(context.Background(), Server{"none", 5}); err == nil {
		t.Errorf("no address: %v", a)
	}
	if a, err := c.resolve(context.Background(), Server{"fe80::1%eth0", 5}); err != nil || a.Zone != "eth0" {
		t.Errorf("zone lost: %v, %v", a, err)
	}
}

// A message without text has the digest of every other one: nothing is sent.
func TestEmptyDigestIsNotSent(t *testing.T) {
	s := startMulti(t, func([]byte) []string { t.Error("a server was asked"); return nil })
	c := quiet(Config{Servers: []Server{s}, Timeout: 50 * time.Millisecond})
	for _, raw := range []string{"", "Subject: x\n\nYes\n", "Content-Type: image/png\nContent-Transfer-Encoding: base64\n\niVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAAAAAA6fptVAAAACklEQVR4nGNiAAAABgADNjd8qAAA\n"} {
		if d := Compute([]byte(raw)); d != EmptyDigest {
			t.Fatalf("%q: %s", raw, d)
		}
		if r := c.Check([]byte(raw)); !r.NoDigest || !r.AllOK() || r.Hit(-1, 0) || len(r.Servers) != 0 {
			t.Errorf("%q: %+v", raw, r)
		}
		for _, f := range []func(context.Context, []byte) error{c.ReportContext, c.WhitelistContext} {
			if err := f(context.Background(), []byte(raw)); !errors.Is(err, ErrNoDigest) {
				t.Errorf("%q: %v", raw, err)
			}
		}
	}
	if (CheckResult{}).AllOK() {
		t.Error("a result without servers is only complete when there was no digest")
	}
}

func writeHome(t *testing.T, files map[string]string) string {
	t.Helper()
	home := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(home, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func TestParseServer(t *testing.T) {
	for in, want := range map[string]Server{
		"a.example:1": {"a.example", 1}, "db_1:65535": {"db_1", 65535},
		"192.0.2.1:24441": {"192.0.2.1", 24441}, "[2001:db8::1]:24441": {"2001:db8::1", 24441},
	} {
		got, err := ParseServer(in)
		if err != nil || got != want || got.String() != in {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "a", ":1", "a:", "a:0", "a:65536", "a:-1", "a:+1", "a:x", "a:1 # note", "a b:1", "::1:24441", "a:1:2"} {
		if got, err := ParseServer(in); err == nil {
			t.Errorf("%q: %v", in, got)
		}
	}
}

func TestReadServers(t *testing.T) {
	home := writeHome(t, map[string]string{
		"good":  "# mine\n\n  a.example:1  \r\n#b:2\n[::1]:3\n",
		"none":  "# nothing yet\n\n",
		"note":  "a.example:1\nprivate.example:24441 # note\n",
		"long":  "a.example:1\n" + strings.Repeat("x", 100000) + "\nb.example:1\n",
		"plain": "a.example\n",
	})
	got, err := ReadServers(filepath.Join(home, "good"))
	if err != nil || fmt.Sprint(got) != "[a.example:1 [::1]:3]" {
		t.Errorf("%v, %v", got, err)
	}
	for _, name := range []string{"none", "absent"} {
		if got, err := ReadServers(filepath.Join(home, name)); err != nil || len(got) != 0 {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
	for name, want := range map[string]string{"note": ":2: ", "long": "token too long", "plain": ":1: ", ".": "", "good/x": "good/x"} {
		if got, err := ReadServers(filepath.Join(home, name)); err == nil || got != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}

// TestUnusableConfigSendsNothing: falling back to the public server or to anonymous
// would send the digest to the wrong place or in the wrong name.
func TestUnusableConfigSendsNothing(t *testing.T) {
	defer func(f func(context.Context, string, string) ([]netip.Addr, error)) { lookupIP = f }(lookupIP)
	lookupIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		t.Errorf("%s was looked up", host)
		return nil, errors.New("no")
	}
	s := startMulti(t, func([]byte) []string { t.Error("a server was asked"); return nil })
	line := s.String() + "\n"
	badServers := writeHome(t, map[string]string{"servers": line + "typo\n"})
	badAccounts := writeHome(t, map[string]string{"servers": line, "accounts": strings.Repeat("x", 100000)})
	for name, cfg := range map[string]Config{
		"servers":  {Home: badServers},
		"accounts": {Home: badAccounts},
		"user":     {Servers: []Server{s}, DefaultAccount: Account{Username: "a\nOp: report", Key: "k"}},
		"unicode":  {Servers: []Server{s}, DefaultAccount: Account{Username: "j\u00fcrgen", Key: "k"}},
	} {
		if c, err := Open(cfg); err == nil || c != nil {
			t.Errorf("%s: Open gave no error", name)
		}
		c := quiet(cfg)
		if r := c.CheckDigest("d"); r.AllOK() || len(r.Servers) == 0 || r.Servers[0].Err == nil {
			t.Errorf("%s: %+v", name, r)
		}
		if c.Ping() || c.ReportDigest("d") || c.WhitelistDigest("d") {
			t.Errorf("%s: an operation succeeded", name)
		}
	}
}

func TestAccountsFile(t *testing.T) {
	var mu sync.Mutex
	var user string
	s := startMulti(t, func(req []byte) []string {
		mu.Lock()
		defer mu.Unlock()
		_, rest, _ := strings.Cut(string(req), "\nUser: ")
		user, _, _ = strings.Cut(rest, "\n")
		return []string{answer(200, threadOf(req), "")}
	})
	home := writeHome(t, map[string]string{
		"servers":  s.String() + "\n",
		"accounts": fmt.Sprintf("# mine\nbad line\n%s : %d : bob : aa,SECRET\nh : 1 : eve : SECRET\nh : x : eve : a,SECRET\nh : 1 : eve : ,\n", s.Host, s.Port),
	})
	var log []string
	c, err := Open(Config{Home: home, Timeout: 5 * time.Second, Log: func(l string) { log = append(log, l) }})
	if err != nil {
		t.Fatal(err)
	}
	ok := c.Ping()
	mu.Lock()
	if !ok || user != "bob" {
		t.Errorf("signed by %q", user)
	}
	mu.Unlock()
	if len(log) != 4 || !strings.Contains(log[0], "accounts:2: skipped") {
		t.Errorf("warnings: %q", log)
	}
	if strings.Contains(strings.Join(log, ""), "SECRET") {
		t.Errorf("a key was logged: %q", log)
	}
}

func TestSaveAccountRefusesWhatItCannotLoad(t *testing.T) {
	ok, acc := Server{"h.example", 1}, Account{Username: "bob", Salt: "aa", Key: "bb"}
	with := func(f func(*Account)) Account { a := acc; f(&a); return a }
	for name, c := range map[string]struct {
		s Server
		a Account
	}{
		"IPv6":          {Server{"::1", 1}, acc},
		"space in host": {Server{"h ", 1}, acc},
		"comment":       {Server{"#h", 1}, acc},
		"colon in name": {ok, with(func(a *Account) { a.Username = "team:bob" })},
		"new line":      {ok, with(func(a *Account) { a.Username = "bob\nx" })},
		"space":         {ok, with(func(a *Account) { a.Username = " bob" })},
		"unicode":       {ok, with(func(a *Account) { a.Username = "j\u00fcrgen" })},
		"colon in key":  {ok, with(func(a *Account) { a.Key = "b:b" })},
		"comma in salt": {ok, with(func(a *Account) { a.Salt = "a,a" })},
		"no key":        {ok, Account{Username: "bob"}},
	} {
		home := writeHome(t, map[string]string{"accounts": "keep\n"})
		_, err := SaveAccount(home, []Server{ok, c.s}, c.a)
		if err == nil {
			t.Errorf("%s: saved", name)
		} else if strings.Contains(err.Error(), "b:b") {
			t.Errorf("%s: the error shows the key: %v", name, err)
		}
		if b, _ := os.ReadFile(filepath.Join(home, "accounts")); string(b) != "keep\n" { // #nosec G304 -- test directory
			t.Errorf("%s: the file was changed: %q", name, b)
		}
	}
}

func TestSaveAccountReplacesAndFollowsLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	real := writeHome(t, map[string]string{"accounts": "h : 1 : old : broken\nk : 1 : kay : a,b\n"})
	home := t.TempDir()
	link := filepath.Join(home, "accounts")
	if err := os.Symlink(filepath.Join(real, "accounts"), link); err != nil {
		t.Fatal(err)
	}
	if path, err := SaveAccount(home, []Server{{"h", 1}}, Account{Username: "bob", Salt: "aa", Key: "bb"}); err != nil || path != link {
		t.Fatalf("%q, %v", path, err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced")
	}
	b, err := os.ReadFile(filepath.Join(real, "accounts")) // #nosec G304 -- test directory
	if err != nil || string(b) != "k : 1 : kay : a,b\nh : 1 : bob : aa,bb\n" {
		t.Errorf("%q, %v", b, err)
	}
	dangling := t.TempDir()
	if err := os.Symlink(filepath.Join(dangling, "gone"), filepath.Join(dangling, "accounts")); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveAccount(dangling, []Server{{"h", 1}}, Account{Username: "bob", Key: "bb"}); err == nil {
		t.Error("a dangling link was replaced")
	}
}

// Count and Whitelist are the highest of all servers, whatever their order.
func TestHighestCounts(t *testing.T) {
	var servers []Server
	for _, n := range [][2]int{{1, 0}, {5, 7}, {3, 2}} {
		servers = append(servers, startFake(t, okResp(n[0], n[1])).addr)
	}
	if r := quiet(Config{Servers: servers, Timeout: 5 * time.Second}).CheckDigest("d"); r.Count != 5 || r.Whitelist != 7 {
		t.Errorf("%+v", r)
	}
}

// A server that moved must not be asked at its old address until the cache runs out.
func TestFailureDropsTheCachedAddress(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseServer(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	c := quiet(Config{Servers: []Server{s}})
	if c.Ping() || len(c.addrCache) != 0 {
		t.Errorf("cached: %v", c.addrCache)
	}
}

func TestEveryRequestHasItsOwnThread(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	s := startMulti(t, func(req []byte) []string {
		mu.Lock()
		defer mu.Unlock()
		seen[threadOf(req)] = true
		return []string{answer(200, threadOf(req), "")}
	})
	c := quiet(Config{Servers: []Server{s}, Timeout: 5 * time.Second})
	for range 10 {
		c.Ping()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) < 8 { // two may be equal by chance
		t.Errorf("threads of ten requests: %v", seen)
	}
}

func TestConfigErrorIsNotAMiss(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "servers"), []byte("not a server\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := New(Config{Home: home})
	if r := c.CheckDigest(EmptyDigest); r.NoDigest || r.AllOK() {
		t.Errorf("a client that cannot read its servers file reports %+v", r)
	}
}
