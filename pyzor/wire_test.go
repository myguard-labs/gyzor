package pyzor

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// wire.json holds requests of the real client and the answers of the real server,
// written by testdata/pyzor_ref.py.
func TestWireMatchesPyzor(t *testing.T) {
	data, err := os.ReadFile("testdata/wire.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Name, Op, Digest, User, Key string
		Time                        int64
		Thread                      int
		Request, Answer, Diag       string
		Code, Count                 int
		WLCount                     int `json:"wl_count"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.Op] = true
		acc := Anonymous
		if r.User != "" {
			acc = Account{Username: r.User, Key: r.Key}
		}
		if got := string(newRequest(r.Op, r.Digest).serialize(acc, r.Time, r.Thread)); got != r.Request {
			t.Errorf("%s: request\n%q\nwant\n%q", r.Name, got, r.Request)
		}
		got, err := parseResponse([]byte(r.Answer), r.Thread, r.Op)
		if want := (response{r.Code, r.Diag, r.Count, r.WLCount}); err != nil || got != want {
			t.Errorf("%s: answer %+v, %v, want %+v", r.Name, got, err, want)
		}
	}
	for _, op := range []string{opPing, opCheck, opReport, opWhitelist} {
		if !seen[op] {
			t.Errorf("wire.json has no %s", op)
		}
	}
}

// TestLivePyzord talks to the real server and shares a report with the real client.
// GYZOR_TEST_PYTHON names a Python that has pyzor 1.1.2; CI always sets it.
func TestLivePyzord(t *testing.T) {
	python := os.Getenv("GYZOR_TEST_PYTHON")
	if python == "" {
		t.Skip("GYZOR_TEST_PYTHON is not set")
	}
	const ref = "testdata/pyzor_ref.py"
	cmd := exec.Command(python, ref, "serve") // #nosec G204 -- test setting
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	client := func(user, key string) *Client {
		return New(Config{
			Servers:        []Server{{Host: "127.0.0.1", Port: port}},
			DefaultAccount: Account{Username: user, Key: key},
			Timeout:        10 * time.Second,
			Log:            func(string) {},
		})
	}
	const key = "8c1f0e2b9d3a4756e0b1c2d3e4f5a6b7c8d9e0f1" // KEY in pyzor_ref.py
	anon, bob, wrong := client("", ""), client("bob", key), client("bob", "00"+key[2:])
	counts := func(c *Client, raw []byte, count, wl int) {
		t.Helper()
		if r := c.Check(raw); !r.AllOK() || r.Count != count || r.Whitelist != wl {
			t.Errorf("%+v, want count %d and whitelist %d", r, count, wl)
		}
	}

	for name, c := range map[string]*Client{"anonymous": anon, "bob": bob} {
		if !c.Ping() {
			t.Errorf("%s: ping failed", name)
		}
	}
	file := filepath.Join("testdata", "corpus", "multipart_alt.eml")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	counts(anon, raw, 0, 0)
	if out, err := exec.Command(python, ref, "report", "127.0.0.1", strconv.Itoa(port), file).CombinedOutput(); err != nil { // #nosec G204 -- test setting
		t.Fatalf("report with the real client: %v\n%s", err, out)
	}
	counts(anon, raw, 1, 0)
	if !anon.Report(raw) || !bob.Report(raw) {
		t.Error("report failed")
	}
	counts(bob, raw, 3, 0)
	if anon.Whitelist(raw) {
		t.Error("anonymous was allowed to whitelist")
	}
	if wrong.Report(raw) || wrong.Whitelist(raw) {
		t.Error("the wrong key was accepted")
	}
	if !bob.Whitelist(raw) {
		t.Error("whitelist failed")
	}
	counts(anon, raw, 3, 1)
}
