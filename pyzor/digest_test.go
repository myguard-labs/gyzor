package pyzor

import (
	"crypto/sha1" // #nosec G505 -- the protocol's own hash
	"encoding/hex"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// testMails returns the mails of testdata/corpus and testdata/mails.txt by name.
func testMails(t testing.TB) map[string][]byte {
	t.Helper()
	mails := map[string][]byte{}
	files, err := filepath.Glob("testdata/corpus/*.eml")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if mails[filepath.Base(f)], err = os.ReadFile(f); err != nil { // #nosec G304 -- test data
			t.Fatal(err)
		}
	}
	text, err := os.ReadFile("testdata/mails.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
		name, escaped, _ := strings.Cut(line, "\t")
		raw, err := strconv.Unquote(`"` + escaped + `"`)
		if err != nil {
			t.Fatalf("mails.txt: %s: %v", name, err)
		}
		mails[name] = []byte(raw)
	}
	return mails
}

// TestParityAgainstPyzor is the make-or-break gate: gyzor must produce the digest that
// pyzor would send to the server. expected.tsv comes from the real pyzor, see
// testdata/gen_expected.py.
func TestParityAgainstPyzor(t *testing.T) {
	mails := testMails(t)
	expected, err := os.ReadFile("testdata/expected.tsv")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(expected)), "\n") {
		name, want, _ := strings.Cut(line, "\t")
		raw, ok := mails[name]
		if !ok || seen[name] {
			t.Fatalf("expected.tsv: unknown or repeated mail %q", name)
		}
		seen[name] = true
		if got := Compute(raw); got != want {
			t.Errorf("%s: digest %s, want %s", name, got, want)
		}
	}
	if len(seen) != len(mails) {
		t.Fatalf("expected.tsv has %d of the %d mails", len(seen), len(mails))
	}
}

func TestNormalizeOptimizedMatchesReference(t *testing.T) {
	long := regexp.MustCompile(`[^` + wsClass + `]{10,}`)
	ws := regexp.MustCompile(`[` + wsClass + `]`)
	reference := func(s string) string {
		s = strings.ReplaceAll(s, "\x00", "")
		s = long.ReplaceAllString(s, "")
		s = emailPtrn.ReplaceAllString(s, "")
		s = urlPtrn.ReplaceAllString(s, "")
		s = ws.ReplaceAllString(s, "")
		return strings.TrimFunc(s, isPySpace)
	}
	alphabet := []rune("abcXYZ09@:/._-\x00 \t\r\n\u0085\u00a0\u2028")
	rng := rand.New(rand.NewSource(1)) // #nosec G404 -- deterministic test data
	for i := 0; i < 10000; i++ {
		n := rng.Intn(128)
		runes := make([]rune, n)
		for j := range runes {
			runes[j] = alphabet[rng.Intn(len(alphabet))]
		}
		in := string(runes)
		if got, want := normalize(in), reference(in); got != want {
			t.Fatalf("normalize mismatch for %q\ngot  %q\nwant %q", in, got, want)
		}
	}
}

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"hello world":                     "helloworld",
		"a b c":                           "abc", // whitespace removed; caller drops len<8
		"visit http://spam.example here":  "visithere",
		"mail me at joe@spam.example now": "mailmeatnow",
		"longtokenABCDEFGHIJ short":       "short",
	}
	for in, want := range cases {
		if got := normalize(in); got != want {
			t.Errorf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestAtomicLimit pins both sides of the four-line limit: up to it the digest covers
// all lines, above it only those at 20% and 60%.
func TestAtomicLimit(t *testing.T) {
	line := func(i int) string { return "line number " + string(rune('a'+i)) }
	sum := func(idx ...int) string {
		h := sha1.New() // #nosec G401 -- the protocol's own hash
		for _, i := range idx {
			h.Write([]byte(strings.ReplaceAll(line(i), " ", "")))
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	msg := "Subject: hi\n\n"
	for i := 0; i < 4; i++ {
		msg += line(i) + "\n"
	}
	if got := Compute([]byte(msg)); got != sum(0, 1, 2, 3) {
		t.Errorf("four lines: %s", got)
	}
	msg += line(4) + "\n"
	if got := Compute([]byte(msg)); got != sum(1, 2, 3, 3, 4) {
		t.Errorf("five lines: %s", got)
	}
}
