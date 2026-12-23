package pyzor

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestCostStaysLinear: mails made to be expensive must cost no more than some times
// their size. Before there was a limit, 3 MB of the first two needed over 2 GB of
// memory or a minute of time.
func TestCostStaysLinear(t *testing.T) {
	const size = 2 << 20
	var parts strings.Builder
	for i := 0; parts.Len() < size/2; i++ {
		fmt.Fprintf(&parts, "Content-Type: multipart/x; boundary=b%d\n\n--b%d\n", i, i)
	}
	fill := func(s string) string { return strings.Repeat(s, size/len(s)) }
	for name, mail := range map[string]string{
		"nested multipart": parts.String() + fill("padding text\n")[:size/2],
		"nested messages":  fill("Content-Type:message/rfc822\n\n"),
		"new lines":        "\n" + fill("\n"),
		"header lines":     fill("a:\n"),
		"parameters":       "Content-Type: text/plain" + fill(";charset*1=x"),
		"quotes":           "Content-Type: text/plain" + fill(`;"`),
		"boundaries":       "Content-Type: multipart/x; boundary=b\n\n" + fill("--b\n\n"),
		"tags":             "Content-Type: text/html\n\n" + fill("<a "),
		"attributes":       "Content-Type: text/html\n\n<a" + fill(` b="`),
		"comments":         "Content-Type: text/html\n\n" + fill("<!--"),
		"cdata":            "Content-Type: text/html\n\n" + fill("<![CDATA["),
		"entities":         "Content-Type: text/html\n\n" + fill("&amp"),
		"raw element":      "Content-Type: text/html\n\n<title>" + fill("</titl"),
		"at signs":         "\n" + fill("a@"),
		"colons":           "\n" + fill("a:"),
		"escapes":          "Content-Type: text/plain; charset=iso-2022-jp\n\n" + fill("\x1b("),
		"hangul":           "Content-Type: text/plain; charset=euc-kr\n\n" + fill("\xa4\xd4"),
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		Compute([]byte(mail))
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 200 || took > 10*time.Second {
			t.Errorf("%s: %s and %d MB for a mail of %d MB", name, took, mb, len(mail)>>20)
		} else {
			t.Logf("%s: %s, %d MB", name, took, mb)
		}
	}
}

// TestNestingLimit: what is deeper than maxNesting is text.
func TestNestingLimit(t *testing.T) {
	mail := func(levels int) []byte {
		return []byte(strings.Repeat("Content-Type: message/rfc822\n\n", levels) + "Content-Type: text/html\n\n<b>words in it all</b>\n")
	}
	if got, want := Compute(mail(maxNesting-1)), Compute(mail(0)); got != want {
		t.Errorf("%d levels: %s, want %s", maxNesting-1, got, want)
	}
	if Compute(mail(maxNesting+1)) == Compute(mail(0)) {
		t.Errorf("%d levels were read", maxNesting+1)
	}
}
