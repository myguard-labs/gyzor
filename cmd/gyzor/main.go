// Command gyzor is a Go reimplementation of the pyzor client (check / report /
// revoke). The core lives in package pyzor, which the gozer backend links
// in-process behind one HTTP endpoint for rspamd; this command is the standalone
// CLI front-end.
//
// CLI usage (message on stdin, never touches disk):
//
//	gyzor check   < message.eml   # exit 0 = listed (spam), 1 = not listed
//	gyzor report  < message.eml   # report as spam
//	gyzor revoke  < message.eml   # whitelist (revoke a report)
//	gyzor digest  < message.eml   # print the SHA1 digest (debug)
//	gyzor ping                    # check server reachability
//	gyzor genkey                  # print a fresh "salt,key" (give key to admin)
//	gyzor register --user NAME    # save credentials to the homedir accounts file
//	gyzor serve                   # HTTP sidecar: /check /report /revoke /metrics /healthz
//
// Every option is settable by flag OR environment variable (flag > env >
// homedir files > default): --homedir/GYZOR_HOMEDIR,
// --servers/GYZOR_SERVERS, --timeout/GYZOR_TIMEOUT, --r-count/GYZOR_R_COUNT,
// --wl-count/GYZOR_WL_COUNT, --verbose/GYZOR_VERBOSE, the serve-mode
// --listen/GYZOR_LISTEN, --unix/GYZOR_UNIX, --token/GYZOR_TOKEN, and the
// account identity --user/GYZOR_USER, --key/GYZOR_KEY, --salt/GYZOR_SALT
// (--key may be the combined "salt,key" field; an explicit identity applies to
// every server, overriding the homedir accounts file; GYZOR_KEY is not used for
// a --user other than GYZOR_USER). genkey reads an optional
// passphrase from GYZOR_PASSPHRASE (empty -> random key).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/myguard-labs/gyzor/pyzor"
)

var version = "dev"

const repoURL = "https://github.com/myguard-labs/gyzor"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

const ops = "check|report|revoke|digest|ping|genkey|register|serve"

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gyzor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	// Every option is settable by flag and by env (flag > env > default).
	env := envReader{stderr}
	homedir := fs.String("homedir", envStr("GYZOR_HOMEDIR", defaultHome()), "pyzor home dir (servers/accounts files)")
	serversArg := fs.String("servers", os.Getenv("GYZOR_SERVERS"), "comma-separated host:port list (overrides homedir/servers)")
	timeout := fs.Duration("timeout", env.dur("GYZOR_TIMEOUT", 5*time.Second), "total network budget of one operation, all servers together")
	rCount := fs.Int("r-count", env.count("GYZOR_R_COUNT", 0), "check: report count strictly above this counts as a hit")
	wlCount := fs.Int("wl-count", env.count("GYZOR_WL_COUNT", 0), "check: whitelist count strictly above this clears a hit")
	verbose := fs.Bool("verbose", env.on("GYZOR_VERBOSE"), "log per-server detail (errors are logged regardless)")
	user := fs.String("user", "", "account username, default GYZOR_USER (with --key, signs every request; overrides the accounts file)")
	key := fs.String("key", "", "account key hex, or the combined \"salt,key\" field, default GYZOR_KEY; requires --user")
	salt := fs.String("salt", "", "account salt hex, default GYZOR_SALT (cosmetic; stored in the accounts file, not used to sign)")
	listen := fs.String("listen", envStr("GYZOR_LISTEN", "127.0.0.1:8078"), "serve: HTTP listen address host:port — serves /check,/report,/revoke,/metrics,/healthz (default loopback 127.0.0.1:8078; '' disables TCP)")
	unixSock := fs.String("unix", os.Getenv("GYZOR_UNIX"), "serve: also serve the HTTP API on this Unix socket path (optional)")
	token := fs.String("token", "", "serve: shared-secret token, default GYZOR_TOKEN; required to bind a non-loopback address")
	maxConc := fs.Int("max-concurrent", env.count("GYZOR_MAX_CONCURRENT", runtime.NumCPU()), "serve: max in-flight requests, default = CPU count (over the limit -> 503)")
	logStdout := fs.Bool("log-stdout", env.on("GYZOR_LOG_STDOUT"), "serve: send info/access logs to stdout; errors stay on stderr")
	showVer := fs.Bool("version", false, "print version and exit")

	if err := fs.Parse(args); err != nil {
		return parseExit(err)
	}
	rest := fs.Args()
	op := ""
	if len(rest) > 0 {
		op = rest[0]
		// Allow flags after the subcommand too (gyzor serve --listen ...), not just
		// before it — Go's flag package otherwise stops at the first positional.
		if err := fs.Parse(rest[1:]); err != nil {
			return parseExit(err)
		}
	}
	if *showVer {
		fmt.Fprintln(stdout, "gyzor", version)
		return 0
	}
	if op == "" {
		fmt.Fprintln(stderr, "usage: gyzor [flags] "+ops)
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument %q after %s\n", fs.Arg(0), op)
		return 2
	}
	if *rCount < 0 || *wlCount < 0 {
		fmt.Fprintln(stderr, "--r-count and --wl-count cannot be negative")
		return 2
	}

	// The commands that need no server and no identity.
	switch op {
	case "genkey":
		return runGenkey(stdout, stderr)
	case "digest":
		raw, err := readStdin(stdin, stderr)
		if err != nil {
			return 2
		}
		if _, err := fmt.Fprintln(stdout, pyzor.Compute(raw)); err != nil {
			fmt.Fprintln(stderr, "digest:", err)
			return 1
		}
		return 0
	case "check", "report", "revoke", "ping", "register", "serve":
	default:
		fmt.Fprintf(stderr, "unknown op %q\n", op)
		return 2
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	// Secrets are not flag defaults: the usage text prints those, and it ends up in
	// logs.
	if !set["token"] {
		*token = os.Getenv("GYZOR_TOKEN")
	}
	envUser := os.Getenv("GYZOR_USER")
	if !set["user"] {
		*user = envUser
	}
	// The key and salt in the environment go with the user there, if it names one.
	envIdentity := envUser == "" || envUser == *user
	if !set["key"] && envIdentity {
		*key = os.Getenv("GYZOR_KEY")
		if !set["salt"] {
			*salt = os.Getenv("GYZOR_SALT")
		}
	}
	// A key given as the combined "salt,key" accounts-file field is split so either
	// form works. A salt given separately wins.
	if s, k, ok := strings.Cut(*key, ","); ok {
		*key = k
		if *salt == "" {
			*salt = s
		}
	}
	if *salt == "" && !set["salt"] && envIdentity {
		*salt = os.Getenv("GYZOR_SALT")
	}

	servers, err := chosenServers(*serversArg, set["servers"], *homedir)
	if err != nil {
		fmt.Fprintln(stderr, op+":", err)
		return 2
	}
	if op == "register" {
		return runRegister(*homedir, servers, *user, *key, *salt, stdout, stderr)
	}
	acc, err := buildAccount(*user, *key, *salt)
	if err != nil {
		fmt.Fprintln(stderr, op+":", err)
		return 2
	}
	cli, err := pyzor.Open(pyzor.Config{
		Home: *homedir, Servers: servers, DefaultAccount: acc, Timeout: *timeout, Verbose: *verbose,
		Log: func(s string) { fmt.Fprintln(stderr, s) },
	})
	if err != nil {
		fmt.Fprintln(stderr, op+":", err)
		return 2
	}

	switch op {
	case "serve":
		return runServe(cli, serveConfig{listen: *listen, unix: *unixSock, token: *token, maxConc: *maxConc, rCount: *rCount, wlCount: *wlCount, logStdout: *logStdout, verbose: *verbose}, stdout, stderr)
	case "ping":
		if cli.Ping() {
			fmt.Fprintln(stdout, "ok")
			return 0
		}
		fmt.Fprintln(stderr, "ping failed")
		return 1
	}
	raw, err := readStdin(stdin, stderr)
	if err != nil {
		return 2
	}
	return doMessageOp(cli, op, raw, *rCount, *wlCount, stdout, stderr)
}

// parseExit is the exit code after a flag error; asking for help is not one.
func parseExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return 2
}

func doMessageOp(cli *pyzor.Client, op string, raw []byte, rCount, wlCount int, stdout, stderr io.Writer) int {
	switch op {
	case "check":
		res := cli.Check(raw)
		if res.NoDigest {
			fmt.Fprintln(stderr, "check: the message has no text to make a digest of, so no server was asked")
			return 1
		}
		for _, s := range res.Servers {
			// Mirror pyzor's per-server output: "host:port\t(code, 'diag')\tcount\twl".
			if s.Err != nil {
				fmt.Fprintf(stdout, "%s\t(%d, %s)\n", s.Server, 0, quote(s.Err.Error()))
				continue
			}
			if s.Code != 200 {
				fmt.Fprintf(stdout, "%s\t(%d, %s)\n", s.Server, s.Code, quote(s.Diag))
				continue
			}
			fmt.Fprintf(stdout, "%s\t(%d, %s)\t%d\t%d\n", s.Server, s.Code, quote(s.Diag), s.Count, s.WLCount)
		}
		// pyzor decides a hit per-server (never sums counts across servers).
		if res.Hit(rCount, wlCount) {
			return 0 // hit
		}
		return 1
	case "report":
		if cli.Report(raw) {
			return 0
		}
		fmt.Fprintln(stderr, "report failed")
		return 1
	case "revoke":
		if cli.Whitelist(raw) {
			return 0
		}
		fmt.Fprintln(stderr, "revoke failed")
		return 1
	}
	return 2
}

// quote shows server text in the single quotes of pyzor's output, with control
// characters escaped: the text comes from the network and must not reach a terminal
// as is.
func quote(s string) string {
	q := strconv.Quote(s)
	q = strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`)
	return "'" + strings.ReplaceAll(q, "'", `\'`) + "'"
}

// buildAccount turns the identity flags into the account that signs requests.
// An explicit identity needs BOTH a username and a key; supplying only one is a
// usage error rather than a silent fallback to anonymous (which would send
// requests unsigned to a server that expects authentication).
func buildAccount(user, key, salt string) (pyzor.Account, error) {
	switch {
	case user == "" && key == "":
		return pyzor.Account{}, nil // no identity -> anonymous / homedir accounts file
	case user == "":
		return pyzor.Account{}, fmt.Errorf("--key/GYZOR_KEY requires --user/GYZOR_USER")
	case key == "":
		return pyzor.Account{}, fmt.Errorf("--user/GYZOR_USER requires --key/GYZOR_KEY (or run: gyzor register)")
	}
	return pyzor.Account{Username: user, Salt: salt, Key: key}, nil
}

// chosenServers are the servers of --servers or GYZOR_SERVERS, else those of the
// homedir, else the public server.
func chosenServers(arg string, explicit bool, homedir string) ([]pyzor.Server, error) {
	if explicit || arg != "" {
		return parseServersArg(arg)
	}
	var servers []pyzor.Server
	if homedir != "" { // not ./servers
		var err error
		if servers, err = pyzor.ReadServers(filepath.Join(homedir, "servers")); err != nil {
			return nil, err
		}
	}
	if len(servers) == 0 {
		servers = []pyzor.Server{pyzor.DefaultServer}
	}
	return servers, nil
}

// parseServersArg parses the --servers override. An explicit but invalid value
// is a usage error rather than a silent fallback to the homedir/default server:
// contacting a different destination than the one the operator named could leak
// the message or report to an unintended server.
func parseServersArg(arg string) ([]pyzor.Server, error) {
	var out []pyzor.Server
	for _, part := range strings.Split(arg, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		s, err := pyzor.ParseServer(part)
		if err != nil {
			return nil, fmt.Errorf("invalid --servers: %w", err)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--servers is empty")
	}
	return out, nil
}

func defaultHome() string {
	if h := os.Getenv("PYZOR_HOME"); h != "" {
		return h
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, ".pyzor")
	}
	return ".pyzor"
}

// envReader reads typed environment variables and warns about a value it cannot
// use, because the default that replaces it may not be what the operator meant.
type envReader struct{ warn io.Writer }

func (e envReader) bad(key, want string) {
	fmt.Fprintf(e.warn, "gyzor: ignoring %s: want %s\n", key, want)
}

func (e envReader) count(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 32)
	if err != nil || n < 0 {
		e.bad(key, "a whole number from 0")
		return def
	}
	return int(n)
}

func (e envReader) dur(key string, def time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		e.bad(key, "a duration with a unit, such as 5s")
		return def
	}
	return d
}

func (e envReader) on(key string) bool {
	switch strings.ToLower(os.Getenv(key)) {
	case "1", "true", "yes", "on":
		return true
	case "", "0", "false", "no", "off":
		return false
	}
	e.bad(key, "true or false")
	return false
}

func envStr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func readStdin(stdin io.Reader, stderr io.Writer) ([]byte, error) {
	raw, err := readCapped(stdin, maxBody)
	if err != nil {
		fmt.Fprintln(stderr, "read stdin:", err)
	}
	return raw, err
}

// errTooLarge is returned by readCapped when input exceeds the cap, so the
// caller can reject it (413 / usage error) instead of processing a truncated
// prefix.
var errTooLarge = errors.New("message exceeds the maximum size")

// readCapped reads up to max bytes and returns errTooLarge if there is more (it
// reads max+1 so an exactly-max message is accepted, an over-cap one rejected).
func readCapped(r io.Reader, max int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, errTooLarge
	}
	return b, nil
}
