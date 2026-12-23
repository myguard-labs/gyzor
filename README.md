# gyzor

[![CI](https://github.com/myguard-labs/gyzor/actions/workflows/ci.yml/badge.svg)](https://github.com/myguard-labs/gyzor/actions/workflows/ci.yml)
[![Release](https://github.com/myguard-labs/gyzor/actions/workflows/release.yml/badge.svg)](https://github.com/myguard-labs/gyzor/actions/workflows/release.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/myguard-labs/gyzor.svg)](https://pkg.go.dev/github.com/myguard-labs/gyzor)

gyzor is a [Pyzor](https://github.com/SpamExperts/pyzor) client in Go. Pyzor boils a
mail down to a SHA-1 digest and asks a public server how many people reported that
digest as spam.

The original client is a Python program, so a mail filter starts an interpreter for
every message. gyzor is a single binary, or a Go library you call from your own
program. It uses only the standard library, reads the message from memory and never
writes it to disk.

The digest is the part that has to be exact. One byte off and you are asking about a
message nobody has ever seen, and the server will tell you so with a friendly zero.
gyzor produces the same digests as Pyzor 1.1.2, and [CI checks that](#is-the-digest-right).

## Quick start

```sh
gyzor check < message.eml && echo spam    # exits 0 if listed, 1 if not
```

```go
import "github.com/myguard-labs/gyzor/pyzor"

c := pyzor.New(pyzor.Config{Home: "/var/lib/pyzor"}) // reads servers and accounts, like pyzor
res := c.Check(msg)                                   // res.Count, res.Whitelist
spam := res.Hit(0, 0)                                 // the verdict pyzor itself would give
_ = c.Report(msg)
_ = c.Whitelist(msg)
```

`pyzor.Open` does the same as `New`, but returns an error if it cannot use a
configuration file. After `New`, every operation fails instead. `CheckContext`,
`ReportContext`, `WhitelistContext` and `PingContext` can be cancelled; the last three
also return what went wrong.

## Install

[Releases](https://github.com/myguard-labs/gyzor/releases) have binaries for Linux,
FreeBSD and OpenBSD, on amd64 and arm64. A script in the gozer repository fetches the
latest one and installs it only if it matches the release's `checksums.txt`. Tell it
the OS, the architecture, where to put the binary, and `gyzor`:

```sh
curl -fsSLO https://raw.githubusercontent.com/myguard-labs/gozer/main/download.sh
sh download.sh linux amd64 /usr/local/bin gyzor
```

No curl? Download the script with `fetch` on FreeBSD or `ftp` on OpenBSD. The script
itself uses whichever it finds.

The Linux and FreeBSD binaries are static. OpenBSD wants system calls to go through
its libc, so those link to libc and libpthread from the base system.

Or build it: `go build ./cmd/gyzor`.

## Commands

```sh
gyzor check   < message.eml    # exits 0 if listed as spam, 1 if not
gyzor report  < message.eml    # report as spam
gyzor revoke  < message.eml    # whitelist, for a message that is not spam
gyzor digest  < message.eml    # print the digest
gyzor ping                     # does the server answer?
gyzor genkey                   # print a new "salt,key"
gyzor register --user NAME     # save an account to the accounts file
gyzor serve                    # HTTP server
```

A message without any text, such as one with only a picture, is not looked up or
reported: `check` exits with 1 and the others fail. All such messages have the same
digest, so its count says nothing about yours.

### Options

Every option is a flag or an environment variable. The flag wins, then the
environment, then the files in the home directory.

| Flag | Variable | Meaning |
| --- | --- | --- |
| `--homedir` | `GYZOR_HOMEDIR` | Directory with the `servers` and `accounts` files. Default `~/.pyzor`; `PYZOR_HOME` works too. |
| `--servers` | `GYZOR_SERVERS` | Comma-separated `host:port` list. Replaces the `servers` file. |
| `--timeout` | `GYZOR_TIMEOUT` | Time for one operation, DNS and all servers together. Default `5s`. |
| `--r-count`, `--wl-count` | `GYZOR_R_COUNT`, `GYZOR_WL_COUNT` | A message is listed if its report count is above the first and its whitelist count is not above the second. Both default to 0. |
| `--user`, `--key`, `--salt` | `GYZOR_USER`, `GYZOR_KEY`, `GYZOR_SALT` | Account to sign requests with, see [Accounts](#accounts). |
| `--verbose` | `GYZOR_VERBOSE` | Log what each server says. Errors are always logged. |
| `--listen` | `GYZOR_LISTEN` | `serve`: address, default `127.0.0.1:8078`. |
| `--unix` | `GYZOR_UNIX` | `serve`: Unix socket. |
| `--token` | `GYZOR_TOKEN` | `serve`: shared secret. Required for any TCP address other than loopback. |
| `--max-concurrent` | `GYZOR_MAX_CONCURRENT` | `serve`: requests handled at once. Default the number of CPUs. |
| `--log-stdout` | `GYZOR_LOG_STDOUT` | `serve`: send informational lines to stdout. Errors and warnings stay on stderr. |

Without `--servers`, gyzor uses the `servers` file, and without that file the public
server. An existing `~/.pyzor` or `/var/lib/pyzor` works as it is.

A `--servers` value gyzor cannot read is an error. So is a `servers` or `accounts`
file that exists but cannot be read, or a line in `servers` that is not `host:port`.
It does not quietly send your digests somewhere else. A bad line in `accounts` is
skipped with a warning, as Pyzor does.

### Accounts

The public server accepts anonymous requests, so most people can skip this. If a
server operator wants to know who you are, there are three ways to say so. The first
one found is used:

1. `--user` with `--key`, or `GYZOR_USER` with `GYZOR_KEY`. This account is used for
   every server. The key may be the combined `salt,key`. The salt is only stored,
   never sent. `GYZOR_KEY` is ignored if `--user` names someone other than
   `GYZOR_USER`.
2. The `accounts` file in the home directory, with lines like
   `host : port : username : salt,key`. `gyzor register` writes it for you, readable
   only by you.
3. Anonymous.

Make a key and save it in one go:

```sh
gyzor --servers public.pyzor.org:24441 --user alice register
# register: saved account "alice" for 1 server(s) to /home/you/.pyzor/accounts
# register: environment variables for this identity (use instead of the file):
# GYZOR_USER=alice
# GYZOR_SALT=edb6...
# GYZOR_KEY=e0f5...
# register: give this username and key to the pyzord administrator: ...
```

The last line matters: until the operator has your name and key, the account does
nothing.

If the operator already sent you a key, add `--key <salt>,<key>`. Registering a server
again replaces its line. The file separates fields with `:`, so give a server with an
IPv6 address by name. To get environment variables only, add
`| grep '^GYZOR_' > gyzor.env`.

`gyzor genkey` prints a key and saves nothing. The key is random unless you set
`GYZOR_PASSPHRASE`, and it is computed the way `pyzor genkey` does it.

## HTTP server

```sh
gyzor serve --token s3cret &

curl -s --data-binary @message.eml -H 'X-GYZOR-Token: s3cret' http://127.0.0.1:8078/check
# {"action":"accept","hit":false,"count":0,"whitelist":0,"servers":[...]}
```

Use `--data-binary`. Plain `-d` strips the newlines, and then you get the digest of a
different message.

| Request | Answer |
| --- | --- |
| `POST /check` | `action` is `reject` (listed), `accept` (not listed) or `unknown`. `servers` has the answer of each server. |
| `POST /report` | `{"reported":true}` |
| `POST /revoke` | `{"revoked":true}` |
| `GET /metrics` | Prometheus metrics, no token |
| `GET /healthz` | health check, no token |

| Status | Meaning |
| --- | --- |
| `401` | wrong or missing token |
| `403` | the request has an `Origin` header, so it comes from a web page |
| `413` | message over 16 MiB |
| `422` | nothing to report: the message has no text |
| `502` | a server failed; a check then says `unknown`, not `accept` |
| `503` | too many requests at once |

The token goes in `X-GYZOR-Token` or `Authorization: Bearer`. On loopback or a Unix
socket you can do without one. On any other address gyzor refuses to start, because anyone who can reach
`/report` can report your newsletter as spam.

`/report` and `/revoke` are always logged, `/check` only with `--verbose`.

To look a message up in DCC and Razor as well, use
[gozer](https://github.com/myguard-labs/gozer) instead of three separate servers.

## Is the digest right?

The `pyzor` package is a port of Pyzor's `digest.py`, and of the parts of Python that
decide what `digest.py` gets to see: the `email` and `html.parser` modules and the
character sets. Spam is often broken on purpose, so broken mail has to be misread in
exactly the same way.

- **Digests.** A test compares 272 mails with Pyzor 1.1.2: MIME structure, transfer
  encodings, HTML, character sets and many kinds of damage. CI generates the
  reference again on every run and fails if it differs.
- **Protocol.** CI runs gyzor against a real `pyzord`: ping, check, report and
  whitelist, with an account, without one, and with a wrong key.

Pyzor's digest depends on the Python underneath it. gyzor follows **CPython 3.14.11**.
Other versions read some broken mails differently: up to 3.12, for example, base64
stops at padding in the middle of the text. Two Pyzor clients on different Python
versions can disagree about such a mail, and then so can gyzor and yours.

One deliberate difference: parts nested more than 100 deep are read as text, where
Python gives up on the mail.

With several servers the verdict follows Pyzor too. It is a hit if every server
answers, at least one report count is above the threshold and no whitelist count is.
Counts are never added up. An answer that is incomplete or belongs to another request
is not trusted.

## Tests

```sh
go test ./...

# generate the reference again and test against a real pyzord (Python 3.14.11)
pip install --no-deps pyzor==1.1.2
python3 pyzor/testdata/gen_expected.py
python3 pyzor/testdata/pyzor_ref.py record
GYZOR_TEST_PYTHON=python3 go test -run TestLivePyzord -v ./pyzor

# fuzz until you stop it
go test -fuzz=FuzzCompute ./pyzor
```

## The family

| Repository | What it is |
| --- | --- |
| [gdcc](https://github.com/myguard-labs/gdcc) | DCC client, library and command |
| [gazor](https://github.com/myguard-labs/gazor) | Razor client, library and command |
| [gyzor](https://github.com/myguard-labs/gyzor) | Pyzor client, library and command |
| [gozer](https://github.com/myguard-labs/gozer) | HTTP server with all three built in |
| [rspamd-dcc-razor-pyzor](https://github.com/myguard-labs/rspamd-dcc-razor-pyzor) | Docker image, and plugins for rspamd, SpamAssassin and Dovecot |

The article [Rspamd DCC, Razor and Pyzor in one Go backend](https://deb.myguard.nl/articles/rspamd-dcc-razor-pyzor/)
shows how they fit together.

## License

GPLv3, see [LICENSE](LICENSE). gyzor is a port of Pyzor, which is GPL software itself.
