# dns-blocker

A DNS server in Go that answers ad and tracker queries with `0.0.0.0` and forwards
everything else upstream. Point a device's DNS at it and ads stop loading — no client
software, no browser extension, and it covers phones, TVs, and anything else that can't
run an ad blocker.

~360 lines of Go, one binary, one YAML file.

## Why I built it

I was running Pi-hole in Docker and realised I couldn't explain what it actually did.
"It blocks ads at the DNS level" is a description, not an understanding. So I wrote the
smallest thing that does the same job, to find out what's underneath: how a resolver
decides an answer is a block, what a blocklist file really is, why port 53 fights with
`systemd-resolved`, and what happens to a query it doesn't have an opinion about.

It can serve one machine or a home network.

## How it works

```
                    ┌──────────────────────────────┐
   client query     │          dns-blocker         │
   example.com  ──► │                              │
                    │  1. exact match on blocklist │
                    │  2. walk parent domains      │──► blocked?  ──► 0.0.0.0 / ::
                    │     (a.b.tracker.com →       │                  or NXDOMAIN
                    │      b.tracker.com →         │
                    │      tracker.com)            │
                    │  3. whitelist wins over both │
                    └──────────────┬───────────────┘
                                   │ not blocked
                                   ▼
                        upstream: 1.1.1.1, then 8.8.8.8
```

**Blocklists.** Downloads hosts-file or plain-domain-list format (default:
StevenBlack/hosts, ~150k domains), caches them on disk keyed by a SHA-1 of the URL, and
reuses the cache on restart so a boot without network still blocks.

**Parent-domain matching.** A blocklist entry for `tracker.com` also blocks
`metrics.eu.tracker.com`. Matching walks up the label chain rather than requiring the
blocklist to enumerate every subdomain.

**Whitelist.** Checked first, so a single entry can rescue a domain whose parent is
blocked — the usual fix when a blocklist breaks a login flow.

**Both transports.** UDP and TCP listeners run concurrently on the same mux; the process
exits if either one dies. TCP matters for responses that don't fit in a UDP datagram.

**Block modes.** `null` returns `0.0.0.0`/`::` — the client sees an unreachable host and
fails fast. `nxdomain` claims the domain doesn't exist, which is cleaner in theory but
makes some apps retry forever.

## Run it

```bash
go build -o dns-blocker .
./dns-blocker -config config.yaml
```

Test against it without changing any system settings — set `listen: ":5300"` in
`config.yaml` first so no privileged port is needed:

```bash
dig @127.0.0.1 -p 5300 doubleclick.net   # blocked   → 0.0.0.0
dig @127.0.0.1 -p 5300 github.com        # forwarded → real answer
```

`-refresh` forces a re-download of every blocklist instead of using the cache.

## Test

```bash
go test -race ./...
```

The tests cover list parsing, parent-domain and whitelist matching, and a real server on loopback
over UDP and TCP: blocked and forwarded answers, a dead first upstream, and all upstreams down.

## Configuration

`config.yaml`, all fields documented inline:

| Key | What it does |
|---|---|
| `listen` | Address:port for the DNS listeners. `:53` for real use. |
| `upstreams` | Resolvers to forward non-blocked queries to, tried in order. |
| `blocklist_urls` | Lists to download. Hosts-file or plain-domain format. |
| `blocklist_files` | Extra local lists, layered on top. |
| `whitelist` | Never blocked, even if a parent domain matches. |
| `cache_dir` | Where downloaded lists are cached between runs. |
| `block_mode` | `null` (0.0.0.0) or `nxdomain`. |

## Installing it as the system resolver

Binding `:53` on a systemd machine means evicting `systemd-resolved`'s stub listener
first. `setup-system.sh` does the whole sequence:

```bash
sudo bash setup-system.sh     # disable stub listener, point resolv.conf at
                              # 127.0.0.1, install + enable the systemd unit
sudo bash rollback-system.sh  # put everything back
```

The unit runs unprivileged with `AmbientCapabilities=CAP_NET_BIND_SERVICE`, which grants
the one capability needed to bind a low port without running the whole process as root.

The scripts assume Fedora (`firewalld`, `systemd-resolved`) and open port 53 to the local network.
Keep it off the public internet: it answers anyone who can reach it.

There is a rollback script because the failure mode here is losing DNS entirely, and
"just edit `/etc/resolv.conf`" is harder than it sounds once the file is `chattr +i`.

## Limitations

Deliberately not implemented: no DNS-over-HTTPS or DNS-over-TLS upstream, no response
caching (every non-blocked query is a fresh upstream round-trip), no query log or web UI,
no per-client rules. Blocklists refresh only on restart with `-refresh`.

For a full-featured version of this idea, use Pi-hole or AdGuard Home. This one is for
understanding the mechanism.
