# Madrigal

Madrigal is a cross-platform XMPP chat server. This repository currently holds
the c2s skeleton and the roster IQ slice (`madrigald`, library target
`madrigal_core`, C prefix `mdg_`), built on `XmppConnection`, `xmpp-auth`,
`xmpp-platform` (including its `xp_io` proactor), `xmpp-i18n`, `xmpp-sqlite`,
`xmpp-crypto`, `xmpp-persistence`, `op_hashtable`, `StanzaParser` and
`StanzaGenerator`. License: GPL-2.0-or-later.

## Scope of the current build

- c2s only, single configured domain, one event-loop thread.
- Dual-stack (IPv4 + IPv6) listeners with STARTTLS required; PLAIN and EXTERNAL
  are disabled; SCRAM-SHA-256 and SCRAM-SHA-1 (plus their channel-bound `-PLUS`
  variants, mapped to the same verifiers and verified by `XmppConnection`)
  authenticate against `xmpp-auth`.
- Resource binding (multiple resources per account) and an in-memory session
  registry of bound local full JIDs.
- Raw IQ-only routing between bound local full JIDs, with RFC 6120 IQ errors.
  `get`/`set` addressed to the sender's own bare JID or with absent/empty `to`
  are dispatched to the server IQ path: `jabber:iq:roster` get/set/remove is
  served by the roster module with pushes to the account's active resources,
  while non-roster payloads keep the legacy `<service-unavailable/>` error.
  `message` and `presence` are dropped and debug-logged; the ping is answered
  by `XmppConnection`.
- Durable roster store in `madrigal_db` (`xmpp-persistence` schema v3); roster
  items and pending-subscription state survive server restart.
- `madrigald` admin CLI for bootstrap and account creation/password reset.

Out of scope for now: presence and subscription flows, roster versioning
(XEP-0237), messaging, MAM, MUC, S2S, disco, self-registration, in-band
commands, stream-management resumption, EXTERNAL/mTLS, virtual hosting,
io_uring/IOCP proactor backends, worker pools, packaging and a command-line
client. The roster store persists `subscription`/`ask`/pending-subscription
state, but no presence is broadcast and removing an item has no subscription
side effects yet. See the roadmap in
[`../Research/2026-12-26-madrigal-skeleton-design.md`](../Research/2026-12-26-madrigal-skeleton-design.md)
§11 and the roster design
[`../Research/2026-12-26-madrigal-roster-design.md`](../Research/2026-12-26-madrigal-roster-design.md).

## Build and test

Siblings required next to this repository: `XmppConnection`, `xmpp-auth`,
`xmpp-platform`, `xmpp-i18n`, `xmpp-sqlite`, `xmpp-crypto`, `xmpp-persistence`,
`op_hashtable`, `StanzaParser` and `StanzaGenerator`. They are added as
subprojects through the cache variables `XMPP_CONNECTION_DIR`, `XMPP_AUTH_DIR`,
`XMPP_PLATFORM_DIR`, `XMPP_PERSISTENCE_DIR`, `XMPP_I18N_DIR`, `XMPP_CRYPTO_DIR`,
`XMPP_SQLITE_DIR` and `OP_HASHTABLE_DIR` (defaults `../XmppConnection`,
`../xmpp-auth`, `../xmpp-platform`, `../xmpp-persistence`, `../xmpp-i18n`,
`../xmpp-crypto`, `../xmpp-sqlite`, `../op_hashtable`); the nested test suites
are disabled. The shared pinned dependency prefix (mbedTLS 3.6.4 +
Expat 2.7.1) is provisioned once with:

```bash
# Linux/WSL
wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-build/scripts/provision-deps.sh
```

```powershell
# Windows
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\Olivi\Dev\xmpp-build\scripts\provision-deps.ps1
```

Presets (`CMakePresets.json`): `linux-debug`, `linux-release` (Release with
asserts on), `linux-asan` (ASan+UBSan), `linux-tsan` (TSan) and `win-debug`
(MSVC ARM64 Debug). There is no `linux-fuzz` preset. Every preset enables
`-Werror` / `/WX` through `MDG_WARNINGS_AS_ERRORS`; other options are
`MDG_WARNINGS` (ON) and `MDG_BUILD_TESTS` (ON at top level).

From the repository root (WSL):

```bash
cmake --preset linux-debug && cmake --build --preset linux-debug && ctest --preset linux-debug --output-on-failure
```

Windows PowerShell 5.1:

```powershell
cmake --preset win-debug; cmake --build --preset win-debug; ctest --preset win-debug --output-on-failure
```

The whole workspace matrix is run with `../xmpp-build/scripts/run-tests.sh`
(Linux) or `../xmpp-build/scripts/run-tests.ps1` (Windows); `madrigal` is the
last runner item. The eleven CTest targets are:

| Test | Kind |
| --- | --- |
| `mdg_settings` | unit: config file parsing, validation, relative paths |
| `mdg_auth` | unit: auth DB readiness, SCRAM lookup glue, admin check injection |
| `mdg_cli_it` | integration: `madrigald` CLI subcommands, exit codes and server-mode config checks |
| `mdg_jid` | unit: canonical JID handling and resource rules |
| `mdg_stanza` | unit: `sp_node` → `sg_node` conversion and IQ errors |
| `mdg_registry` | unit: session reserve/commit/cancel/release/supersede and bare-JID visit |
| `mdg_roster` | unit: roster IQ get/set/remove, pushes, validation and serialized budgets |
| `mdg_router` | unit: IQ routing, server-addressed classification and error table |
| `mdg_server_it` | integration: real loopback listeners, TLS, SASL, bind, shutdown |
| `mdg_routing_it` | integration: end-to-end IQ routing between bound sessions |
| `mdg_roster_it` | integration: roster IQ over loopback, multi-resource pushes, large roster and restart persistence |

Focused run example: `ctest --preset linux-debug -R '^mdg_router$'`. The
integration tests spawn the built `madrigald` on loopback with temporary auth
and persistence databases and the certificate fixtures in `tests/certs/`
(test-only keys; the server certificate is issued for `example.test`, the
single-domain test configuration).

## Configuration

`madrigald` is configured by a `key = value` text file passed with `--config`
(there are no default config paths). Blank lines and full-line comments starting
with `#` or `;` are ignored; surrounding whitespace is trimmed; keys are
lowercase identifiers. Unknown keys, duplicate keys, missing required values and
bad values are errors. Relative paths (including `auth_db` and `madrigal_db`)
resolve against the config file's directory.

```ini
# /etc/madrigal/madrigal.conf (example)
domain = example.test
listen = *:5222
cert = certs/server.pem
key = certs/server.key
ca = certs/ca.pem
crl = certs/crl.pem
auth_db = auth.db
madrigal_db = madrigal.db
log_level = info
```

| Key | Required | Description |
| --- | --- | --- |
| `domain` | yes | Single served domain, stored in canonical U-label form. Must match the auth DB default domain at server start. |
| `listen` | no | Default `*:5222`. Forms: `PORT`, `*:PORT`, `HOST:PORT`, `[IPv6]:PORT`; `HOST` may be a hostname or literal IP; port `0` picks an ephemeral port. All resolved addresses are bound. |
| `cert` | server: yes | Server certificate chain (PEM). |
| `key` | server: yes | Server private key (PEM). |
| `ca` | server: yes | CA bundle used for TLS (PEM). |
| `crl` | no | Optional CRL (PEM). |
| `auth_db` | yes | `xmpp-auth` SQLite database path (created if missing). |
| `madrigal_db` | server: yes | `xmpp-persistence` SQLite database path for durable server state (roster store, schema v3; created if missing). Required for `run`; optional for CLI subcommands but validated if present. |
| `log_level` | no | `error`, `warn`, `info` (default) or `debug`. |

The CLI subcommands (`bootstrap`, `account add`, `account password`) parse and
validate the same file syntax (including unknown keys) but require only
`domain` and `auth_db`; they do not need `listen`, `cert`, `key`, `ca`, `crl`
or `madrigal_db` and never start listeners.

At server startup `madrigal` canonicalizes `domain`, opens/creates `auth_db`,
and checks readiness: the auth DB must have a default domain equal to the
configured canonical domain and at least one active admin account
(`xa_has_active_admin`). A fresh or unbootstrapped database is refused with a
message pointing at `madrigald bootstrap`; a domain mismatch is refused naming
both domains. It then opens/creates `madrigal_db` through `xmpp-persistence`
(schema v3); if that fails it reports
`madrigald: cannot open madrigal db '<path>' (status <n>)` on stderr and exits
1. Then TLS is loaded, listeners are bound, the info line
`domain <domain>, auth db <auth_db>, madrigal db <madrigal_db>` is logged, and
one `listening on <addr>:<port>` info line per bound address is logged.

## CLI

```
madrigald --config PATH
madrigald run --config PATH
madrigald bootstrap --config PATH --jid JID
madrigald account add --config PATH --actor JID --jid JID
madrigald account password --config PATH --actor JID --jid JID
madrigald help | --help | -h
```

- `madrigald run --config PATH` / `madrigald --config PATH` runs the server in the foreground. Logs are
  plain lines on stdout (`YYYY-MM-DDTHH:MM:SS.mmmZ <level> <component>: <message>`,
  flushed per line); fatal startup/config errors go to stderr. SIGINT/SIGTERM
  (POSIX) or console control events (Windows) trigger a graceful stop: stop
  accepting, close connections, drain queued output up to a 2 second deadline,
  close the persistence store and auth database and exit 0.
- `bootstrap` creates the first admin account. It refuses to run on a non-empty
  store (auth API behavior).
- `account add` creates an account as `--actor`; `account password` resets an
  account's password as `--actor`.
- **Passwords are read from the first line of standard input only** (up to the
  newline or EOF, with one trailing `\r` stripped), never from argv. An empty
  password or a read error is rejected. Passwords are prepared with
  `xi_opaque_prepare` and stored only as SCRAM verifiers.
- `--jid` and `--actor` must be bare JIDs that canonicalize via
  `xi_jid_prepare` and whose domain equals the configured `domain`; anything
  else is an error.
- Exit codes: `0` success (including `--help`), `2` usage errors, `1`
  config/runtime/API failures.

Example:

```bash
printf '%s\n' 'correct horse battery staple' | madrigald bootstrap --config madrigal.conf --jid admin@example.test
printf '%s\n' 'another passphrase' | madrigald account add --config madrigal.conf --actor admin@example.test --jid alice@example.test
madrigald --config madrigal.conf
```

## Behavior summary and limits

- **Transport/TLS:** c2s STARTTLS required on every connection; PLAIN and
  EXTERNAL disabled; SCRAM-SHA-256 and SCRAM-SHA-1 offered, and their
  channel-bound `-PLUS` variants are advertised and accepted too (mapped to the
  same verifiers; channel binding verification is done by `XmppConnection`).
  Streams addressed to a domain other than the configured one are rejected
  (`host-unknown`).
- **Authentication:** password validation only, through
  `xa_auth_scram_lookup`; unknown and disabled accounts fail.
- **Resources:** a requested resource is prepared with the OpaqueString profile
  (`xi_opaque_prepare`, at most 1023 bytes; invalid → bind not allowed); a
  missing/empty resource generates 8 lowercase alphanumeric characters from
  `xp_random_bytes`, up to 8 attempts. Generated resources
  never supersede an existing session; an explicitly requested resource that is
  already bound supersedes the old session (removed from the registry, closed
  and drained).
- **Registry:** a full JID is reserved during bind, becomes routable when the
  bind completes (`XM_EV_READY`), and is removed on close, error, timeout or
  supersede.
- **Stream management:** enabled at `XmppConnection` defaults with resumption
  off.
- **IQ routing:** only bound local full JIDs are routable, including to self.
  `result`/`error` route by `to`. A client-supplied `from` differing from the
  bound full JID on `get`/`set` is rejected with `<not-authorized/>`; malformed
  JIDs on `get`/`set` yield `<jid-malformed/>`. `get`/`set` with no or empty
  `to`, or with `to` equal (after canonicalization) to the sender's own bare
  local JID, are dispatched to the server IQ path (roster below; non-roster
  payloads keep the legacy `<service-unavailable/>` error). Other bare local
  JIDs and the bare local domain get `<service-unavailable/>`; an unknown local
  full JID gets `<service-unavailable/>`; a non-local domain gets
  `<remote-server-not-found/>`. Undeliverable `result`/`error` and malformed or
  mismatched `result`/`error` are dropped silently. Forwarding preserves all
  attributes and children except `from`, which becomes the sender's canonical
  bound full JID.
- **Roster management (`jabber:iq:roster`):** IQs on the server path are handled
  by the roster module. A `get` returns one `<query xmlns='jabber:iq:roster'>`
  with every stored item ordered by contact bare JID ascending; `name` only
  when present; `subscription` (`none`/`to`/`from`/`both`) always; `ask='subscribe'`
  only when pending; and sorted `<group>` children. No `ver` attribute is
  emitted and a client `ver` is ignored (no XEP-0237 roster versioning). A
  `set` must carry exactly one `<item>` child: its `jid` is canonicalized and
  must be a bare JID (remote domains allowed); `ask` is rejected;
  `subscription` may only be `remove`; an absent or empty `name` is absent and
  longer names are rejected; groups must be non-empty, at most 1024 bytes raw
  each and at most 64 distinct (stored sorted and deduplicated); unknown child
  elements are ignored. An update replaces name/groups but preserves the stored
  server-owned `subscription`/`ask` state. A `remove` of an unknown item returns
  `<item-not-found/>`. Malformed roster requests, extra IQ children, or get
  queries with children return `<bad-request/>`; roster-path errors use `from`
  = the sender's bare JID, `to` = the sender's full JID, and echo `id` and the
  original payload. A non-roster payload (or empty IQ) in the same addressing
  keeps the legacy `<service-unavailable/>` error with `from` = the raw `to`
  when present else the sender's bare JID. Store writes commit before any
  stanza is emitted; on success the result IQ is sent first, then one roster
  push (`<iq type='set' id='mdg-roster-push-<n>'>`, `n` starting at 1 per
  server instance) to every **active** resource of the owner, including the
  requester, carrying the full stored item or a `subscription='remove'` item.
  Reserved sessions that have not reached bind readiness get no push. Removing
  an item has no subscription/presence side effects; presence and subscription
  flows, presence broadcast and policy enforcement (`msg.roster`,
  `limit.roster_size`, `ceiling.roster_size` remain inert) are still out of
  scope.
- **Budgets and staging:** roster name and group limits apply to raw bytes
  (1024 each) and at most 64 distinct groups; serialized output is additionally
  bounded: an `<item xmlns='jabber:iq:roster' …>` must fit 8192 bytes and the
  full `<query xmlns='jabber:iq:roster'>` 32768 bytes. A set/add that would
  exceed the item or query budget is rolled back and answered with
  `wait`/`<resource-constraint/>` (no pushes, roster unchanged); a get whose
  stored roster still exceeds the query budget (only reachable by out-of-band
  database edits) is answered with `wait`/`<internal-server-error/>` plus an
  error log, never a partial roster. Each connection encodes into a 64 KiB
  staging buffer (`MDG_SRV_XM_OUT_CAP`); a stanza that still does not fit is
  dropped with an error log by `mdg_conn_deliver` instead of closing the
  recipient.
- **Limits:** `MDG_LOCALPART_MAX` 1024, `MDG_DOMAIN_MAX` 1024,
  `MDG_RESOURCE_MAX` 1024 (resources limited to 1023 bytes), `MDG_PATH_MAX`
  1024, `MDG_JID_MAX` 3073; roster `MDG_ROSTER_NAME_MAX` 1024 bytes,
  `MDG_ROSTER_GROUP_MAX` 1024 bytes, `MDG_ROSTER_GROUPS_MAX` 64,
  `MDG_ROSTER_ITEM_XML_MAX` 8192 bytes, `MDG_ROSTER_QUERY_XML_MAX` 32768
  bytes; staging buffer `MDG_SRV_XM_OUT_CAP` 64 KiB.

The skeleton design document
[`../Research/2026-12-26-madrigal-skeleton-design.md`](../Research/2026-12-26-madrigal-skeleton-design.md)
is the reference for the base behavior specification and roadmap; the roster
slice is specified in
[`../Research/2026-12-26-madrigal-roster-design.md`](../Research/2026-12-26-madrigal-roster-design.md).
The roster IQ slice and durable roster store (schema v3) are implemented; later
slices cover presence and subscription flows (using the stored
`subscription`/`ask`/pending state), messaging/MAM, MUC, S2S, disco, virtual
hosting, worker pool, io_uring/IOCP proactor backends, packaging, policy
enforcement and more.
