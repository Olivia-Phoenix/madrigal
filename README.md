# Madrigal

Madrigal is a cross-platform XMPP chat server. This repository currently holds
the c2s skeleton, the roster IQ slice, local presence/subscription flows, local
1:1 messaging with a durable offline archive, MAM queries with XEP-0441
preferences, core MUC and XEP-0030 service discovery
(`madrigald`, library target `madrigal_core`, C prefix `mdg_`), built on
`XmppConnection`, `xmpp-auth`,
`xmpp-platform` (including its `xp_io` proactor), `xmpp-i18n`, `xmpp-sqlite`,
`xmpp-crypto`, `xmpp-persistence`, `regionq`, `op_hashtable`, `StanzaParser`
and `StanzaGenerator`. License: MIT + NO CLAUDE (MITNC-1.0).

## Scope of the current build

- c2s only, single configured domain. By default (`workers = 1`) the server
  runs on one event-loop thread; `workers = 2..64` enables the optional worker
  pool: an acceptor thread hands connections to worker threads with their own
  I/O loops, while one state-owner thread owns sessions, presence, MUC,
  registry and persistence writes (which run asynchronously on a dedicated
  writer thread). `workers` defaults to `1`.
- Dual-stack (IPv4 + IPv6) listeners with STARTTLS required; PLAIN and EXTERNAL
  are disabled; SCRAM-SHA-256 and SCRAM-SHA-1 (plus their channel-bound `-PLUS`
  variants, mapped to the same verifiers and verified by `XmppConnection`)
  authenticate against `xmpp-auth`.
- Resource binding (multiple resources per account) and an in-memory session
  registry of bound local full JIDs.
- IQ-only routing between bound local full JIDs, with RFC 6120 IQ errors.
  `get`/`set` addressed to the sender's own bare JID or with absent/empty `to`,
  and domain-only IQs to the local domain, are dispatched to the server IQ path:
  `jabber:iq:roster` get/set/remove is served by the roster module with pushes
  to the account's active resources; `urn:xmpp:mam:2` `query`/`metadata` and
  XEP-0441 `<prefs/>` are served by the MAM module; XEP-0030 disco queries to
  the server domain or own account are served by the discovery module; other
  server-path payloads keep the legacy `<service-unavailable/>` error.
  `jabber:client` `presence` is dispatched to the presence module and
  `jabber:client` `message` to the message module before the IQ router (which
  stays IQ-only); a configured `muc_domain` routes MUC-addressed
  presence/message/IQ to the MUC module; the ping is answered by
  `XmppConnection`.
- Local 1:1 presence (available/unavailable broadcasts, directed presence,
  probes, session-end unavailable) and local subscription management
  (`subscribe`/`subscribed`/`unsubscribe`/`unsubscribed`, pending inbound
  requests, roster-removal side effects) between accounts on the configured
  domain.
- Local 1:1 messaging: RFC 6121 §8.5 routing for `normal`/`chat`/`groupchat`/
  `headline`/`error` messages between active local accounts, two-account
  archive writes with MAM-ready `<stanza-id xmlns='urn:xmpp:sid:0'/>`
  (XEP-0359) gated by per-owner XEP-0441 MAM preferences (hidden offline rows
  when a recipient opted out), durable pending offline storage for body-bearing `normal`/`chat`,
  and bounded delivery on the recipient's next non-negative available presence
  with XEP-0203 `<delay/>`.
- MAM (`urn:xmpp:mam:2`, XEP-0313): own-archive `query` with `jabber:x:data`
  filters, RSM and `flip-page`, form discovery and archive metadata, 48 KiB
  response cap with paging-aware truncation, plus XEP-0441 `<prefs/>` get/set
  persisted in schema v5.
- Core MUC (XEP-0045, when `muc_domain` is configured): RAM rooms/occupants
  over the persistence room store, locked-room lifecycle with a 60 s sweep
  timer, join/leave/nick/subject, owner configuration/destroy, admin lists and
  moderation, groupchat reflection with room archive + user-archive mirrors,
  room MAM and MUC service/room discovery.
- XEP-0030 service discovery for the server domain (`<domain>`), the
  requester's own account, the MUC service (`<muc_domain>`) and active MUC
  rooms; domain-only IQs are dispatched to the server path.
- Durable roster and message store in `madrigal_db` (`xmpp-persistence` schema
  v5); roster items, pending-subscription state, MAM preferences and message
  archives (including pending offline rows) survive server restart.
- `madrigald` admin CLI for bootstrap and account creation/password reset.

Out of scope for now: pre-approval (the `approved` attribute and RFC 6121
§3.4), offline presence storage, roster versioning (XEP-0237),
message carbons/receipts, S2S/federation, self-registration, in-band commands,
stream-management resumption, EXTERNAL/mTLS, virtual hosting, io_uring/IOCP
proactor backends, sharded multi-worker application state, packaging and a
command-line client. Live
presence state is RAM-only; the
roster store persists `subscription`/`ask` and pending-subscription state, and
the message store persists delivered and pending offline archive rows. See the
roadmap in
[`../Research/2026-12-26-madrigal-skeleton-design.md`](../Research/2026-12-26-madrigal-skeleton-design.md)
§11, the roster design
[`../Research/2026-12-26-madrigal-roster-design.md`](../Research/2026-12-26-madrigal-roster-design.md),
the presence design
[`../Research/2026-12-27-madrigal-presence-design.md`](../Research/2026-12-27-madrigal-presence-design.md)
(plan: [`../Research/2026-12-27-madrigal-presence-plan.md`](../Research/2026-12-27-madrigal-presence-plan.md))
and the messaging design
[`../Research/2026-12-27-madrigal-messaging-design.md`](../Research/2026-12-27-madrigal-messaging-design.md)
(plan: [`../Research/2026-12-27-madrigal-messaging-plan.md`](../Research/2026-12-27-madrigal-messaging-plan.md)).

## Build and test

Siblings required next to this repository: `XmppConnection`, `xmpp-auth`,
`xmpp-platform`, `xmpp-i18n`, `xmpp-sqlite`, `xmpp-crypto`, `xmpp-persistence`,
`regionq`, `op_hashtable`, `StanzaParser` and `StanzaGenerator`. They are added
as subprojects through the cache variables `XMPP_CONNECTION_DIR`,
`XMPP_AUTH_DIR`, `XMPP_PLATFORM_DIR`, `XMPP_PERSISTENCE_DIR`, `XMPP_I18N_DIR`,
`XMPP_CRYPTO_DIR`, `XMPP_SQLITE_DIR`, `XMPP_REGIONQ_DIR` and
`OP_HASHTABLE_DIR` (defaults `../XmppConnection`, `../xmpp-auth`,
`../xmpp-platform`, `../xmpp-persistence`, `../xmpp-i18n`, `../xmpp-crypto`,
`../xmpp-sqlite`, `../regionq`, `../op_hashtable`); the nested test suites are
disabled. The shared pinned dependency prefix (mbedTLS 3.6.4 +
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
`MDG_WARNINGS` (ON), `MDG_BUILD_TESTS` (ON at top level) and
`MDG_BUILD_BENCHMARKS` (OFF; builds the optional `bench_registry` and
`bench_server` harnesses and, on GCC/Clang, `bench_recipient_list`,
`bench_directed_list` and `bench_out`).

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
last runner item. The original CTest targets are:

| Test | Kind |
| --- | --- |
| `mdg_settings` | unit: config file parsing, validation, relative paths |
| `mdg_auth` | unit: auth DB readiness, SCRAM lookup glue, admin check injection |
| `mdg_cli_it` | integration: `madrigald` CLI subcommands, exit codes and server-mode config checks |
| `mdg_jid` | unit: canonical JID handling and resource rules |
| `mdg_stanza` | unit: `sp_node` → `sg_node` conversion, presence/IQ builders and output list |
| `mdg_registry` | unit: session reserve/commit/cancel/release/supersede and bare-JID visit |
| `mdg_roster` | unit: roster IQ get/set/remove, pushes, validation and serialized budgets |
| `mdg_presence` | unit: presence broadcast/directed/probe rules, subscription transitions, priority, budgets and removal side effects |
| `mdg_message` | unit: message validation/errors, RFC 6121 §8.5 routing, archive rows/stanza-ids, offline storage and `mdg_message_offline_step` |
| `mdg_router` | unit: IQ routing, server-addressed classification and error table |
| `mdg_mam` | unit: MAM query/filters/RSM/metadata, MAM preferences IQ and serialized budgets |
| `mdg_disco` | unit: server/account/MUC service/room disco#info and disco#items, roominfo form, validation, budgets and error shapes |
| `mdg_muc` | unit: MUC rooms, room views/visitor, configuration, moderation, groupchat reflection and room MAM |
| `mdg_server_it` | integration: real loopback listeners, TLS, SASL, bind, shutdown |
| `mdg_routing_it` | integration: end-to-end IQ routing between bound sessions |
| `mdg_roster_it` | integration: roster IQ over loopback, multi-resource pushes, large roster and restart persistence |
| `mdg_presence_it` | integration: presence and subscription flows over loopback, probes, errors, supersession and restart persistence |
| `mdg_message_it` | integration: message exchange, priority/full-JID routing, offline store/delivery/restart, drain lifecycle, errors and archive rows on disk |
| `mdg_mam_it` | integration: MAM queries, preferences and archive decisions over loopback and restart |
| `mdg_muc_it` | integration: MUC rooms, configuration, groupchat, moderation and room MAM over loopback |
| `mdg_disco_it` | integration: server/account/MUC service/room service discovery, room list, locked rooms and restart persistence over loopback |

The full suite has 47 CTest targets in `linux-debug`: the targets above plus
`mdg_regionq_link`, `mdg_worker_msg`, `mdg_delivery`, `mdg_worker`,
`mdg_workers_it`, `mdg_worker_sweep_it`, `mdg_async`, `mdg_async_it`,
`mdg_write_gate`, the split async-write integration groups
(`mdg_async_writes_it`, `mdg_async_writes_roster_it`,
`mdg_async_writes_message_it`, `mdg_async_writes_muc_it`,
`mdg_async_writes_keyed_it`), `mdg_muc_async_verify_it`,
`mdg_workers_stress_it`, and ten mailbox-mode duplicates of the existing
integration tests (`mdg_cli_it_mailbox`, `mdg_server_it_mailbox`,
`mdg_routing_it_mailbox`, `mdg_routing_it_mailbox1w`,
`mdg_roster_it_mailbox`, `mdg_presence_it_mailbox`, `mdg_message_it_mailbox`,
`mdg_mam_it_mailbox`, `mdg_muc_it_mailbox`, `mdg_disco_it_mailbox`). The
worker/async tests cover protocol/codec bounds, the keyed write-ordering gate,
per-handler rollback/commit-before-emit/timeout/detach behavior, MUC async
configuration/archive/sweep/session-end paths, sync-write tripwires and
multi-worker stress.

Focused run example: `ctest --preset linux-debug -R '^mdg_router$'`. The
integration tests spawn the built `madrigald` on loopback with temporary auth
and persistence databases and the certificate fixtures in `tests/certs/`
(test-only keys; the server certificate is issued for `example.test`, the
single-domain test configuration).

The optional registry benchmark is not registered with CTest; build it with
`-DMDG_BUILD_BENCHMARKS=ON` and run it directly:

```sh
cmake --preset linux-release -DMDG_BUILD_BENCHMARKS=ON
cmake --build --preset linux-release --target bench_registry
./build/linux-release/bench_registry --n 10000 --contacts 100 --target-ms 150
```

It measures bare-JID visits (single account, multi-resource account and a
100-contact broadcast), full-JID lookups, and session bind/release. On
`-DMDG_BUILD_BENCHMARKS=ON` also builds `bench_server`, a black-box harness
that spawns the built `madrigald` with temporary databases and drives real
TLS/SCRAM clients through login/bind churn, a concurrent login batch,
presence fan-out over subscribed contacts, sequential, pipelined and
multi-pair 1:1 messaging (archived before delivery), offline queue drain, and
per-connection memory plus server CPU reporting (Linux `/proc/<pid>/status`
and `/proc/<pid>/stat`); `--workers N` runs N separate worker processes, each
with its own client loop, for concurrent login batches and independent
presence-fan-out broadcasters so server-side ceilings are not masked by one
client process; `--server-workers N` selects the benchmark server's worker
count (default 1), `--muc-iters N` runs the MUC groupchat/config workload, and
`--db-sync full|normal` selects the benchmark server's `madrigal_db` sync mode;
`--help` lists its iteration, client, batch, pair, worker, payload and window
knobs. On GCC/Clang builds it additionally builds
`bench_recipient_list` and `bench_directed_list` for the presence
recipient-list and directed target-list helpers and `bench_out` for the
`mdg_out` append list (`--target-ms` is the only option for these three).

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
db_sync = full
log_level = info
workers = 1
# muc_domain = conference.example.test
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
| `madrigal_db` | server: yes | `xmpp-persistence` SQLite database path for durable server state (roster store, message archive, MAM preferences and pending offline queue, schema v5; created if missing). Required for `run`; optional for CLI subcommands but validated if present. |
| `db_sync` | no | SQLite `synchronous` mode for `madrigal_db`: `full` (default; commits fsync and survive power loss) or `normal` (WAL `synchronous=NORMAL`; faster archived-message commits, survives application crashes, but recent commits can be lost on power loss or OS crash). |
| `muc_domain` | no | Canonical domain for MUC service; must differ from `domain`. Absent disables MUC. |
| `workers` | no | `1` (default) runs the direct single-thread loop. `2..64` enables the worker pool with an acceptor, worker I/O loops, one state-owner thread and asynchronous persistence writes. Invalid/out-of-range values are rejected. |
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
(schema v5) using the configured `db_sync` mode; if that fails it reports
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
  supersede. Sessions are also indexed by canonical bare JID, so visiting or
  broadcasting to an account's resources costs O(its bound resources) rather
  than scanning the whole registry.
- **Stream management:** enabled at `XmppConnection` defaults with resumption
  off.
- **IQ routing:** only bound local full JIDs are routable, including to self.
  `result`/`error` route by `to`. A client-supplied `from` differing from the
  bound full JID on `get`/`set` is rejected with `<not-authorized/>`; malformed
  JIDs on `get`/`set` yield `<jid-malformed/>`. `get`/`set` with no or empty
  `to`, or with `to` equal (after canonicalization) to the sender's own bare
  local JID, are dispatched to the server IQ path: own-account disco queries,
  MAM `query`/`metadata`/`prefs`, then roster, with other payloads keeping the
  legacy `<service-unavailable/>` error. A domain-only local `to` also routes
  to the server path: server-domain disco queries are answered, other payloads
  keep the legacy `<service-unavailable/>` error. Other bare local JIDs get
  `<service-unavailable/>`; an unknown local full JID gets
  `<service-unavailable/>`; a non-local domain gets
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
  original payload. An unsupported server-path payload (neither disco, MAM nor
  roster, or an empty IQ) in the same addressing keeps the legacy
  `<service-unavailable/>` error with `from` = the raw `to` when present and
  non-empty else the sender's bare JID. Store writes commit
  before any stanza is emitted; on success the result IQ is sent first, then
  one roster push (`<iq type='set' id='mdg-roster-push-<n>'>`, `n` starting
  at 1 per server instance) to every **active** resource of the owner,
  including the requester, carrying the full stored item or a
  `subscription='remove'` item.
  Reserved sessions that have not reached bind readiness get no push. Removing
  an item delegates to the presence module and performs the subscription side
  effects described below. Policy enforcement (`msg.roster`,
  `limit.roster_size`, `ceiling.roster_size`) remains inert.
- **Messaging (`jabber:client` `message`):** a client-supplied `from` must
  parse and equal the bound full JID (`jid-malformed`/`not-authorized`); the
  `type` is `normal`, `chat`, `groupchat`, `headline` or `error` (absent,
  empty or unknown is treated as `normal`; the attribute is never rewritten).
  An absent or empty `to` targets the sender's own bare JID; malformed `to`
  answers `jid-malformed`, a non-local domain `remote-server-not-found`, and a
  local domain-only `to` is a nonexistent account. The normalized stanza must
  serialize within `MDG_MESSAGE_XML_MAX` (32768 bytes before server additions,
  else `resource-constraint`). The target account must be active
  (`xa_account_exists`; self skips the lookup): missing/disabled or domain-only
  targets answer `normal`/`chat`/`groupchat` with `cancel`/`service-unavailable`
  and silently drop `headline`/`error`; lookup failure answers
  `wait`/`internal-server-error`. Errors are `<message type='error'>` to the
  sender's full JID, echo a non-empty `id`, never echo the payload, and use the
  raw non-empty `to` (else sender bare) as `from` for routing outcomes or the
  sender's bare JID for validation outcomes. Routing follows RFC 6121 §8.5:
  candidates are available resources with non-negative priority, `most` is the
  highest-priority candidates including ties; bare `normal`/`chat` go to `most`
  (else a body-bearing message is stored offline, a body-less one dropped),
  bare `groupchat` errors `service-unavailable`, bare `headline` fans out to
  every candidate (else dropped), bare `error` is dropped silently; a full-JID
  exact active session receives any type/priority/presence state, full `chat`
  with no match falls back to the bare rules (`most`, else offline), and full
  `normal`/`groupchat`/`headline`/`error` without a match are dropped silently.
  No resource receives more than one copy. Body-bearing means at least one
  direct `<body>` child (first body's text becomes the archive `body`, `NULL`
  when empty; all children and languages are preserved). Delivered or
  offline-stored body-bearing `normal`/`chat` messages are archived before
  emission in one write transaction, with each owner's XEP-0441 preferences
  evaluated inside that transaction (sender row: outgoing target = canonical
  `to`; recipient row: incoming target = sender full matched bare against
  sender bare; self-message once as outgoing with one row). A stored entry
  with a resource matches the full target exactly, a bare entry matches the
  bare target; matching `never` wins over matching `always` (including
  out-of-band overlap), else the default applies (`always`, `never`, or
  `roster`, allowing iff a roster item exists for the bare target). A denied
  owner writes no visible row and receives no server stanza-id; an online
  message denied for both owners (or a denied self-message) is delivered
  plain with no archive write. Written rows keep the existing shape: sender
  row (skipped for self) and recipient row (one row for self), `kind = chat`,
  `with_jid` the other party's bare JID, sender row `offline = false`,
  recipient row `offline = true` iff stored offline, timestamps from
  `xp_wall_ms()`. Visible blobs strip client `stanza-id`s
  (`urn:xmpp:sid:0`) and append the owner's `<stanza-id id='<uid>'
  by='<owner bare>'/>` last; the wire copy carries the recipient's stanza-id
  and is byte-identical to the recipient's stored blob only when the
  recipient archived, else it is plain without a server stanza-id. A denied
  offline recipient (or denied offline self-message) still queues a hidden
  pending row (`offline = true`, `hidden = true`, own uid, normalized stanza
  with client stanza-ids stripped and no server stanza-id); hidden rows are
  absent from MAM page/bounds, delivered once with `<delay/>` and no
  stanza-id, and deleted by the offline take. Prefs/roster/store/uid/commit
  failure rolls back and answers `wait`/`internal-server-error` with nothing
  emitted. Offline notifications emit nothing at store time. When a bound
  session becomes available with
  priority >= 0, its connection drains pending rows in archive order while
  `xm_out_pending + out_len < 16 KiB`, in batches of at most 16 items / 24 KiB
  of stored stanza bytes, re-checking live availability and non-negative
  priority before each batch (unavailable or negative priority stops and
  leaves unclaimed rows pending for the next available resource; each claimed
  batch is cleared in the claim transaction before emission, at-most-once).
  Each delivered copy is the stored blob plus `<delay xmlns='urn:xmpp:delay'
  from='<domain>' stamp='YYYY-MM-DDTHH:MM:SSZ'/>` appended last (UTC whole
  seconds, stored milliseconds / 1000); the stored stanza-id (absent on hidden
  rows) and `from`/`to` stay intact; corrupt blobs are logged and skipped.
  Body-less `normal`/`chat` and `headline`/`error`/`groupchat` deliveries are
  never archived and carry no stanza-id.
- **MAM preferences (`urn:xmpp:mam:2` `<prefs/>`, XEP-0441):** a single
  `prefs` IQ child is dispatched to `mdg_mam_handle` (mixed IQ children keep
  `modify`/`bad-request`; room MAM still accepts only `query`/`metadata`).
  `get` with an empty `<prefs/>` (no attributes, children or text) returns the
  account's stored preferences as `<iq type='result'>` with `from` = sender
  bare, `to` = sender full, id echoed, and
  `<prefs default='always'|'never'|'roster'>` containing `<always>` and
  `<never>` (both always present, sorted
  canonical `<jid>` children; absent stored row means `default='always'` with
  empty lists). `set` accepts only `default` (required) and at most one
  `<always>` and one `<never>`, each with zero or more `<jid>` children with no
  attributes; JIDs are canonicalized (bare `local@domain`, or full with
  resource; empty, malformed, domain-only and child-bearing JIDs rejected),
  duplicates within a list collapse, the same canonical JID in both lists and
  more than 64 distinct JIDs per list (`MDG_MAM_PREFS_MAX_JIDS`) are rejected;
  unknown attributes/children/namespaces, duplicate lists and non-whitespace
  text are `modify`/`bad-request`. A set writes through `xmp_mam_prefs_set` in
  one transaction, measures the canonical response `<prefs>` against
  `MDG_MAM_PREFS_XML_MAX` (32768 bytes) before committing (over ->
  rollback + `cancel`/`resource-constraint`), and commits before emitting; a
  get whose stored prefs exceed the budget answers `wait`/
  `internal-server-error` with no partial result. Store/allocation failures
  answer `wait`/`internal-server-error`; errors use `from` = sender bare,
  `to` = sender full and echo id and payload; successes log at debug, rejects
  at info, store/budget failures at error. Preferences are persisted in
  `madrigal_db` schema v5 and applied to future 1:1 sender/recipient archive
  decisions and offline delivery as described under Messaging.
- **Service discovery (`http://jabber.org/protocol/disco#info` / `#items`,
  XEP-0030):** a `get` with a direct disco `query` child is dispatched as
  server-side IQ handling; validation requires `type='get'`, exactly one disco
  `query` child (mixed or multiple IQ children and non-whitespace query text or
  child elements -> `modify`/`bad-request`), and only the `node` attribute
  (any `node` value -> `cancel`/`item-not-found`, other attributes ->
  `modify`/`bad-request`). Errors use `from` = addressed entity JID, `to` =
  sender full, and echo id and payload; results use the same from/to/id with a
  bare `<query xmlns='...'/>` (no `node`). Server-domain disco#info returns
  identity `category='server' type='im' name='<local domain>'` and features
  `disco#info`, `disco#items`, `urn:xmpp:mam:2`, `urn:xmpp:mam:2#extended`,
  `urn:xmpp:sid:0`, plus `urn:xmpp:mam:2#groupchat-available` only when MUC is
  enabled; server-domain disco#items is empty or one item for the MUC domain
  when MUC is enabled. Own-account disco#info returns identity
  `category='account' type='registered'` and the same feature list;
  own-account disco#items returns one `<item jid='<full>'/>` per active session
  of the requester's bare JID sorted ascending by full JID. Results must
  serialize within `MDG_DISCO_XML_MAX` (32768 bytes), else
  `cancel`/`resource-constraint` with no partial result; successes log at debug,
  rejects at info and budget overflows at error. Domain-only get/set IQs route
  to the server path; a domain-only non-disco IQ keeps the legacy
  `cancel`/`service-unavailable`
  error (`from` = raw `to`, `to` = sender full, echo id and payload).
  With MUC enabled, an IQ to the MUC service JID (`<muc_domain>`) or a room
  bare JID whose direct children contain a disco `query` is delegated to
  `mdg_disco_handle_muc` before legacy service/room child handling (mixed
  disco + other child -> `modify`/`bad-request`; full occupant JIDs keep
  `cancel`/`service-unavailable`; non-disco service IQs keep the legacy
  error). MUC service disco#info returns identity `category='conference'
  type='text'` with `disco#info`, `disco#items`, `http://jabber.org/protocol/muc`,
  `urn:xmpp:mam:2` and `urn:xmpp:mam:2#extended`; its disco#items lists active
  rooms sorted by bare JID with `name` when configured and omits locked rooms.
  Room disco#info returns identity `conference`/`text` (with `name` when
  configured), features `disco#info`, `muc`, `mam:2`, `mam:2#extended`,
  `sid:0`, `muc_public`, one of each config pair (`muc_open`/`muc_membersonly`,
  `muc_persistent`/`muc_temporary`, `muc_moderated`/`muc_unmoderated`,
  `muc_nonanonymous`/`muc_semianonymous`), `muc_unsecured`, and a
  `jabber:x:data` result form with `FORM_TYPE` `muc#roominfo` plus
  `muc#roominfo_description`/`muc#roominfo_subject` when non-empty and
  `muc#roominfo_occupants` always. Unknown/locked rooms and room disco#items
  fail with `item-not-found` / `service-unavailable` from the room bare; MUC
  service/room results share the 32768-byte `MDG_DISCO_XML_MAX` budget.
- **Presence (`jabber:client`):** presence from a bound active session may be
  available (no `type`), `unavailable`, `subscribe`, `subscribed`,
  `unsubscribe`, `unsubscribed` or `probe`; `type='error'` is dropped silently
  and any other `type` gets `modify`/`bad-request`. A client-supplied `from`
  must equal the bound full JID (`jid-malformed` when malformed,
  `auth`/`not-authorized` when different). Presence errors go to the sender's
  full JID, echo `id` when present and never echo the payload; `from` is the
  sender's bare JID except for remote-target, missing-account `subscribe`,
  budget and store-failure errors, which use the raw `to` when present and
  non-empty.
  Malformed `to` → `jid-malformed`, remote `to` →
  `cancel`/`remote-server-not-found`, a local domain-only `to` is dropped
  silently, and a local `to` whose bare JID is not an active account (absent
  or disabled) is dropped silently except `subscribe`, which answers
  `cancel`/`service-unavailable`. Each accepted stanza must serialize to at
  most `MDG_PRESENCE_XML_MAX` (32768) bytes with `from`/`to` normalized, else
  `cancel`/`resource-constraint` with no state change. Live presence state is
  RAM-only, keyed per bound session.
  - **Available broadcast** (no `to`): updates the resource's live state and
    in-memory last available presence (payload preserved on relay, parsed
    priority stored). The first available presence on a resource first receives
    the in-memory last available presence of the account's other available
    resources, the current presence of local contacts whose owner-roster item
    has `subscription` `to` or `both`, and a minimal generated
    `<presence type='subscribe' from='<contact>' to='<resource full>'
    id='mdg-presence-<n>'/>` for each pending inbound request. It is then
    echoed to every available resource of the account (including the sender)
    and broadcast to available resources of local contacts whose roster item
    has `subscription` `from` or `both`; remote roster contacts are skipped
    with a debug log. Later broadcasts replace the in-memory last available
    presence and re-broadcast without the initial extras. Priority is parsed
    from the first direct `<priority>` child (optional sign plus decimal
    digits, saturating to -128..127; missing or malformed → 0) and reset to 0
    on unavailable.
  - **Unavailable** (client `unavailable` or session end on close, error or
    supersede): delivered once per recipient session to the account's own
    available resources, subscribed contacts and still-recorded directed
    targets; a client-sent `unavailable` preserves its payload, while generated
    session-end copies are bare `<presence type='unavailable'/>`. A superseded
    old session emits nothing when its replacement session is already
    available.
  - **Directed presence** (`to` local bare or full JID): available delivers to
    the target's available resources (or the matching active, available full-JID
    session) and records the canonical target in the resource's directed list
    (cap `MDG_PRESENCE_DIRECTED_MAX` 1024 per resource; additional targets are
    still delivered but not recorded) only when at least one resource received
    it; own bare/full targets are delivered but never recorded. `unavailable`
    delivers and removes an equal directed entry.
  - **Probes** (`type='probe'`, `to` required, else `bad-request`): a bare
    local target whose roster item for the prober has `subscription` `from`
    or `both` returns each available resource's in-memory last available
    presence (or one generated unavailable from the bare target when it has
    no available resource); a full-JID target authorized by subscription or
    by directed presence returns bare available presence (no children) when
    the matching resource is active and available, else one generated
    unavailable from the bare target. An unauthorized probe runs the inbound
    `unsubscribed` transition on the prober's item and, if visible state
    changes, delivers `<presence type='unsubscribed'/>` then pushes the updated
    item. Replies go to the prober's available resources with `to` = prober
    bare JID; self-probes follow the same rules.
- **Subscriptions:** `subscribe`/`subscribed`/`unsubscribe`/`unsubscribed`
  between accounts on the configured domain follow the RFC 6121 Appendix A bit
  state machine (`to`, `from`, `ask`, pending inbound). One write transaction
  loads both accounts' states, applies the outbound rule to the sender and the
  inbound rule to the recipient (or the auto-approval path below), checks
  roster budgets, commits, and only then emits in the per-kind order (each
  step applies only when triggered: request delivered, item visibly changed,
  pre-step `from` bit set): a `subscribe` sends the request copy to the
  contact's available resources then pushes the sender's item; `subscribed`
  sends the copy to the contact, pushes the sender's item, pushes the
  contact's item, then sends the sender's available-resource presence to the
  contact's available resources; `unsubscribe` sends the copy to the contact,
  pushes the contact's item, sends generated unavailable from the contact's
  available resources to the sender's available resources (when the contact's
  pre-step `from` bit was 1), then pushes the sender's item; `unsubscribed`
  sends generated unavailable from the sender's available resources to the
  contact's available resources (when the sender's pre-step `from` bit was 1),
  sends the copy to the contact, pushes the sender's item, then pushes the
  contact's item. Roster pushes (`id='mdg-roster-push-<n>'`) go to every
  active resource of each changed account, including active sessions that
  have not yet sent available presence; presence notifications and presence
  copies go only to available resources. Active sessions that have not yet
  sent available presence therefore receive roster pushes but no presence
  notifications. Full-JID local targets are treated as their bare JID. A
  `subscribe` to a local bare JID that is not an active account (absent or
  disabled) answers `service-unavailable`; `subscribed`/`unsubscribe`/
  `unsubscribed` to such a target are dropped silently; remote targets answer
  `remote-server-not-found` with no state change; missing or empty `to`
  answers `bad-request`.
  - **Auto-approval:** a `subscribe` whose target's roster item for the sender
    already has the `from` bit (consistently the sender's item for the target
    has `to`) does not create a pending request or touch the target's item.
    When the sender is not already `to`, its item becomes `to` (pushed) and it
    receives a generated `subscribed` from the target plus the target's
    current available-resource presence. When the sender already has `to`
    (e.g. mutual `both`), the outbound rule leaves the sender's item unchanged
    and the auto-approved `subscribed` yields `deliver = 0`, so the stanza
    produces no output at all: nothing is delivered to the contact's resources
    and no `subscribed`/presence reply is sent. Only an out-of-sync state
    where the target has `from` but the sender lacks `to` follows the
    generated `subscribed`/push/presence path. A normal (non-auto-approved)
    `subscribe` when the sender already has `to` leaves the sender's item
    unchanged (no sender push); the request is delivered to the contact only
    when the contact does not already have a pending request from the sender
    (and does not already have `from`, which auto-approves it).
  - **Pending inbound:** a delivered `subscribe` request is stored in
    `roster_pending_in` and re-delivered only when the account next sends
    initial presence, once per pending row per newly available resource, as a
    minimal generated `<presence type='subscribe' id='mdg-presence-<n>'/>`
    without the original `status`/extensions (schema stays v3). Approval,
    denial, inbound `unsubscribe`, roster removal and self-subscription clear
    the row.
  - **Self-subscription:** `subscribe` to the own bare/full JID creates or
    updates the self item to `both`; `subscribed` converts `ask` into `to`;
    `unsubscribe`/`unsubscribed` clear `to`/`from`/`ask` and any self pending
    row; no presence stanzas are emitted, only roster pushes when changed.
  - **Roster removal side effects:** removing an item runs the subscription
    effects in the same write transaction. A sender `to` bit applies the
    inbound `unsubscribe` rule to the contact (clearing the contact's `from`
    bit and the contact-side pending-in row for the sender); a sender `ask`
    bit applies the same inbound `unsubscribe` rule (clearing the contact-side
    pending-in row, and the `from` bit too if an out-of-sync contact had it
    set). Each of those steps, when delivered, emits generated `unsubscribe`
    to the contact's available resources, pushes the contact's item if
    visibly changed, and, when the contact's pre-step `from` bit was 1, emits
    generated unavailable from each contact available resource to the
    sender's available resources. A sender `from` bit emits generated
    unavailable from each sender available resource to the contact's available
    resources, then generated `unsubscribed` to the contact when delivered,
    then pushes the visibly changed contact item. A pending inbound request
    clears its row and denies the request with generated `unsubscribed` when
    delivered, then pushes the visibly changed contact item. Remote contacts,
    local bare JIDs that are not active accounts (absent or disabled), and
    the self item get only the roster result IQ and remove pushes.
  - **Atomicity and budgets:** presence and subscription handling changes no
    live or store state until all reads and `xa_account_exists` lookups
    succeed and the transaction commits. Roster writes on the presence path
    are measured against the roster item/query budgets inside the transaction:
    overflow rolls back and answers `cancel`/`resource-constraint`; store or
    account-lookup failure rolls back and answers
    `wait`/`internal-server-error`, with no broadcast or push besides the
    error. Pre-approval (`approved` attribute / RFC 6121 §3.4) is unsupported,
    a client-set `approved` roster attribute is ignored, and a `subscribed`
    with no pending inbound request is ignored.
- **Budgets and staging:** roster name and group limits apply to raw bytes
  (1024 each) and at most 64 distinct groups; serialized output is additionally
  bounded: an `<item xmlns='jabber:iq:roster' …>` must fit 8192 bytes and the
  full `<query xmlns='jabber:iq:roster'>` 32768 bytes. A set/add that would
  exceed the item or query budget is rolled back and answered with
  `wait`/`<resource-constraint/>` (no pushes, roster unchanged); a get whose
  stored roster still exceeds the query budget (only reachable by out-of-band
  database edits) is answered with `wait`/`<internal-server-error/>` plus an
  error log, never a partial roster. Presence stanzas are bounded by
  `MDG_PRESENCE_XML_MAX` (32768 bytes) after `from`/`to` normalization;
  rewriting those JIDs adds at most about 6 KiB, leaving headroom in the
  staging buffer, and generated roster pushes are bounded by the roster item
  budget. Message stanzas are bounded by `MDG_MESSAGE_XML_MAX` (32768 bytes)
  before the fixed server stanza-id/delay additions; offline drain batches are
  sized so a sub-16 KiB connection buffer plus one batch fits the staging
  buffer. Each connection encodes into an XmppConnection staging buffer that
  starts at 4 KiB (`MDG_SRV_XM_OUT_INIT`) and grows on demand up to 64 KiB
  (`MDG_SRV_XM_OUT_CAP`); a stanza that still does not fit is dropped with an
  error log by `mdg_conn_deliver` instead of closing the recipient. The
  per-connection receive buffer starts at 4 KiB (`MDG_SRV_IN_INIT`) and grows
  on demand up to 16 KiB (`MDG_SRV_IN_CAP`); the output queue starts empty and
  allocates chunks on demand (`MDG_SRV_OUT_INIT` 4 KiB minimum) up to 256 KiB
  (`MDG_SRV_OUT_CAP`) total, so a pending send only pins its own chunk.
- **Limits:** `MDG_LOCALPART_MAX` 1024, `MDG_DOMAIN_MAX` 1024,
  `MDG_RESOURCE_MAX` 1024 (resources limited to 1023 bytes), `MDG_PATH_MAX`
  1024, `MDG_JID_MAX` 3073; roster `MDG_ROSTER_NAME_MAX` 1024 bytes,
  `MDG_ROSTER_GROUP_MAX` 1024 bytes, `MDG_ROSTER_GROUPS_MAX` 64,
  `MDG_ROSTER_ITEM_XML_MAX` 8192 bytes, `MDG_ROSTER_QUERY_XML_MAX` 32768
  bytes; MAM preferences `MDG_MAM_PREFS_MAX_JIDS` 64 per list and
  `MDG_MAM_PREFS_XML_MAX` 32768 bytes serialized; disco results
  `MDG_DISCO_XML_MAX` 32768 bytes; presence
  `MDG_PRESENCE_XML_MAX` 32768 bytes and
  `MDG_PRESENCE_DIRECTED_MAX` 1024 directed targets per resource; message
  `MDG_MESSAGE_XML_MAX` 32768 bytes; offline drain low water
  `MDG_SRV_OFFLINE_LOW_WATER` 16 KiB (16384 bytes), batch
  `MDG_SRV_OFFLINE_BATCH_ITEMS` 16 items and `MDG_SRV_OFFLINE_BATCH_BYTES`
  24576 bytes (24 KiB); receive buffer starts at 4 KiB and grows to
  `MDG_SRV_IN_CAP` 16 KiB, output is a chunked queue allocated on demand up
  to `MDG_SRV_OUT_CAP` 256 KiB total; XmppConnection staging starts at
  `MDG_SRV_XM_OUT_INIT` 4 KiB and grows on demand to `MDG_SRV_XM_OUT_CAP`
  64 KiB.

The skeleton design document
[`../Research/2026-12-26-madrigal-skeleton-design.md`](../Research/2026-12-26-madrigal-skeleton-design.md)
is the reference for the base behavior specification and roadmap; the roster
slice is specified in
[`../Research/2026-12-26-madrigal-roster-design.md`](../Research/2026-12-26-madrigal-roster-design.md);
the presence and subscription slice is specified in
[`../Research/2026-12-27-madrigal-presence-design.md`](../Research/2026-12-27-madrigal-presence-design.md)
(plan: [`../Research/2026-12-27-madrigal-presence-plan.md`](../Research/2026-12-27-madrigal-presence-plan.md)),
and the 1:1 messaging and offline archive slice is specified in
[`../Research/2026-12-27-madrigal-messaging-design.md`](../Research/2026-12-27-madrigal-messaging-design.md)
(plan: [`../Research/2026-12-27-madrigal-messaging-plan.md`](../Research/2026-12-27-madrigal-messaging-plan.md)).
The roster IQ slice, durable roster and message store (schema v5), local
presence and subscription flows, local 1:1 messaging with offline archive,
MAM (`urn:xmpp:mam:2`) with XEP-0441 preferences, core MUC and
server/account/MUC service/room service discovery are implemented; see the
MAM preferences and service discovery design
[`../Research/2026-12-29-madrigal-mam-prefs-disco-design.md`](../Research/2026-12-29-madrigal-mam-prefs-disco-design.md)
(plan: [`../Research/2026-12-29-madrigal-mam-prefs-disco-plan.md`](../Research/2026-12-29-madrigal-mam-prefs-disco-plan.md)).
Later slices cover S2S, virtual hosting,
sharding worker state, io_uring/IOCP proactor backends, packaging, policy
enforcement, pre-approval, offline presence and more.
