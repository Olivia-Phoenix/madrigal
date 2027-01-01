# AGENTS.md — madrigal

When the user says "the madrigal codebase", that means all the Madrigal-related
repos in this workspace — `madrigal` plus the sibling projects it builds on
(`XmppConnection`, `StanzaParser`, `StanzaGenerator`, `xmpp-auth`, `xmpp-crypto`,
`xmpp-i18n`, `xmpp-persistence`, `xmpp-platform`, `xmpp-sqlite`, `op_hashtable`,
`regionq`, `xmpp-build`) - but **not** vendored third-party dependencies (the
vendored SQLite amalgamation under `xmpp-sqlite`, or provisioned libraries such
as mbedTLS/Expat).

C11 + CMake XMPP chat server (binary `madrigald`, core static library
`madrigal_core`, C prefix `mdg_`, MIT + NO CLAUDE (MITNC-1.0)); local-only repo, no remote;
all commits reach `main` via fast-forward from a verified branch/worktree (see
the system-level `AGENTS.md`). Built on `XmppConnection`, `xmpp-auth`, `xmpp-platform`
(proactor), `xmpp-i18n`, `xmpp-persistence`, `op_hashtable`, `regionq` and
transitively `xmpp-sqlite`/`xmpp-crypto`/Stanza libs; current slices are the c2s skeleton,
the RFC 6121 roster store/IQ slice, local presence/subscription flows, local
1:1 messaging with a durable offline archive, MAM (`urn:xmpp:mam:2`) queries
with XEP-0441 preferences, core MUC (XEP-0045) and XEP-0030 service discovery
for the server, own account, MUC service and active rooms.
Sibling subprojects are added with
`XM_BUILD_TESTS`/`XM_BUILD_FUZZERS`/`XA_BUILD_TESTS`/`XP_BUILD_TESTS`/
`XMP_BUILD_TESTS`/`RQ_BUILD_TESTS` OFF via `XMPP_CONNECTION_DIR`,
`XMPP_AUTH_DIR`, `XMPP_PLATFORM_DIR`, `XMPP_PERSISTENCE_DIR`,
`XMPP_REGIONQ_DIR` (defaults `../XmppConnection`, `../xmpp-auth`,
`../xmpp-platform`, `../xmpp-persistence`, `../regionq`); `xmppconnection`,
`xmpp_auth`, `xmpp_platform`, `xmpp_i18n`, `op_hashtable`, `xmpp_persistence`
and `regionq` are linked PRIVATE.

- **Layout:** `src/main.c` (CLI dispatch), `mdg_settings.[ch]` (key/value file
  parser, settings source vtable, typed `mdg_config`), `mdg_log.[ch]`,
  `mdg_auth.[ch]` (auth DB open/readiness, SCRAM lookup glue),
  `mdg_cli.[ch]` (run/bootstrap/account subcommands and CLI account ops),
  `mdg_jid.[ch]` (canonical JIDs, resource validation/generation),
  `mdg_stanza.[ch]` (`sp_node`->`sg_node`
  conversion, deep clones, presence/IQ/message error builders, stored-stanza
  serialize/parse, direct-child removal, `stanza-id`/`delay` append helpers,
  serialized-size check; internal arena-backed builders `mdg_sg_from_sp_a`/
  `mdg_sg_copy_with_a`/`mdg_sg_iq_error_a` and arena node helpers allocate all
  nodes/attrs/children/strings with `rq_alloc` from a caller arena),
  `mdg_out.[ch]` (ordered `{conn, sg_node}` output list shared by server
  handlers, geometric capacity growth; heap/arena/shared ownership modes with
  `mdg_out_init_arena`/`mdg_out_init_shared`, range-checked `mdg_out_add`, and
  `mdg_out_free` destroying the arena or releasing the shared ref;
  `mdg_server_dispatch_stanza` is the single shared stanza-dispatch path used
  by direct and worker state-owner modes),
  `mdg_conn.h` (opaque `mdg_conn_token` alias used in `mdg_session.conn`,
  `mdg_out_item.conn` and `mdg_route_result.target_conn`; state/handler code
  never dereferences it), `mdg_delivery.[ch]` (transport delivery boundary:
  direct `mdg_delivery_sink` maps registered opaque tokens to transport handles
  via `op_hashtable`, delivers `mdg_out` items in order, and skips stale/unknown
  tokens; `mdg_delivery_batch_build` builds one frozen `rq_shared` delivery
  arena with per-worker slices of deep-copied `sg_node` trees),
  `mdg_thread.[ch]` (internal joinable-thread/sleep wrapper),
  `mdg_acceptor.[ch]` (raw listen sockets + acceptor thread in worker mode,
  handing accepted sockets to workers via `mdg_worker_post_open`),
  `mdg_worker.[ch]` (worker thread owning an `xp_io` loop, plain SPSC mailbox
  rings for `CONN_OPEN`/control/delivery/state events, dedicated wakeable
  `bind_resp_ring` for the bounded bind wait, local connection table,
  `xp_io_adopt_stream` adoption; with `mdg_worker_configure_xm` the adopted
  connection runs the real XmppConnection TLS/STARTTLS/SASL-SCRAM/stream/bind
  transport adapted from direct `mdg_conn` with thread-safe `xa_db` secret
  lookup; `XM_EV_STANZA` copies the parsed `sp_node` tree into an exact-sized
  arena (`MDG_WM_STANZA_F_SP_ONLY`) and forwards it to the state owner;
  without configure_xm the raw read-discard fallback remains for unit tests;
  delivery sends via `xm_send_stanza` when configured and serialized callback
  otherwise; workers pull bounded offline batches via
  `MDG_WM_DRAIN_START` when outbound pending is below low water;
  stale-connection dropping, stats), `mdg_state_owner.[ch]`
  (wakeable state-owner/control loop, worker ring draining, cross-thread
  request-stop via flag+`xp_io_wake`, `MDG_WM_DELIVERY` dispatch through
  `mdg_state_owner_queue_out` with per-worker FIFO pending queues that retry
  on every loop iteration/bounded timeout and never drop slices on a full
  worker ring, connection-ownership table routing opaque conn-id tokens to
  workers/users; MUC locked-room sweep is submitted from the state-owner tick
  only when no async write is pending and the write gate has no queued
  actions (otherwise skipped/rescheduled), with outputs through frozen
  delivery batches and worker-local socket timers staying on workers; M6
  worker session-end/global-unavailable leave-all uses a timeout-disabled
  per-room `MUC_LEAVE_BG` chain and a state-owner-only closing-session table
  (opaque conn id + serial + full JID, raw session pointer never in async
  payload/op_ctx) that defers presence session-end/registry release/free/conn
  unregister until the chain completes, idempotent for duplicate close and
  supersede/rebind with MUC outputs before final presence; direct `workers=1`
  timer sweep and synchronous leave-all stay unchanged), `mdg_async.[ch]`, `mdg_async_ops.h`, `mdg_async_wire.[ch]`,
  `mdg_roster_async.[ch]` (Phase 4.2/4.3 Task 1 state-owner async DB service
  glue: borrowed persistence handle + one xmp_async service/consumer in
  worker/mailbox mode only, reader_threads=1, completion wake = xp_io_wake on
  the state-owner loop; generic op-descriptor framework `mdg_async_ops.h`
  defines `mdg_async_kind` (including `MUC_CONFIG`/`MUC_ARCHIVE`/`MUC_LEAVE_BG`/
  `MUC_SWEEP` kinds; `MUC_CONFIG` registered in M2, `MUC_ARCHIVE` and
  `MUC_LEAVE_BG` in M3, `MUC_SWEEP` in M5), ordering keys
  `mdg_async_key` (`GLOBAL`/`ACCOUNT`/`ROOM`/`ARCHIVE`, max 4; account/room
  exact value match, zero-length `ARCHIVE` matches only `ARCHIVE`, global or
  zero-key write blocks all), `mdg_async_pending_view` (token, kind, conn,
  session serial, bare/full,
  op_ctx, expired/detached flags, cloned root) and `mdg_async_op_desc` (service
  op, request/response caps, timeout_enabled, exec, continue_completion with
  `reply_allowed`, on_timeout); requests carry a validated generic envelope
  (kind/reserved/payload_len) + bounded payload; `mdg_async_submit_write`
  returns OK/BUSY/ERROR and takes op_ctx/free_op_ctx ownership only on OK;
  pending table keyed by unique completion token holds opaque conn id +
  session serial + bare/full snapshot + cloned root + keys/flags/deadline
  (never a raw mdg_session pointer); completion validates live session
  serial/full JID; reads drop on timeout/close as in 4.2; writes keep the
  pending entry/keys/op_ctx through completion (timeout marks expired and
  calls on_timeout once, `timeout_enabled == 0` skips timeout entirely,
  conn_dropped marks detached and drops deferred stanzas; late completion runs
  continue_completion with reply_allowed=0 then frees op_ctx and releases
  keys); `mdg_async_writes_pending` and `mdg_async_keys_blocked` feed the Task
  2 write gate; `MDG_TEST_HOOKS`-only `mdg_async_test_fail_next_submit(count)`
  forces the next submit(s) to fail without creating pending entries, and the
  Phase 4.3 sync-write tripwire (`MDG_NOTE_SYNC_WRITE()` no-op in production,
  `mdg_async_test_note_sync_write/count/reset` in test builds) counts
  synchronous handler `xmp_write_begin` sites (MUC via `muc_sync_write_begin`
  wrappers; presence/roster/message/MAM inline wrappers; MUC startup restore is
  intentionally excluded). `mdg_server` logs
  `mdg_test_hook sync_writes=<n>` before `stopped` when test env
  `MDG_TEST_LOG_SYNC_WRITES=1`, proving worker-mode writes stay async while
  direct mode remains synchronous; optional
  `muc`, `session_current`, and `session_leave_done` (M6 deferred session
  release callback)
  callbacks plus getters/forwarders let MUC continuations resolve live MUC and
  session state on the state owner; unknown/duplicate completion tokens are ignored;
  `mdg_async_wire.[ch]` provides bounded little-endian u32/u64 and
  length-prefixed string/bytes pack/unpack with overflow/truncation rejection
  and no partial put; `mdg_roster_async.[ch]` owns the roster-get descriptor
  and moved bounded response codec (same exported `mdg_async_roster_*`
  wrappers, 128 KiB cap, over-budget marker) plus the Task 4 non-remove roster
  set descriptor and bounded request/response codec (request header + owner/
  contact/name + <=64 groups; response header outcome/item_fits/query_fits +
  stored item DTO; `MDG_ASYNC_ROSTER_SET_RESPONSE_CAP` 64 KiB; account key;
  continuation result + active owner-session pushes via frozen delivery, with
  expired/detached initiator output suppressed but other active resources
  still pushed; timeout/detach/duplicate handling); bounded per-connection
  deferred-stanza FIFO (64 stanzas / 512 KiB) preserves exact per-connection
  response order; shutdown/destroy drops pending/deferred state and frees
  op_ctx without emitting replies. Production worker mode submits all
  persistence writes through async descriptors (MAM prefs set, non-remove
  roster set, presence subscription/denied-probe and roster remove side
  effects, message archive, offline take, MUC join/create/leave/config/admin/
  subject/groupchat archive/sweep and session-end background leave chain) plus
  roster get reads; direct `workers=1` mode remains synchronous),
  `mdg_mam_async.[ch]` (Phase 4.3 Task 3 MAM prefs set async
  descriptor + bounded mdg_aw codec: 16-byte request/response headers, owner
  JID, sorted/deduped always/never lists <=64 each, response cap
  `MDG_ASYNC_MAM_PREFS_RESPONSE_CAP` 128 KiB; exec is a write txn via shared
  `mdg_mam_prefs_set_txn`, continuation builds byte-identical result IQ/error
  via shared prefs builders; timeout/late/detached suppression; submit failure
  maps `wait`/`internal-server-error`; state-owner precheck validates/parses
  and measures canonical prefs synchronously without DB before submit with
  `acct` account key), `mdg_write_gate.[ch]` (Phase 4.3 keyed state-owner
  write-ordering gate: `mdg_async_keys_blocked` matches ACCOUNT/ROOM exact
  values, zero-length ARCHIVE against ARCHIVE, and zero-key/GLOBAL pending
  writes against every query; `mdg_write_keys_for_stanza` returns sender
  account + addressed bare account/room (deduped, max 4) plus `ARCHIVE` for
  MAM IQs with a direct `urn:xmpp:mam:2` `query`/`metadata`/`prefs` child;
  `mdg_write_keys_for_event` adds occupied-room keys from
  `mdg_muc_session_room_keys` for close/ready/drain/session-end (`root ==
  NULL`) and non-MUC global unavailable presence, collapsing >4 keys to one
  `GLOBAL`; `mdg_write_keys_for_bind` returns the unbound `acct` key
  (`authcid@domain`); worker gate events (stanza/close/ready/drain/bind) use
  these helpers; while no action is queued, events with unblocked keys
  dispatch even while another key's write is pending, but once any action is
  queued every later action is deferred and replay is strict FIFO-prefix
  (stopping at the first blocked head and immediately after an action submits
  a write); bounded FIFO 256 actions / 1 MiB; overflow fails closed by
  returning error, marking offending conn for close after pending writes clear
  and dropping only that conn's queued actions; action ownership held until
  replay/drop/destroy via free_action;
  `mdg_state_owner_take_event_arena()` lets `on_event` transfer a deferred
  worker arena to the gate without copying. `mdg_server` worker mode creates
  the gate without any global mode; blocked CONN_CLOSE early-detaches the
  async conn and blocked BIND_REQ early-detaches a superseded old conn, while
  bound close/ready/drain events carry occupied-room keys; MUC sweep is
  skipped/rescheduled while writes or gate actions are pending, completions/
  timeouts still poll, pending overflows close offending conns via worker
  close requests, and replay runs when writes clear. Direct `workers=1` mode
  creates no gate and is unchanged), `mdg_worker_msg.[ch]` (internal Phase 3 worker wire protocol: arena-allocated
  `mdg_wm` envelopes for `CONN_OPEN`/`CONN_READY`/`STANZA`/`CONN_CLOSE`/`BIND_REQ`/
  `BIND_RESP`/`DELIVERY`/`DRAIN_START`/`STOP` with opaque `uint64_t` connection
  ids, worker index, strict size/offset/count validation, socket-take and
  shared-delivery release helpers; `mdg_wm_test_fail_alloc_after` is
  `MDG_TEST_HOOKS`-only), `mdg_registry.[ch]` (session reserve/commit/
  cancel/release/supersede over `op_hashtable`, plus a bare-JID index for
  `mdg_registry_visit_bare`),
  `mdg_roster.[ch]` (roster IQ handler, exported result/push/budget helpers,
  serialized-size budgets, removal delegation; handler responses build in an
  arena sized from `MDG_ROSTER_QUERY_XML_MAX` + overhead while exported
  helpers/presence pushes keep heap mode; `mdg_roster_is_async_get` identifies
  valid empty-query gets and `mdg_roster_build_result_a` builds the arena
  result for the async continuation; `mdg_roster_parse_set` shares exact
  validation/reasons, `mdg_roster_is_async_set` identifies valid non-remove
  sets while malformed/remove stay sync, `mdg_roster_set_txn` shares
  `xmp_roster_set` + item/query budget checks + rollback outcome with sync,
  and `mdg_roster_push_item_filtered` excludes a stale conn token when a
  timed-out/detached initiator must not get pushes),
  `mdg_mam.[ch]` (XEP-0313 MAM handler for the requester's own archive:
  `query` search with `jabber:x:data` filters + RSM + `flip-page`, form
  discovery and archive-metadata `get`s, `<result>`/`<forwarded>`/`<delay>`
  messages and `<fin>`, 48 KiB response cap with paging-aware truncation;
  responses build in an arena sized from `MDG_MAM_RESPONSE_XML_MAX` + overhead;
  XEP-0441 `<prefs/>` get/set backed by `xmp_mam_prefs_get/set`; exported
  canonical prefs spec/parse/measure/result helpers and shared
  `mdg_mam_prefs_set_txn` used by sync and async paths (`mdg_mam_is_prefs_set_request`
  identifies worker-mode set requests); dispatched before roster for
  `urn:xmpp:mam:2` `query`/`metadata`/`prefs` children; user-archive form
  includes `include-groupchat`; room-archive entry `mdg_mam_handle_archive`
  takes the archive id, wire `from` and room mode),
  `mdg_disco.[ch]` (XEP-0030 service discovery: `mdg_disco_is_query`,
  `mdg_disco_handle_server` for the configured local server domain and the
  requester's own bare account with exact identity/feature/item sets,
  `<feature var/>` order and sorted active-resource items via
  `mdg_registry_visit_bare`; `mdg_disco_handle_muc` for the MUC service
  identity/features, sorted active-room items via
  `mdg_muc_visit_active_rooms`, and active-room info features + roominfo form
  via `mdg_muc_room_view_get`; `MDG_DISCO_XML_MAX` 32768-byte result cap;
  results/errors build in an arena sized from that cap + overhead),
  `mdg_muc.[ch]` (XEP-0045 core MUC slice: RAM rooms/occupants over the
  persistence room store, locked-room lifecycle with 60 s sweep timer,
  presence join/create/leave/nick change, owner `muc#owner` config and
  destroy, admin `muc#admin` lists and moderation deltas, groupchat
  reflection with room archive + per-bare user-archive mirrors, subject
  changes, room MAM delegation to `mdg_mam_handle_archive` after access
  checks, read-only `mdg_muc_room_view_get`/`mdg_muc_visit_active_rooms` for
  active rooms, service/room disco delegation before legacy room IQ handling,
  session-end leave-all and shutdown 332 presences; shared `mdg_muc_config`,
  `mdg_muc_admin_item`, `mdg_muc_room_dto`, archive/subject request/response
  DTOs and pure transaction helpers (`mdg_muc_room_claim_txn`,
  `mdg_muc_activate_txn`, `mdg_muc_reconfigure_txn` single-tx configure +
  conditional destroy, `mdg_muc_destroy_txn`, `mdg_muc_admin_aff_txn`,
  `mdg_muc_leave_destroy_txn`, `mdg_muc_groupchat_archive_txn`,
  `mdg_muc_subject_archive_txn`, `mdg_muc_sweep_txn`, plus M5
  `mdg_muc_sweep_snapshot`/`mdg_muc_sweep_apply_async` candidate snapshot and
  generation-guarded RAM-only apply for async completion; M6
  `mdg_muc_session_leave_plan` (RAM-only leaves to sync_out, destroy-needed
  occupied rooms snapshotted in order), `mdg_muc_leave_bg_apply_async`
  (background locked/empty destroy outputs + generation guard) and
  `mdg_muc_leave_bg_fail_safe` (no-output RAM drop); M4 adds test-hook
  rollback phase control to `mdg_muc_groupchat_archive_txn`) plus shared groupchat
  base/parse/blob builders; reconfigure combines config and final-empty/victim-
  empty destroy in one transaction so failure rolls back with no RAM/output
  change; RAM rooms track monotonic `gen` and claim lock deadline copied on
  add and cleared on activation; test hooks `mdg_muc_test_room_gen`/
  `mdg_muc_test_bump_room_gen`/`mdg_muc_test_room_lock_deadline`;
  `mdg_muc_session_room_keys` emits deduped occupied `ROOM` keys for a session
  and returns `SIZE_MAX` on cap overflow for GLOBAL collapse),
  `mdg_muc_async.[ch]` (Phase 4.3 M2–M6 MUC async writes: `mdg_async_desc_muc_config`
  with bounded mdg_muc_cfg_request/response codecs for `ACTIVATE`,
  `RECONFIGURE`, `OWNER_DESTROY`, `CANCEL_DESTROY`, `ADMIN_AFF`, `ADMIN_ROLE`,
  `JOIN_CREATE` and `CLIENT_LEAVE` including admin item arrays/config/destroy
  snapshot/room DTOs and join lock-time fields; `mdg_async_desc_muc_archive`
  for SUBJECT (`room/archive/gen/whois/ts/base-blob/subject` request and
  `outcome/room_uid/changed` response) and GROUPCHAT (`room/archive/gen/whois/
  ts/body/base-blob/distinct-bares` request and `outcome/room_uid/leaf-count/
  leaf-bare+uid map` response, bounded caps, `muc_archive` gate selector);
  timeout-disabled `mdg_async_desc_muc_leave_bg` for active-empty leave,
  detached join-create compensation and M6 background leave chain
  (`mdg_muc_async_leave_all`: RAM-only leaves sync, destroy-needed rooms
  chained one op at a time with per-chain deduped `ACCOUNT` + queued `ROOM`
  keys or single `GLOBAL` when >4 keys, fail-safe RAM drop on submit/exec
  failure, outputs via frozen delivery, optional `defer_release` invokes
  `mdg_async_session_leave_done` once after the last room); M5 adds timeout-disabled global-key
  `mdg_async_desc_muc_sweep` (`muc_sweep` gate, bounded request/response
  header codecs, exec `mdg_muc_sweep_txn`, commit-only continuation emitting
  destroy presences/dropping only matching live expired candidates, wrapper
  `mdg_muc_async_sweep` with candidate `op_ctx` snapshot); exec runs shared MUC txn helpers on the
  writer (`muc_join`/`muc_leave`/`muc_config`/`muc_owner_destroy`/
  `muc_cancel_destroy`/`muc_admin`/`muc_subject`/`muc_archive`/`muc_leave_bg`/
  `muc_sweep` gate selectors), single-tx Q2 reconfigure destroy, single-tx subject+room
  archive row and single-tx groupchat room row + per-distinct-bare user mirror
  rows with committed room/leaf UIDs (including test-hook rollback phases);
  M3/M4 state-owner helpers in `mdg_muc.[ch]` (`mdg_muc_prepare_presence`,
  `mdg_muc_join_apply_async`, locked/active-empty leave apply, subject and
  groupchat prepare/apply) keep validation and RAM-only paths sync, route
  valid join/create, locked/active-empty leave, subject and groupchat body
  archive writes async, create rooms with compensation destroy when the
  initiator session is gone, and never sync-write fallback on submit failure;
  state-owner wrappers validate owner/admin IQ writes and MUC presence/message
  writes (`mdg_muc_async_handle_iq/presence/message`), fallback sync for
  validation/read-only/plain/subject-or-body-less paths, and submit with
  `ROOM` + `ACCOUNT` (archive adds `ARCHIVE` key) keys; continuation guards
  room `gen`, applies committed RAM config/victim/destroy/occupant/subject
  mutations, fans out groupchat leaf copies to current room occupants using
  the committed leaf UID map (missing-map recipients skipped, multiple
  resources share the bare leaf UID, sender gets own leaf copy) and emits exact
  sync order (IQ result, 110+201/110/100 join presences, leave/destroy
  presences, subject/groupchat broadcasts, both archive rows) via frozen
  delivery, suppresses stale initiator conn output on timeout/detach/
  superseded while keeping shared other-occupant side effects, timeout emits
  mapped presence/message/IQ wait+internal errors once; duplicate late
  completion ignored and op_ctx freed once; server worker MUC presence/message/
  IQ dispatch branches route through the wrappers and only fall back to the
  sync handler for validation/read-only/RAM-only no-write paths; submit
  failures always map errors and never call a sync write, and test builds log
  an error if a worker-mode MUC fallback reaches a synchronous write (covered
  by the `MDG_TEST_LOG_SYNC_WRITES=1` tripwire); direct `workers=1` unchanged),
  `mdg_presence.[ch]` (RAM-only per-session presence state, RFC 6121 presence
  rules and Appendix A subscription transitions, pending re-delivery, removal
  side effects, directed target list with geometric vector growth and a hashed
  membership set above 32 targets, read-only target/status queries
  `mdg_presence_bare_targets` (MOST/ALL) and
  `mdg_presence_session_status`; shared pure transaction/DTO helpers
  `mdg_presence_self_sub_txn`, `mdg_presence_pair_sub_txn`,
  `mdg_presence_denied_probe_txn`, `mdg_presence_remove_txn`/`_tx_prechecked`
  plus `mdg_presence_*_output` builders and state-owner
  `mdg_presence_prepare_async` used by both sync and async paths, no
  registry/presence RAM reads on the writer thread),
  `mdg_presence_async.[ch]` (Phase 4.3 Task 5 presence subscription/denied-probe
  and roster-remove async descriptor `MDG_ASYNC_KIND_PRESENCE_SUB` +
  bounded codec: 24-byte request header op/kind/contact_active + sender/contact
  bare + root id, 64 KiB request cap; 32-byte response header + contact bare +
  optional final sender/contact item DTOs + up to four remove step snapshots/
  flags, `MDG_ASYNC_PRESENCE_RESPONSE_CAP` 160 KiB; account keys
  `acct:<sender bare>` + `acct:<contact bare>` deduped for self; exec runs
  pure tx helpers on the writer, continuation builds exact sync outputs after
  commit from current presence/registry state and suppresses stale initiator
  conn token output while still emitting contact/other-resource side effects;
  timeout emits one mapped error and late completion suppresses initiator
  duplicate; duplicate tokens ignored; op_ctx freed once; wrapper
  `mdg_presence_async_handle` falls back to sync for authorized/read-only
  probes and validation paths; `mdg_roster_async_remove` handles valid remove
  sets),
  `mdg_message.[ch]` (message validation, RFC 6121 §8.5 routing,
  preference-gated two-account archiving in one write transaction, offline
  store including hidden denied rows and bounded offline delivery step; shared
  state-owner analysis `mdg_message_prepare_plan`, pure `mdg_message_archive_txn`
  (prefs/roster evaluation, uid generation, visible/plain blobs, append),
  `mdg_message_archive_output` post-commit current-session delivery builder,
  `mdg_message_offline_take_txn` shared open-tx take step and
  `mdg_message_offline_build_output` delay/hidden/corrupt builder used by both
  sync and async paths),
  `mdg_message_async.[ch]` (Phase 4.3 Task 6 message archive descriptor
  `MDG_ASYNC_KIND_MESSAGE_ARCHIVE` + bounded mdg_aw codec: 32-byte request
  header msg_type/has_resource/offline/ts + sender/contact bare/full JIDs +
  body + normalized stanza bytes, 256 KiB request cap; 16-byte response header
  outcome/flags + sender/recipient uid DTO, 8 KiB response cap; account keys
  `acct:<sender bare>` + `acct:<target bare>` deduped for self; exec runs the
  shared archive txn, continuation re-resolves current registry/presence
  targets, builds exact sync archived/plain/offline outputs after commit,
  suppresses stale detached initiator conn token output while target delivery
  still applies, maps failures to `wait`/`internal-server-error`, timeout emits
  one error and late completion suppresses duplicate initiator error; wrapper
  `mdg_message_async_handle` falls back to sync for plain/non-archive and
  validation paths; offline-take descriptor
  `MDG_ASYNC_KIND_MESSAGE_OFFLINE_TAKE` timeout_enabled=0, 4 KiB request cap,
  64 KiB bounded page response cap with uid/ts/with_jid/body/stanza bytes,
  `mdg_message_async_offline_take` submits for worker `DRAIN_START`/availability
  triggers, continuation builds delayed messages after commit and updates the
  worker drain pull list via `offline_drain_update` callback, suppress/removes
  detached closes, rollback leaves rows pending and over-cap response rolls
  back before claim), `mdg_router.[ch]` (pure IQ routing/error rules,
  `MDG_ROUTE_SERVER`; forwarded/error stanzas build in a per-result arena
  capped at 1 MiB and freed by `mdg_router_result_free`), `mdg_server.[ch]` (listeners, transport-owned `mdg_conn` connections registered under generated opaque tokens in the direct `mdg_delivery_sink`; state/session handlers still run inline on the single thread, with all `mdg_out`/router result delivery going through the sink; in `workers=1` direct mode one caller-thread loop as before, in `workers>=2` mailbox mode an acceptor thread hands raw sockets to N worker threads on their own `xp_io` loops and the caller thread runs the wakeable state-owner/control loop with the stop handler; workers run real TLS/STARTTLS, SASL/SCRAM lookup, stream/bind and close; state owner handles BIND_REQ on its thread (registry bind/supersede/old-worker CONN_CLOSE), binds reply on the worker's dedicated wakeable response ring, activates sessions on CONN_READY, cleans up sessions/MUC/presence on CONN_CLOSE; worker stanza events forward arena-copied sp_node trees to the state owner which runs the same `mdg_server_dispatch_stanza` path as direct mode (MUC/oversize/presence/message/router/server IQs), all outputs via frozen delivery batches with pending-queue backpressure, and offline drain uses worker-pulled bounded batches via DRAIN_START; MUC locked-room sweep runs on the state-owner tick (direct-mode timer unchanged for workers=1); transport
  glue, message/presence/roster dispatch, session-end presence, bounded
  offline drain, drain/shutdown, XmppConnection staging that grows from 4 KiB
  to 64 KiB on demand; receive buffer grows from 4 KiB to 16 KiB on demand and
  the output queue allocates chunks on demand up to 256 KiB total). Tests in `tests/`
  (`mdg_unit_*.c`, `mdg_it_*.c`, `mdg_test_client.[ch]`,
  `mdg_test_support.[ch]`, `certs/` fixtures for `example.test` with test-only
  keys). Test-only `mdg_test_template.[ch]` builds seeded auth / migrated
  persistence SQLite templates once per process and copies them per fixture.
  `bench/bench_registry.c` is the black-box registry benchmark;
  `bench/bench_server.c` is the black-box server harness (spawns `madrigald`
  and drives real TLS/SCRAM clients through login churn, concurrent login
  batch, presence fan-out, sequential/pipelined and multi-pair archived
  messaging, offline drain, MUC groupchat/config workload
  (`--muc-iters N`, default 0; one active persistent room over `--clients` members,
  rotating groupchat senders, interleaved owner form get/config set and
  join/leave cycle, reports `muc_groupchat count/total_ms/msgs_per_s/p50/p95/
  p99_ms/server_cpu_ms`), per-connection memory and server CPU time;
  `--workers` spawns multi-process worker clients for clean server-side login
  and per-worker presence fan-out ceilings; `--db-sync full|normal` selects the
  benchmark server `db_sync` mode);
  `bench/bench_recipient_list.c`, `bench/bench_directed_list.c` and
  `bench/bench_out.c` are GCC/Clang-only microbenchmarks of the presence
  `recipient_list` helpers, the directed target list helpers and the `mdg_out`
  append list (all built only with `-DMDG_BUILD_BENCHMARKS=ON`, not registered
  with CTest).
- **Presets/options:** `linux-debug`, `linux-release` (asserts on), `linux-asan`,
  `linux-tsan` and `win-debug`; no
  `linux-fuzz`. All presets set `MDG_WARNINGS_AS_ERRORS=ON`; `MDG_WARNINGS` and
  `MDG_BUILD_TESTS` default ON (tests ON only at top level);
  `MDG_BUILD_BENCHMARKS` defaults OFF. Windows gets
  `ws2_32`/`bcrypt` through `xmpp_platform`. From the repo: `cmake --preset <p>`,
  `cmake --build --preset <p>`, `ctest --preset <p> --output-on-failure`; focused
  adds `-R '^mdg_router$'`. Or run `../xmpp-build/scripts/run-tests.sh` /
  `run-tests.ps1` (`madrigal` is the last runner item).
- **Tests (47):** `mdg_settings`, `mdg_regionq_link`, `mdg_auth`,
  `mdg_cli_it`, `mdg_jid`, `mdg_stanza`, `mdg_worker_msg`, `mdg_delivery`,
  `mdg_worker`, `mdg_registry`, `mdg_roster`,
  `mdg_presence`, `mdg_message`, `mdg_router`, `mdg_mam`, `mdg_disco`,
  `mdg_muc`, `mdg_server_it`, `mdg_routing_it`, `mdg_roster_it`,
  `mdg_presence_it`, `mdg_message_it`, `mdg_mam_it`, `mdg_muc_it`,
  `mdg_disco_it`, `mdg_workers_it`, plus mailbox-mode duplicates
  `mdg_cli_it_mailbox`, `mdg_server_it_mailbox`, `mdg_routing_it_mailbox`,
  `mdg_routing_it_mailbox1w`, `mdg_roster_it_mailbox`,
  `mdg_presence_it_mailbox`, `mdg_message_it_mailbox`, `mdg_mam_it_mailbox`,
  `mdg_muc_it_mailbox`, `mdg_disco_it_mailbox` (same executables run with the
  `MDG_TEST_HOOKS`-only `MDG_TEST_WORKERS=2` / `=1` environment override),
  `mdg_worker_sweep_it` (workers=2 MUC locked-room sweep via state-owner tick
  with test-only `MDG_TEST_MUC_SWEEP_MS`/`MDG_TEST_MUC_LOCK_MS` overrides),
  `mdg_muc_async_verify_it` (M7 tripwire: workers=2 run exercises all MUC
  join/config/admin/archive/subject/leave/cancel/destroy/sweep/close-chain ops
  and asserts `mdg_test_hook sync_writes=0`; direct workers=1 run asserts
  `sync_writes>0` and synchronous behavior; separately registered from the
  async-writes suite),
  `mdg_workers_stress_it` (workers=3 multi-client concurrent login/presence/
  routed messages plus two-room persistent MUC stress with concurrent
  bodies/subjects, config reconfigure, 3-client join/leave churn, keyed
  concurrent-room independence and same-room FIFO under the test gate,
  delivery and SQLite room/archive-row checks and no-error log assertions),
  `mdg_write_gate` (keyed account/room/archive conflict vs unrelated dispatch,
  expired-write same-key blocking, strict FIFO-prefix replay, overflow
  fail-closed conn close/selective drop, stale action skip, stop-on-submit, key
  extraction and archive-key/MAM barrier) and the split async-write suite
  sharing `test_mdg_async_writes_it` by group: `mdg_async_writes_it` (gate,
  MAM prefs set and direct workers=1 synchronous checks),
  `mdg_async_writes_roster_it` (roster/subscription/removal mailbox flows),
  `mdg_async_writes_message_it` (message archive and offline take),
  `mdg_async_writes_muc_it` (MUC config/admin/join/archive/sweep mailbox
  flows), and `mdg_async_writes_keyed_it` (Task 8 keyed regressions:
  concurrent rooms independent, two-connection same-room FIFO, archive key
  blocks MAM only, occupied-room close keys, bind supersede account key,
  four-room leave-chain GLOBAL fallback, timeout-late keys/FIFO/no duplicate
  reply, early-detach close/bind, and FIFO-prefix no overtake). The split keeps
  every CTest target safely below the Windows 60 s timeout; each group runs
  all prior per-handler commit-before-emit/rollback/timeout/detach/supersede
  assertions unchanged, and the synthetic picked-write test now also proves an
  unrelated account's stanza proceeds while the held key blocks same-account
  stanza/close in FIFO order. `mdg_async` / `mdg_async_it` (Phase 4.2/4.3
  Task 1 async DB service: wire
  primitive bounds, codec round-trip/corrupt payload bounds, generic pending
  roundtrip with keys/op_ctx/root, write timeout keeps entry/keys until late
  completion with reply suppression, detach/duplicate/unknown tokens, error/
  cancellation/over-budget/decode error mapping, stale-session drop, deferred
  replay order, timeout and destroy cleanup; mailbox integration with
  `MDG_TEST_HOOKS`-only gate/timeout env hooks `MDG_TEST_ASYNC_GATE` file
  (`<gate>.reached`/`.release`/`.fail`), `MDG_TEST_ASYNC_GATE_OP` op selector
  (`roster_get`/`test_write`/`mam_prefs_set`/`roster_set`/`presence_sub`/
  `roster_remove`/`message_archive`/`message_offline_take`/`muc_config`/
  `muc_owner_destroy`/`muc_cancel_destroy`/`muc_admin`/`muc_join`/
  `muc_leave`/`muc_leave_bg`/`muc_subject`/`muc_archive`),
  `MDG_TEST_ASYNC_SYNTHETIC_WRITE` synthetic
  write stanza trigger and `MDG_TEST_ASYNC_TIMEOUT_MS` proving
  no roster-get response before completion, strict pipelined request ordering
  plus other-connection responsiveness, error/timeout mapping with late
  completion drop, and closed/superseded session safety). `mdg_mam` also
  covers async prefs codec roundtrip/corrupt/oversize, gate rollback, budget
  precheck without a transaction, sync-vs-async byte-identical result,
  late-after-timeout/detach/duplicate/outcome mapping and op_ctx free once.
  `mdg_roster` covers roster set codec roundtrip/corrupt/oversize, sync-vs-async
  exact result/push XML equivalence and push IDs/order, item/query budget
  rollback with unchanged DB/no push, failed completion mapping, expired/
  detached late pushes to other resources, duplicate completion and idempotent
  updates. M3 MUC unit tests cover join/leave/subject codec roundtrip/bounds/
  corrupt, join parity (create, active/DB-only, locked, locked resync,
  outcast, members-only, reserved nick, nick-in-use, maxusers), leave
  continuations, subject rollback/timeout-late/stale/superseded, detached
  compensation success/failure/duplicate op_ctx free-once, and held-gate
  commit-before-emit; mailbox `mdg_async_writes_muc_it` adds `muc_join`/
  `muc_leave`/`muc_leave_bg`/`muc_subject` held-gate, rollback, timeout-late,
  closed initiator, active-empty timeout-disabled/fallback, two-connection
  ordering, and the split suite's direct `workers=1` join/subject/leave
  regression. M4 MUC unit tests
  cover groupchat archive codec roundtrip/bounds/corrupt, sync-vs-async room+
  per-bare mirror rows/UID map/origin fields/stripped blob parity/anonymized
  variant, rollback hook phases/retry, missing-map skip/stale-gen, duplicate
  op_ctx free-once, timeout-late/detached/superseded fanout; mailbox
  `mdg_async_writes_muc_it` adds `muc_archive` commit-before-emit with room+MAM
  barrier and three-client mirror fanout, rollback, two-connection ordering,
  timeout-late, closed-sender cleanup and the direct `workers=1` groupchat
  regression. M5 MUC unit tests cover sweep request/response codec
  roundtrip/bounds/corrupt, sync-vs-async expired-locked/active/unexpired/
  DB-only parity and output ordering, held-gate commit-only with timeout
  expiry disabled, rollback/retry, stale generation, duplicate/unknown
  completion and op_ctx free-once; mailbox `mdg_async_writes_muc_it` adds
  sweep skipped while another MUC write is pending, held-sweep past timeout
  with no error, commit destroy and rollback/retry; M6 MUC unit tests cover
  background
  leave codec roundtrip/corrupt/bounds, sync_out planning/empty queue, multi-
  room chain keys/global collapse/timeout-disabled/pending-one-at-a-time/
  deferred callback and closed-session snapshot apply, gate/first/next-submit
  failure fail-safe + DB rollback persistence, and sync-vs-async RAM/DB/output
  parity; mailbox `mdg_async_writes_muc_it` covers deferred session release
  for a closed locked-room owner; `mdg_it_workers_it` covers global-unavailable
  leave chain (session stays active), close with a held room write (deferred
  close replay/cleanup, no early presence), same-full rebind, failure rollback
  release and deferred session-end presence ordering; `mdg_workers_stress_it`
  closes concurrent MUC occupants through the chain with no error logs;
  `mdg_worker_sweep_it` asserts the async sweep path completes;
  `mdg_async_writes_roster_it` covers roster set commit-before-emit, gate
  rollback + budget error/no push, timeout once + late push to second resource,
  closed/superseded suppression, remove ordered behind pending set, presence
  subscription commit-before-emit/rollback-budget/cross-connection dependency/
  timeout-late/closed-superseded, and roster remove commit-before-emit/
  rollback; `mdg_async_writes_message_it` covers message archive
  commit-before-emit/retry/target-dependency/rollback/timeout-late/
  closed-superseded and offline-take commit-before-emit/rollback-retry/
  late-close; `mdg_async_writes_it` keeps direct workers=1 unchanged.
  `mdg_message` covers Task 6
  archive/offline codec roundtrip/corrupt/over-cap/blob bounds, sync-vs-async
  online/offline/denied/plain/hidden parity, rollback/duplicate outcome/
  duplicate-token op_ctx free-once, timeout-late, detach, offline-take
  commit-before-build/hidden/corrupt/redacted/has_more/rollback/over-cap/
  no-timeout/detached at-most-once. `mdg_presence` covers Task 5 codec
  roundtrip/corrupt/over-cap, shared txn parity for self/pair subscribe/
  subscribed/unsubscribe/unsubscribed/auto-approve/denied-probe/remove/absent/
  contact-inactive/budget rollback, sync-vs-async exact output equivalence,
  expired-late side effects and detached/duplicate completion with op_ctx
  freed once.
  Unit tests include arena ownership/round-trip, `mdg_out` heap/arena/shared
  mode separation, router arena cap/failure, worker message round-trip/corrupt
  bounds/arena failure/ASan poison checks, direct delivery-sink token mapping
  and opaque fake-token state/router delivery, workers config parsing,
  delivery-batch freeze/refcount/ASan poison, one-worker mailbox lifecycle
  (open/adopt/delivery/stale-drop/EOF close/state event/wake/stop; the
  one-mailbox-worker path is exercised directly via mdg_state_owner_create(1,
  ...)+mdg_worker_create(0,...), independent of the server workers config),
  worker bind wait timeout/stale/out-of-order responses, delivery pending-queue
  backpressure/order/no-loss with a paused consumer, arena sp_node stanza
  protocol, and forced arena allocation
  failures via the test-only `mdg_sg_test_fail_arena_alloc_after` and
  `mdg_wm_test_fail_alloc_after` hooks (`MDG_TEST_HOOKS` only; absent from
  production builds).
  Integration tests spawn `madrigald` over loopback with temp auth +
  `madrigal_db` databases and the cert fixtures; `mdg_workers_it` additionally
  runs `workers = 2` with real TLS/STARTTLS/SCRAM/bind login, resource
  conflict/supersede close, clean session reuse and bad-client error paths;
  `*_mailbox` duplicates run the existing direct integration executables in
  mailbox mode (`workers = 2`, plus one `workers = 1` mailbox route run) via
  the test-only env override.
- **Config (`key = value`, `--config PATH` required, no default paths):**
  required `domain` and `auth_db`; the server also requires `cert`, `key`, `ca`
  and `madrigal_db` (persistence DB path opened via
  `xmp_sqlite_open_with_sync`, schema v5); optional `listen` (default
  `*:5222`; forms `PORT`, `*:PORT`, `HOST:PORT`, `[IPv6]:PORT`; port 0
  allowed), `crl`, `muc_domain` (optional; canonicalized domain that must
  differ from `domain`; absent disables MUC entirely), `db_sync` (`full`
  default, or `normal` WAL synchronous mode for `madrigal_db`), `log_level`
  (`error|warn|info|debug`, default `info`).
  optional `workers` (`1..64`, default `1`: direct single-thread loop; `>=2`:
  acceptor + worker threads + state-owner/control loop mailbox mode; test
  builds with `MDG_TEST_HOOKS` accept `MDG_TEST_WORKERS=N` to force mailbox mode
  with N workers including `N=1` for test-only integration runs; worker-mode
  test hooks also read `MDG_TEST_MUC_SWEEP_MS` and `MDG_TEST_MUC_LOCK_MS`; the
  sync-write tripwire logs its count on shutdown when test env
  `MDG_TEST_LOG_SYNC_WRITES=1`).
  `bench/bench_server.c` accepts `--server-workers N` (default 1) to compare
  direct vs mailbox worker counts and `--muc-iters N` (default 0) for the MUC
  groupchat/config workload.
  `#`/`;` full-line comments,
  lowercase keys; unknown/duplicate keys and missing required values are errors;
  relative paths (`auth_db`, `madrigal_db`, cert/key/ca/crl) resolve against the
  config file's directory. CLI subcommands require only `domain` and `auth_db`
  (present keys are still validated; `madrigal_db` is optional there). Server
  startup order: config resolve (server mode requires `cert`/`key`/`ca` then
  `madrigal_db`), auth DB open + readiness (default domain matches configured
  canonical domain and `xa_has_active_admin`), persistence store open (failure
  -> `cannot open madrigal db '<path>' (status <n>)` on stderr, exit 1), MUC
  restore when `muc_domain` is set (failure -> `cannot restore MUC rooms`),
  TLS material and listeners plus the MUC sweep timer, info log
  `domain <d>, auth db <auth>, madrigal db <path>`, then one
  `listening on <addr>:<port>` line per bound address.
- **CLI:** `madrigald --config PATH` / `madrigald run --config PATH`;
  `madrigald bootstrap --config PATH --jid JID`;
  `madrigald account add|password --config PATH --actor JID --jid JID`;
  `help`/`--help`/`-h`. Passwords come only from the first stdin line (one
  trailing `\r` stripped; never argv), prepared with `xi_opaque_prepare`; JIDs
  must be bare, canonicalizable via `xi_jid_prepare`, and in the configured
  domain. Exit codes: 0 success/help, 2 usage errors, 1 config/runtime/API
  failures.
- **Behavior:** c2s STARTTLS only on dual-stack listeners (`require_tls = 1`,
  PLAIN/EXTERNAL off), SCRAM-SHA-256/SHA-1 only (their channel-bound `-PLUS`
  variants are advertised and accepted too, mapped to the same verifiers;
  channel binding verification is done by `XmppConnection`); single configured
  canonical domain (other stream `to` rejected `host-unknown`); password validation only
  via `xa_auth_scram_lookup` (unknown/disabled rejected). Startup readiness
  requires the auth DB default domain equal to the configured canonical domain
  and an active admin (`xa_has_active_admin`), else refuses pointing at
  `bootstrap`; the persistence store is then opened from `madrigal_db`.
  Requested resources are prepared with `xi_opaque_prepare` (<= 1023 bytes) and
  honored; missing resources generate 8 lowercase alphanumerics (up to 8
  attempts, never supersede); a requested-resource conflict supersedes the old
  session. Registry reserves in bind, activates on `XM_EV_READY`, releases on
  close/supersede. SM enabled at Connection defaults with `sm_resume = 0`.
  Router: `jabber:client` `message` is dispatched to `mdg_message_handle` and
  `jabber:client` presence to `mdg_presence_handle` before the router, which
  stays IQ-only;
  `get`/`set` with
  absent/empty `to` or `to` canonicalizing to the sender's own bare local JID
  -> `MDG_ROUTE_SERVER` (`server_no_to`/`server_own_bare`); `get`/`set` with a
  local domain-only `to` (no localpart, no resource) -> `MDG_ROUTE_SERVER`
  (`server_domain`); `get`/`set` to other active local full JIDs (self
  allowed); mismatched `from` -> `<not-authorized/>`; malformed `to`/`from`
  on `get`/`set` -> `<jid-malformed/>`; other bare local JID, local
  domain-with-resource or unknown local full target ->
  `<service-unavailable/>`; non-local domain -> `<remote-server-not-found/>`;
  undeliverable/malformed/mismatched `result`/`error` (including local bare
  and domain-only `to`) dropped silently; forwarding preserves everything
  except `from`. Server IQ dispatch (`MDG_ROUTE_SERVER`): for reason
  `server_domain`, a disco query child (`mdg_disco_is_query`) is answered by
  `mdg_disco_handle_server` for the server domain, otherwise the legacy
  `cancel`/`service-unavailable` error is emitted directly to the sender
  (`from` = raw `to`, `to` = sender full, echo id+payload) without
  MAM/roster; for `server_no_to`/`server_own_bare`, a disco query child is
  answered for the own account, else `mdg_mam_is_request` -> `mdg_mam_handle`,
  else roster `mdg_roster_handle`: no roster query -> legacy
  `cancel`/`service-unavailable` (`from` = raw `to` when present and non-empty
  else sender bare, `to` = sender full, echo id+payload);
  roster query plus any extra IQ child, malformed get (query children),
  malformed set (not exactly one item child, missing/invalid/non-bare `jid`,
  `ask` present, `subscription` other than `remove`, name > 1024 bytes, empty
  or > 1024-byte group, > 64 distinct groups), or unsupported type ->
  `modify`/`bad-request`;
  remove of unknown item -> `cancel`/`item-not-found`; roster-path errors use
  `from` = sender bare, `to` = sender full, echo id and payload. Get ignores
  client `ver`, emits no `ver` (no XEP-0237), returns query items ordered by
  canonical bare contact `jid` ascending with `name` only when present,
  `subscription` always, `ask='subscribe'` only when pending, sorted `<group>`
  children. Set/add canonicalizes contact bare JID (remote domains allowed),
  stores empty name as absent, dedupes/sorts groups, and calls `xmp_roster_set`
  in a write transaction (preserving stored `subscription`/`ask_subscribe`);
  commits before emitting anything. Budgets are checked inside the write
  transaction by serialization: item <= 8192 bytes (`MDG_ROSTER_ITEM_XML_MAX`)
  and full query <= 32768 bytes (`MDG_ROSTER_QUERY_XML_MAX`), else rollback +
  `wait`/`resource-constraint` with no pushes; store failures -> rollback +
  `wait`/`internal-server-error`. In worker mode valid non-remove roster sets
  route to `mdg_roster_async_set` (account key, shared parse/txn helpers,
  response outcome + stored item DTO), and valid remove sets route to
  `mdg_roster_async_remove` (account keys sender+contact, shared remove txn
  snapshots, exact sync result/push/side-effect outputs); malformed sets are
  validation-only no-write paths on the sync handler; async continuation emits
  the exact sync result/pushes on commit, maps budget/store/commit failures to
  the same errors with rollback/no pushes, suppresses initiator reply on
  timeout/detach while still pushing committed changes to other active owner
  resources, and maps submit failure to `wait`/`internal-server-error` without
  DB/output. A get whose stored query exceeds the query
  budget (only reachable by out-of-band DB edits) returns
  `wait`/`internal-server-error` plus an error log, never a partial roster. On
  success emit result IQ first, then one push per active session whose `bare`
  equals `sender->bare` (including the requester; reserved sessions excluded):
  `<iq type='set' id='mdg-roster-push-<n>'>` (`n` starts at 1 per server
  instance) carrying the full stored item or `<item jid='<contact>'
  subscription='remove'/>`. Removal delegates to `mdg_presence_roster_remove`:
  one write transaction removes the item, clears pending rows and applies the
  subscription side effects to the contact (`to` step: inbound `unsubscribe`
  clears contact `from` + contact-side pending-in row; `ask` step: same rule
  clears the contact-side pending-in row, and `from` too if an out-of-sync
  contact had it set; each delivered `to`/`ask` step emits generated
  `unsubscribe` to contact available resources, pushes a visibly changed
  contact item, and emits generated unavailable from contact available
  resources to sender available resources when contact's pre-step `from` bit
  was 1; `from` step: generated unavailable from sender available resources
  then `unsubscribed` when delivered; pending-in step: clears the row and
  emits `unsubscribed` when delivered; steps push visibly changed contact
  items), measures the contact's final item/roster against the roster budgets
  before commit, then emits result IQ, remove pushes and side-effect
  notifications/pushes in spec order; remote/non-account/self contacts get
  only result + remove pushes. Policy enforcement (`msg.roster`,
  `limit.roster_size`, `ceiling.roster_size`) remains inert.
  Messages (bound `jabber:client` message): client `from`, when present, must
  parse (`modify`/`jid-malformed`) and equal the bound full JID
  (`auth`/`not-authorized`); `type` is `normal`, `chat`, `groupchat`,
  `headline` or `error` (absent/empty/unknown treated as `normal`, attribute
  never rewritten); absent/empty `to` means the sender's own bare JID,
  malformed `to` -> `modify`/`jid-malformed`, non-local domain ->
  `cancel`/`remote-server-not-found`, local domain-only `to` is a nonexistent
  account. The normalized stanza (`from` = sender full JID, `to` = canonical
  addressed JID) must serialize within `MDG_MESSAGE_XML_MAX` (32768 bytes
  before server additions), else `cancel`/`resource-constraint`. The target
  account must be active (`xa_account_exists`; self skips the lookup);
  missing/disabled or domain-only target -> `normal`/`chat`/`groupchat`
  answered `cancel`/`service-unavailable`, `headline`/`error` silently
  dropped; lookup failure -> `wait`/`internal-server-error`. Errors are
  `<message type='error'>` to the sender's full JID, echo a non-empty id, no
  payload echo; `from` is the raw non-empty `to` (else the sender's bare JID)
  for routing outcomes (remote, oversize, missing account, account-lookup
  failure, groupchat, store failure) and the sender's bare JID for validation
  outcomes (bad `from`, malformed `to`).
  Routing (RFC 6121 §8.5): candidates are available resources with
  non-negative priority; `most` is the highest-priority candidates including
  ties. Bare target: `normal`/`chat` -> `most`, else body-bearing messages
  are stored offline (body-less silently dropped); `groupchat` ->
  `cancel`/`service-unavailable`; `headline` -> every candidate, else silent;
  `error` -> silent. Full target: an exact active bound session receives any
  type/priority/presence state; full `chat` with no exact match falls back to
  the bare rules (`most`, else offline); full
  `normal`/`groupchat`/`headline`/`error` without a match are silently
  dropped. No resource receives more than one copy. Body-bearing means at
  least one direct `<body>` child (`jabber:client` or unqualified); the
  extracted body is the first body's text (NULL when empty), all bodies and
  other children are preserved. Delivered or offline-stored body-bearing
  `normal`/`chat` messages are archived before emission in one write
  transaction with per-owner XEP-0441 preferences evaluated inside that
  transaction before any `xmp_append`: sender row owner = sender bare with
  outgoing target = canonical `to` (bare or full); recipient row owner =
  recipient bare with incoming target = sender full matched bare against
  sender bare; self-messages evaluate once as outgoing and keep one row
  (owner and `with_jid` own bare). A stored entry containing `/` matches
  `target_full` exactly, a bare entry matches `target_bare`; a matching
  `never` entry denies (winning even if an out-of-band edit put the same JID
  in both lists), else a matching `always` entry allows, else the default
  applies (`always` allow, `never` deny, `roster` via `xmp_roster_get(owner,
  target_bare)` allowing iff any roster item exists for that bare JID). A
  denied owner gets no visible row and no server stanza-id; when an online
  message is denied for both owners (or a denied self-message) no row is
  written and delivery is plain (`deliver_plain_targets`, no stanza-id). For
  written rows: sender row (skipped for self) and recipient row (one row for
  self), `kind = chat`, sender row `with_jid` = recipient bare, recipient row
  `with_jid` = sender bare, recipient row `offline` = true iff stored offline,
  `ts` = `xp_wall_ms()` milliseconds. Visible blobs are the normalized stanza
  with every client `stanza-id` (`urn:xmpp:sid:0`) stripped and
  `<stanza-id xmlns='urn:xmpp:sid:0' id='<uid>' by='<owner bare>'/>` appended
  last; the wire copy carries the recipient's stanza-id when the recipient
  archived (self: the single row's), byte-identical to its stored blob, and is
  plain (no server stanza-id) otherwise. A denied offline recipient (or
  denied offline self-message) still writes a hidden pending row
  (`offline = true`, `hidden = true`, own generated uid, normalized `from` =
  sender full and `to` = canonical `to` with client stanza-ids stripped and no
  server stanza-id); hidden rows are invisible to MAM page/bounds, delivered
  once by `xmp_offline_take` and deleted. Body-less `normal`/`chat`
  and `headline`/`error`/`groupchat` deliveries strip client stanza-ids and
  have no archive row or server stanza-id. Prefs/roster/store/uid/commit failure rolls back, logs, and
  answers `wait`/`internal-server-error` with nothing emitted. An offline
  decision emits nothing now (the stanza is archived with the recipient row
  flagged `offline`); when a bound session's presence transitions from unavailable to
  available with priority >= 0, the server sets `offline_drain` on the
  connection and drives it. Each schedule pass drains while
  `xm_out_pending(c->xm) + c->out_len < MDG_SRV_OFFLINE_LOW_WATER` (16 KiB):
  before each batch it re-checks that the session is still available with
  non-negative priority (else clears `offline_drain`, leaving unclaimed rows
  pending), then `mdg_message_offline_step` claims in archive (`seq`) order at
  most `MDG_SRV_OFFLINE_BATCH_ITEMS` (16) rows / `MDG_SRV_OFFLINE_BATCH_BYTES`
  (24576 bytes, 24 KiB) of stored stanza bytes via `xmp_offline_take`
  (clearing `offline` in the claim transaction before emission, at-most-once)
  and commits before building output. Each delivered copy is the stored blob
  parsed back with `<delay xmlns='urn:xmpp:delay' from='<domain>'
  stamp='YYYY-MM-DDTHH:MM:SSZ'/>` appended last (UTC whole seconds, stored ms
  / 1000); the stored stanza-id (absent on hidden rows) and `from`/`to` stay
  intact; corrupt blobs are logged and skipped. Hidden pending rows are
  delivered with `<delay/>` and no server stanza-id and are deleted by the
  take; non-hidden rows keep their `offline = false` state. `offline_drain` clears when no pending rows remain, on
  release/close/supersede/unavailable/negative priority, or on store failure
  (transaction rolled back, rows stay pending for the next availability
  transition); live messages may interleave with later batches. In worker mode
  archive-affecting body-bearing normal/chat messages (route != silent) submit
  the Task 6 message archive async WRITE (acct sender+target keys); validation,
  plain/non-archive deliveries and errors are no-write sync paths. Continuation
  re-resolves current registry/presence targets after commit
  and emits exact archived/plain outputs (stanza-id/plain/offline behavior
  unchanged), suppresses stale detached initiator conn-token output but still
  delivers to current targets; timeout emits one error once, late commit still
  delivers to current targets without duplicate initiator error; offline
  decisions emit nothing. Worker DRAIN_START/availability offline drain submits
  the timeout-enabled=0 async offline-take WRITE, updates the worker drain pull
  list in the continuation, delivers delayed rows after commit, skips corrupt
  blobs and emits hidden rows without stanza-id, rolls back on failure leaving
  rows pending for the next availability transition, and drops claimed rows
  at-most-once if the requester detached/closed while held. Direct workers=1
  uses the unchanged sync path.
  Presence (bound `jabber:client` presence): types available (no `type`),
  `unavailable`, `subscribe`/`subscribed`/`unsubscribe`/`unsubscribed`,
  `probe`; `error` dropped silently, other types `bad-request`; client `from`
  must equal bound full JID (`jid-malformed`/`not-authorized`). Error shape:
  `to` = sender full, id echoed when present, no payload echo, `from` = sender
  bare except remote, missing-account `subscribe`, budget and store errors
  use raw `to` when present and non-empty. Malformed `to` -> `jid-malformed`,
  remote `to` -> `cancel`/`remote-server-not-found`, local domain-only `to`
  and nonexistent targets for non-`subscribe` kinds dropped silently,
  `subscribe` to a nonexistent active account -> `cancel`/`service-unavailable`;
  missing/empty `to` on subscription/probe -> `bad-request`; normalized stanza
  over `MDG_PRESENCE_XML_MAX` (32768) -> `cancel`/`resource-constraint` with no
  state change; store/lookup failure rolls back and answers
  `wait`/`internal-server-error`. Live state (availability, priority, last
  available presence clone, directed target list) is RAM-only per bound
  session (keyed by session pointer), never persisted. Available broadcast
  updates state and echoes to own available resources then broadcasts to local
  contacts with `from`/`both` (remote roster contacts debug-skipped); initial
  presence first delivers own other resources' in-memory last available
  presence, `to`/`both` contacts' in-memory last available presence, and
  pending inbound requests as generated
  `<presence type='subscribe' id='mdg-presence-<n>'/>`; priority parsed from
  the first direct `<priority>` (optional sign + digits, saturates to
  -128..127, malformed/missing -> 0) and reset to 0 on unavailable. Unavailable
  (client payload preserved, or bare generated on session end / close / error
  / supersede) goes once per recipient session to own available resources,
  subscribed contacts and recorded directed targets; a superseded old session
  emits nothing when its replacement is already available (old state never
  touches the replacement). Directed available/unavailable to local bare/full
  JIDs delivers to available targets and records/removes canonical entries
  (cap `directed_max` per resource, default `MDG_PRESENCE_DIRECTED_MAX` 1024;
  beyond cap still delivered but not recorded; not recorded for self or when
  unreachable).
  Probes require `to`; bare target authorized by its roster item's `from` bit
  returns each available resource's in-memory last available presence (else
  generated unavailable from bare target); full target authorized by
  subscription or directed presence (whether or not the target is globally
  available) returns bare available when active+available else unavailable;
  unauthorized probe runs inbound
  `unsubscribed` on the prober's item, delivering the stanza before any push;
  replies go to prober's available resources with `to` = prober bare;
  self-probes ordinary.
  Subscription stanzas run the RFC 6121 Appendix A bit machine (`to`/`from`/
  `ask`/`pending_in`) on sender outbound and target inbound in one write
  transaction, auto-approve when target's item for sender already has `from`
  (no pending row, no target item change; when sender lacks `to`: generated
  `subscribed` + target's in-memory last available presence + sender push;
  when sender already has `to`: zero output), full-JID local targets
  treated as bare, self-subscription updates the self item (`subscribe` ->
  `both`, `subscribed` -> `to`, `unsubscribe`/`unsubscribed` clear bits and
  self pending row; no presence stanzas). Commit before emitting; outputs in
  per-kind spec order (notification copy, roster pushes to every active
  resource of each changed account via shared `mdg-roster-push-<n>`,
  in-memory last available presence or generated unavailable notifications;
  active sessions that have not yet sent available presence get pushes but
  no presence notifications). Pending inbound lives in `roster_pending_in` (v3),
  re-delivered only on initial presence, once per pending row per new
  resource, as minimal generated subscribe without original status/extensions;
  cleared on
  approve/deny/unsubscribe/removal/self-subscription. Presence-path roster
  writes are measured against roster item/query budgets inside the
  transaction (overflow -> rollback + `cancel`/`resource-constraint`); no
  state or output on failure. In worker mode subscription writes, eligible
  denied-probe writes and valid roster remove sets use the Task 5 async
  descriptor (account keys sender/contact, bounded request/response codec,
  shared txn helpers on the writer); continuation applies outputs only after
  commit using current presence/registry RAM, preserves exact sync order, and
  suppresses stale initiator output on timeout/close/supersede while still
  applying contact/other-resource side effects; authorized probes/read-only and
  validation fallbacks stay on no-write sync paths. Pre-approval
  unsupported (`approved` ignored,
  `subscribed` without pending ignored). Logs are
  `YYYY-MM-DDTHH:MM:SS.mmmZ <level> <component>: <message>` on stdout (rejects
  at info, successful changes/pushes at debug, store/budget failures at
  error); fatal startup errors go to stderr and exit 1.
  MAM (XEP-0313, requester's own bare-JID archive; server-addressed IQ with a
  single child `query`, `metadata` or `prefs` in `urn:xmpp:mam:2` is dispatched
  to `mdg_mam_handle` before the roster fallback; a MAM child plus extra IQ
  children -> `modify`/`bad-request`, `node` attr -> `cancel`/`item-not-found`,
  other attrs/children -> `bad-request`): `iq set` with `query` searches via
  `xmp_page` (read txn closed before building): optional `jabber:x:data`
  `submit` form (required hidden `FORM_TYPE`=`urn:xmpp:mam:2`; fields `with`
  bare JID only, `start`/`end` XEP-0082 DateTime as UTC ms with `end`
  inclusive mapped to the store's exclusive bound as `+1 ms`, `after-id`,
  `before-id`, `ids` multi-value, `include-groupchat` boolean
  `true`/`1`/`false`/`0` case-insensitive, one value, default exclude; unknown/
  duplicate field, invalid `include-groupchat` value, malformed values ->
  `bad-request`; `field/@type` ignored), optional RSM `set` (`max` digits
  clamped to 1000, default 50;
  `after`; `before` UID or empty last page; after+before -> `bad-request`),
  optional empty `<flip-page/>`; `xmp_page` `XMP_NOT_FOUND`/malformed UID ->
  `cancel`/`item-not-found`, other failures -> `wait`/`internal-server-error`.
  Each emitted row is a `<message from=<archive bare> to=<requester full>>`
  (no type/id) with `<result id=<uid> [queryid]><forwarded><delay stamp/>`
  plus the stored message (omitted for redacted rows); corrupt stored blob or
  build/allocation failure -> one `wait`/`internal-server-error` with nothing
  else emitted. Total result-message XML per response is capped at
  `MDG_MAM_RESPONSE_XML_MAX` (49152): forward queries emit the longest fitting
  prefix, backward (`before`/last-page) queries the longest fitting suffix;
  `complete='true'` only when the whole matching page was emitted; fin RSM
  `set` carries `<first>`/`<last>` of the emitted rows or is empty; no
  `count`/`index`; `queryid` echoed verbatim on results and fin. `iq get` with
  empty `query` returns the discovery form (`with`, `start`, `end`,
  `before-id`, `after-id`, `ids` with open xdata-validate, and
  `include-groupchat` boolean for the user archive only); `iq get` with empty
  `metadata` returns empty `<metadata/>` or `<start>`/`<end>` from
  `xmp_bounds` (id + UTC seconds timestamp); `set` `metadata` and `get` query
  with children/`queryid` or metadata attrs/children -> `bad-request`.
  XEP-0441 MAM preferences: a single `<prefs xmlns='urn:xmpp:mam:2'>` child is
  handled before archive dispatch (`prefs` plus any other IQ child keeps
  `mam iq must have exactly one child`; room MAM still accepts only
  `query`/`metadata`). `get` requires an empty `<prefs/>` (no attrs, children
  or text) and returns `<iq type='result'>` with `from` = sender bare, `to` =
  sender full, id echoed, `<prefs default=...>` with `<always>` and `<never>`
  always present (sorted canonical `<jid>` children; absent row = `always`
  with empty lists). `set` requires `default='always'|'never'|'roster'` and at
  most one `<always>`/`<never>` (each no attrs, zero or more `<jid>` children;
  missing = empty); `<jid>` has no attrs/children and its text is parsed with
  `mdg_jid_parse` (canonical bare `local@domain`, or full when a resource is
  present; empty/malformed/domain-only/child-bearing -> `bad-request`);
  duplicates within a list collapse; > 64 distinct per list
  (`MDG_MAM_PREFS_MAX_JIDS`) and the same canonical JID in both lists ->
  `bad-request`; non-whitespace text at prefs/always/never level or any other
  child/namespace/duplicate list/attr -> `bad-request`. Valid `set` builds the
  canonical response `<prefs>` and measures it against
  `MDG_MAM_PREFS_XML_MAX` (32768) before starting the write transaction (over
  -> `cancel`/`resource-constraint` without starting a tx), then one write txn
  calls shared `mdg_mam_prefs_set_txn`/`xmp_mam_prefs_set`, commits, then emits
  the result; a get whose stored prefs exceed the budget answers `wait`/
  `internal-server-error` with an error log, never a partial result. In worker
  mode prefs `set` dispatches to `mdg_mam_async_prefs_set` (state-owner parse
  + budget precheck then async WRITE with account key and op_ctx ownership);
  exec calls the same txn helper and encodes the canonical response, the
  continuation emits the exact result IQ only after commit/with reply_allowed
  or maps non-OK/budget to `wait`/`internal-server-error` or
  `cancel`/`resource-constraint`; timeout emits the mapped error once and late
  completion suppresses the duplicate reply, close/supersede detaches and
  suppresses old-connection output; submit failure maps `wait`/
  `internal-server-error` without DB/output. Direct `workers=1` keeps the sync
  handler byte-identical. Parse
  attrs/children rules also apply to `get`; malformed -> `modify`/`bad-request`,
  store/allocation failures -> `wait`/`internal-server-error`, with `from` =
  sender bare, `to` = sender full, id and payload echoed; successes log at
  debug, rejects at info, store/budget failures at error. Non-hidden pending
  offline rows appear as ordinary rows; hidden rows are never visible to MAM
  page queries or archive bounds. Room-archive MAM IQs (`to` = room bare
  in `muc_domain`, single child `query` or `metadata` in `urn:xmpp:mam:2`) are
  dispatched from `mdg_muc` before the owner/admin fallbacks: room must exist
  and be active in RAM (locked/nonexistent -> `cancel`/`item-not-found`);
  requester affiliation is read in a read txn and `outcast` or
  (`membersonly` and not member/admin/owner) -> `auth`/`forbidden`; on success
  the live room archive `<room bare>#<generation>` is queried with
  `include-groupchat=XMP_GC_NONE`, the `with` and `include-groupchat` form
  fields are rejected (`bad-request`), results/fin/error IQ `from` is the room bare and
  `to` is the sender full, and discovery/metadata return the room-archive form
  (without `include-groupchat`) and bounds; all other MAM rules are unchanged.
  Room form-discovery/metadata share the same access check.
  MUC (XEP-0045 core slice; only when `muc_domain` is configured; bound
  `jabber:client` presence/message/IQ whose `to` parses into `muc_domain` is
  dispatched to `mdg_muc` before the existing presence/message/router paths,
  so with `muc_domain` absent existing remote-domain routing is unchanged):
  rooms and occupants live in RAM over the persistence room store (room config
  fields, affiliations, live generation archive `<room bare>#<n>`). Startup
  sweeps expired locked rows, destroys leftover non-persistent active rooms and
  restores persistent active rooms; a repeating 60 s timer sweeps expired
  locked rooms (owner receives destroy-unavailable). Join/create via available
  presence to `<room>@<muc_domain>/<nick>` with `<x
  xmlns='http://jabber.org/protocol/muc'>` (only `history` child allowed): a
  new room starts locked with the creator as owner (self presence 110+201,
  jid when visible); while locked only its occupant owner is addressable
  (others `cancel`/`item-not-found`); instant room by empty `muc#owner`
  submit; config fields persistentroom, membersonly, moderatedroom,
  changesubject, whois (`moderators`/`anyone`), maxusers (default 100, cap
  1000), roomname, roomdesc (roomname/desc stored only when non-empty); owner
  config get/form/submit/cancel/destroy; locked rooms are destroyed on owner
  leave/cancel/destroy/disconnect (owner gets destroy-unavailable); joining
  existing room sends existing occupants' presences, self presence 110 (+100
  when `whois=anyone`), joiner presence to others, then subject message (with
  delay when set); nick change 303/110, leave/global unavailable/disconnect
  leave rooms, non-persistent active room destroyed on last leave, members-only
  rejects non-members with `registration-required`, outcast join forbidden,
  moderated-room members are visitors until voiced. Groupchat body messages
  are stripped of client `stanza-id`/`muc#user`, get a room `stanza-id`, are
  archived in the room archive (non-anonymous `<x muc#user><item jid=/>`
  appended when `whois=anyone`) and mirrored per distinct occupant bare in
  user archives (leaf `stanza-id`), delivered to every occupant with their
  leaf id and sender's own copy; subject changes (moderator or changesubject
  participant; visitor refused) broadcast with room `stanza-id` and archive
  without mirrors. `muc#admin` get lists (affiliation lists sorted by jid;
  role lists from RAM) and set deltas (1..64 uniform role or affiliation items,
  whole set validated before mutation, hierarchy owner>admin>member>none,
  outcast bans, role changes with actor/reason and 110/307/301 codes, result
  IQ before remaining outputs, atomic rejection; self-ban/self-kick and
  last-owner conflicts including a batch that would leave no owner). Session
  end and global unavailable leave all rooms;
  graceful shutdown queues 332 self-unavailables on occupants before closing
  streams, and later leave-all calls are no-ops while shutting down. IQ errors
  from room bare (or raw target) echo id+payload; presence/message errors from
  the addressed room/occupant JID echo id only via existing error builders;
  limits: lock timeout 300000 ms, sweep interval 60000 ms, max occupants 1000,
  groupchat/room IQ serialized cap 32768 bytes, room text 1024 bytes, admin
  batch 64.
  Service discovery (XEP-0030 `disco#info`/`disco#items`): a `get` with a
  direct disco `query` child is dispatched as described above; validation
  requires `type='get'`, exactly one disco `query` child (mixed or multiple IQ
  children and non-whitespace query text or child elements -> `modify`/
  `bad-request`), only the `node` attribute accepted (any `node` value ->
  `cancel`/`item-not-found`, other attributes -> `modify`/`bad-request`).
  Errors use `from` = addressed entity JID, `to` = sender full, echo
  id+payload; results use the same from/to/id with a bare `<query xmlns='...'/>`
  (no `node`). Server-domain disco#info returns identity `server`/`im` named
  after the local domain and features `disco#info`, `disco#items`,
  `urn:xmpp:mam:2`, `urn:xmpp:mam:2#extended`, `urn:xmpp:sid:0`, plus
  `urn:xmpp:mam:2#groupchat-available` only when MUC is enabled; server-domain
  disco#items is empty or one item for the MUC domain when MUC is enabled.
  Own-account disco#info returns identity `account`/`registered` and the same
  feature list; own-account disco#items returns one item per active session of
  the requester's bare JID sorted ascending by full JID. Results must serialize
  within `MDG_DISCO_XML_MAX` (32768 bytes), else `cancel`/`resource-constraint`
  with no partial result; successes log at debug, rejects at info, budget
  overflows at error.
  MUC service/room disco (only when MUC is enabled): after the existing
  sender/from/id/type/size checks, `mdg_muc_handle_iq` delegates to
  `mdg_disco_handle_muc` whenever `to` is the MUC service JID or a room bare
  JID and any direct child is a disco `query` (mixed disco + other child ->
  `modify`/`bad-request`; validation errors precede room lookup); full
  occupant JIDs keep `cancel`/`service-unavailable`, non-disco service IQs
  keep the legacy `service-unavailable` error, and room non-disco paths keep
  owner/admin/MAM handling. MUC service disco#info identity is
  `conference`/`text` with features `disco#info`, `disco#items`,
  `http://jabber.org/protocol/muc`, `urn:xmpp:mam:2`,
  `urn:xmpp:mam:2#extended`; service disco#items lists active rooms sorted by
  bare JID (roomname as `name`, locked/absent rooms excluded, persistent
  zero-occupant rooms included). Room disco#info identity is
  `conference`/`text` with `name` only when configured, features `disco#info`,
  `muc`, `mam:2`, `mam:2#extended`, `sid:0`, `muc_public`, one of each
  `muc_open`/`muc_membersonly`, `muc_persistent`/`muc_temporary`,
  `muc_moderated`/`muc_unmoderated`, `muc_nonanonymous`/`muc_semianonymous`,
  `muc_unsecured`, then a `jabber:x:data` `result` form with hidden
  `FORM_TYPE` `http://jabber.org/protocol/muc#roominfo`,
  `muc#roominfo_description`/`muc#roominfo_subject` (only when non-empty) and
  `muc#roominfo_occupants` (always). Unknown/locked rooms ->
  `cancel`/`item-not-found` from the room bare; room disco#items ->
  `cancel`/`service-unavailable`; results/errors use the same from/to/id and
  budget rules as server/account disco.
  SIGINT/SIGTERM or Windows console control triggers graceful stop (drain to
  close completions within 2 s, destroy server, close persistence store and auth
  DB, exit 0). Limits: localpart/domain/resource/path 1024, JID 3073; roster
  name/group raw max 1024 bytes, groups max 64, serialized item max 8192 bytes,
  roster query max 32768 bytes (mailbox-mode async roster get uses the same
  builders/budget and exact wire results; direct `workers=1` mode remains
  synchronous while worker mode submits all writes asynchronously); MAM
  preferences max 64 JIDs per list
  (`MDG_MAM_PREFS_MAX_JIDS`), serialized prefs max 32768 bytes
  (`MDG_MAM_PREFS_XML_MAX`), disco result max 32768 bytes
  (`MDG_DISCO_XML_MAX`); presence max serialized stanza 32768 bytes
  (`MDG_PRESENCE_XML_MAX`), inbound IQ max serialized stanza 32768 bytes
  (`MDG_IQ_XML_MAX`, rejected `cancel`/`resource-constraint` with minimal
  error and no payload echo before routing), directed targets max
  `directed_max` per resource
  (default `MDG_PRESENCE_DIRECTED_MAX` 1024); message max normalized stanza
  32768 bytes (`MDG_MESSAGE_XML_MAX`, before fixed server stanza-id/delay
  additions), offline drain low water 16 KiB (`MDG_SRV_OFFLINE_LOW_WATER`
  16384), batch 16 items (`MDG_SRV_OFFLINE_BATCH_ITEMS`) and 24 KiB of stored
  stanza bytes (`MDG_SRV_OFFLINE_BATCH_BYTES` 24576); receive buffer starts
  at `MDG_SRV_IN_INIT` 4 KiB and grows on demand toward `MDG_SRV_IN_CAP`
  16 KiB; output is a chunked queue allocated on demand from
  `MDG_SRV_OUT_INIT` 4 KiB chunks up to `MDG_SRV_OUT_CAP` 256 KiB total
  (the in-flight send pins only its own chunk), and XmppConnection staging
  starts at `MDG_SRV_XM_OUT_INIT` 4 KiB and grows on demand up to the 64 KiB
  `MDG_SRV_XM_OUT_CAP` ceiling (`mdg_conn_deliver` drops and error-logs a
  stanza that still does not fit instead of closing the recipient).
  Phase 4.2 async DB service invariant: in worker/mailbox mode the state owner
  owns the service/consumer and polls completions from its loop tick; the
  service's one reader thread runs `xmp_roster_list` in a read transaction and
  copies item DTOs into the bounded completion arena, and the state-owner
  continuation rebuilds the same result/error via the existing arena roster
  builders and routes through frozen delivery batches. Per-connection request
  FIFO is preserved by deferring later stanzas for that connection behind the
  pending async get (completion response is enqueued before replay; other
  connections continue immediately); bounded defer queue overflow closes the
  offending connection. Service/consumer destruction is ordered before state
  owner destruction and after workers join so no wake uses a dead loop.
  Final worker-mode write contract (Phase 4.3 Task 8): in production
  worker/mailbox mode every persistence write is an async descriptor executed
  on the service writer thread: MAM prefs set, non-remove roster set, presence
  subscription/denied-probe and roster removal side effects, message archive
  and offline-take writes, MUC join/create, locked/active-empty/background
  client leave, subject and groupchat archive/mirror writes, MUC
  config/reconfigure/owner-destroy/cancel/admin writes, detached join-create
  compensation and the global sweep. No handler runs a synchronous write
  concurrently with a pending async write; validation/read-only and RAM-only
  paths may fall back to sync handlers but must not reach a sync write (MUC
  test builds log an error if one does, and the `MDG_TEST_LOG_SYNC_WRITES=1`
  tripwire proves `sync_writes=0` in worker mode). Handlers carry ordering
  keys (`acct:<bare>`, `room:<bare>`, zero-length `ARCHIVE`, or `GLOBAL` when
  key sets overflow / for sweep / >3-room leave chain); the keyed gate lets
  unrelated keys proceed while no action is queued and replays queued actions
  only in strict FIFO-prefix order. Pending writes keep their entry, keys and
  `op_ctx` across timeout, close/detach and supersede through late completion
  (timeout emits its mapped error once, late completion applies shared
  side effects with `reply_allowed=0` and no duplicate initiator reply, then
  releases keys); no raw state/session/room pointers cross the async gap.
  Direct `workers=1` remains fully synchronous with no gate and no async
  service. The `workers` config default remains `1`.
- **Roadmap/reference:** `../Research/2026-12-26-madrigal-skeleton-design.md`
  (base behavior spec and §11 roadmap); `../Research/2026-12-26-madrigal-roster-design.md`
  (roster store + roster IQ slice);
  `../Research/2026-12-27-madrigal-presence-design.md` (presence/subscription
  flows, now implemented; plan `../Research/2026-12-27-madrigal-presence-plan.md`);
  `../Research/2026-12-27-madrigal-messaging-design.md` (1:1 messaging,
  archiving and offline archive, now implemented; plan
  `../Research/2026-12-27-madrigal-messaging-plan.md`);
  `../Research/2026-12-28-madrigal-mam-design.md` (XEP-0313 MAM query, form
  discovery and archive metadata, now implemented; plan
  `../Research/2026-12-28-madrigal-mam-plan.md`);
  `../Research/2026-12-28-madrigal-muc-design.md` (core MUC slice, room
  archive MAM and user `include-groupchat`, now implemented; plan
  `../Research/2026-12-28-madrigal-muc-plan.md`).
  MAM preferences and service discovery slice:
  `../Research/2026-12-29-madrigal-mam-prefs-disco-design.md` (XEP-0441
  preferences IQ handling and archive decisions, server/account/MUC
  service/room XEP-0030 discovery and domain-only server routing, now
  implemented; plan `../Research/2026-12-29-madrigal-mam-prefs-disco-plan.md`).
  Still later: entity capabilities (XEP-0115), MUC invitations/PMs/
  passwords/registration/history/status propagation/admin orphan tools, S2S,
  virtual hosting, EXTERNAL/mTLS,
  self-registration, config-in-DB, SM resumption, roster versioning,
  pre-approval, offline presence, worker pool, io_uring/IOCP backends,
  client/admin tool, fuzzing, packaging, policy enforcement.
