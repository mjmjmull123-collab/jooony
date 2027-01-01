## panel v2.2.3 — jooony-panel (جووونی‌پنل) — unified 3-phase stability, security & install safety

- **Node v2 stability:** reconnect churn no longer kills live RPCs (guarded closeConnDone, gen-aware SendWithTimeout retries, churn guard on registerConn, ping without blocking on reply write, long-op read deadline on agent). Reverse-tunnel lifecycle (create→apply→status→edit→delete) and lost-reply rollback guard added.
- **Pairing & rollback:** rollback no longer blindly deletes exit side when entry reply was lost (sideStillApplied probe); deleteSide treats missing meta as already deleted; sideEditID falls back to stored RemoteTunnelID; pairing metadata persisted even when both nodes are remote.
- **Security & sessions:** admin password no longer printed to journal; /api/logs has 10s timeout + 1MB cap + regex redaction + proper HTTP errors; jooony-agent.service added to log unit allowlist; login sessions invalidated on password change; Secure cookie behind X-Forwarded-Proto: https.
- **Install/update safety:** install-node.sh no longer repoints an existing jooony-panel.service (panel.conf backed up); update.sh adds SHA256 verification (safe fallback) and auto-restores from .bak if the updated panel fails to come up healthy.
- **sing-box integration:** buildForeignConfig returns clear error when sniList filters to zero inbounds; buildIranConfig validates non-empty SNI; applySGO restarts isolated sb-tun-<id> units when curTun != nil.
- **Dashboard & monitoring:** GET /api/net/stats is read-only (panel.conf sampled/persisted at most every 30s); reset also triggers Node v2 reset RPC; missing legacy traffic marked unknown; UI shows stale/error indicator on stats failure.
- **Tests:** v220/v221/v222 + Phase 1-3 targeted tests; full suite green except pre-existing v1xx version-pin failures (panelVersion now 2.2.3).
- **No changes to core-v0.6.2, sing-box, support-bot/, or any live server.** coreTagDefault stays `core-v0.6.2`.

## panel v2.2.2 — jooony-panel (جووونی‌پنل) — reconnect churn no longer kills live RPCs

- **Root cause:** while a Node v2 agent stays online (fresh `last_seen`, live telemetry) and churns reconnects — either two agent processes sharing one state dir, or a socket reset mid-RPC — Mother's `registerConn` closed the old `done` channel with an unguarded `close()` that could race a concurrent `dropConn` and panic, killing the new connection's handler. Worse, `Send`/`SendWithTimeout` was bound to the *old* connection: when `c.done` closed it returned `node … disconnected` even though a newer connection had already been registered under the same id, so `entry apply failed: node n… disconnected` during tunnel creation.
- **Fixes:** guarded `closeConnDone` (single close, never panics); `dropConn`/`Remove`/`Kick` only mutate the registry when they are the current connection; `SendWithTimeout` now captures the connection generation and retries up to 3 times on the live connection when its conn was superseded (waiting briefly for the reconnect to register), instead of failing the whole operation. Inbound requests are still served per-goroutine so pings/telemetry never block.
- **Tests:** `TestNodeV2ReconnectDuringApply` (reconnect mid-apply → no "disconnected", node stays online); full suite green; real-process E2E from v2.2.1 still valid.
- **No changes to core-v0.6.2, sing-box, support-bot/, or any live server.** coreTagDefault stays `core-v0.6.2`.

## panel v2.2.1 — jooony-panel (جووونی‌پنل) — Node v2 resolution & orphan cleanup

- **Root cause of "node not found" / "node … offline" on a live Node v2 card:** Node v2 records exist only in the hub's `nodes.json`, never in `servers.json`, yet the merged cards in "مدیریت نودها" posted `v2:<id>` to legacy-only routes: `/api/nodes/restart` (404 `node not found`), `/api/nodes/update-all`, `/api/nodes/clean-tunnels`, `/api/servers/ping`, `/api/servers/update`, `DELETE /api/servers/<id>`. Additionally the re-bootstrap branch of `acceptHello` always minted a new `n<id>`, leaving pairs/tunnels pointing at the dead old id while the fresh record was online.
- **Unified `/api/servers` list:** `refreshAllNodes()` now appends Node v2 records server-side (`id: "v2:<id>"`, `is_v2: true`, real `last_seen`, `port: "WS"`, `core_version`, `arch`, `ipv4`/`ipv6`, `disk_used_pct`). The old client-side merge dropped `last_seen` and `port`, which is why a live node rendered `آخرین به‌روزرسانی: —` and `پورت: —`. Frontend merge removed in `loadServers`, `renderDashServersGrid`, `loadTuningTargets`; legacy dropdown builders now skip `is_v2`.
- **All routes resolve Node v2:** restart, update-all (shared `updateByID`), clean-tunnels, servers ping, servers update (rename + role), DELETE. `resolveServerRef()` accepts bare v2 ids and resolves v2 by name/IP as fallback; `hub.resolveID()` maps id / `v2:` / `node:` / name / IP onto a registry id, preferring a live connection.
- **Re-bootstrap reuses by name instead of minting a duplicate id** (and sets `last_seen` at join), so pairs and core tunnels keep resolving after a re-join.
- **Orphan pair deletion never hangs:** pair `delete` always drops the Mother-owned record and returns `warning` if remote cleanup failed; `delete` RPC timeout is 8s; `removeJCLocal` skips systemd when the unit file is absent; the agent serves requests concurrently (one goroutine per envelope) so a slow command cannot head-of-line block others.
- **Tests:** full suite passes (`gofmt`, `go vet`, `go build`, `go test ./... -count=1`); real-process Mother + 2 real agents WebSocket E2E: 20/20 checks (online + real `last_seen` in `/api/nodes/v2/list` and `/api/servers`, install-targets includes v2, restart/update-all/clean-tunnels/cdn-scan/ping/update resolve, pair create/delete and orphan pair delete fast and clean, DELETE route removes node).
- **No changes to core-v0.6.2, sing-box, support-bot/, or any live server.** coreTagDefault stays `core-v0.6.2`.

## panel v2.2.0 — jooony-panel (جووونی‌پنل) — unified Node v2-first architecture

- **Single server-resolution layer:** one shared `resolveServerRef()` helper (self / `v2:<id>` / `node:<id>` / bare id / legacy id / IP fallback) used by every panel handler — Create, Edit, Save, Apply, Rollback, Start, Stop, Restart, Delete, Status, Ping, Health, CDN scan, and Install Targets. Ends the legacy/v2 split that caused "سرور ایران ثبت نشده است", false "آفلاین", blank Iran dropdown on Edit, and raw-hex-ID dialer rollbacks.
- **Node v2 everywhere:** CDN scan (`/api/core/cdn-scan`) now recognizes and forwards to Node v2 Iran servers via the agent WS `cdn_scan` command; core install/apply/action/delete/health/ping route self locally, Node v2 through WS, legacy via HTTP — always with human-readable server names (e.g. شاتل) instead of raw hex IDs.
- **Apply/rollback reliability:** listener-side-applies-first, Mother=self always routed locally (never treated as a disconnected remote Node v2), readiness wait before the dialer, and clear per-server error names — fixes the dialer "Connection refused / listener rolled back" failure.
- **Install Target dropdown:** shows self + legacy + online Node v2 servers (name, IP, `Node v2` badge, core version).
- **No changes to core-v0.6.2, sing-box, support-bot/, or any live server.** coreTagDefault stays `core-v0.6.2`.
- **Tests:** `TestServerUnifyResolver`, `TestServerUnifyApplyPaths`; existing v2.1.x suite green.

## panel v2.1.9 — jooony-panel (جووونی‌پنل) — Node v2 ↔ Mother lifecycle audit

- **Online-status parity:** merged Node v2 `/api/nodes/v2/list` into the legacy `/api/servers` cache so the سرورها tab, dashboards, and Create/Edit dropdowns all show the same live WebSocket/heartbeat online status (shuttle no longer falsely "آفلاین").
- **Edit-tunnel robustness:** `refreshJCEntryExitSelects()` rebuilds jcEntry/jcExit options from the live cache + live v2 nodes on loadCore and on jcEdit (after refreshing heartbeat), so dropdowns are never blank and never show stale offline/online labels; `jcNodeOptValue` resolves stored `v2:<id>`/bare/self/legacy ids and stale ids matched to an online Node v2 by host/IP.
- **Submit/apply round-trip:** Node v2 `apply`/`action`/`core_install` RPCs now use a 90s timeout (was 12s) on the WS ack path; create→apply→ack correlation over Mother↔Node v2 WebSocket with per-request correlation IDs; both sides persist (pairs.json + meta) and survive reload + reopen Edit with PPv2/IP mode/SNI/profile/ports intact.
- **Orphan meta.json cleanup:** `readJCMeta` no longer spam-logs missing/corrupt meta.json to stderr; `listJCMetas` skips orphan dirs silently (tun-2 warning spam gone).
- **Pure fa/en labels, zero duplicate options, PPv2 toggle stays accurate after reload, zero silent failures.**
- **Tests:** `TestV219OnlineStatusParity`, `TestV219V2ApplyRoundTrip`, `TestV219StaleV2IdResolvesOnlineByIP`, `TestV219OrphanMetaGraceful`.
- **No changes to core-v0.6.2, sing-box, support-bot/, or any live server.** coreTagDefault stays `core-v0.6.2`.

## panel v2.1.8 — jooony-panel (جووونی‌پنل)

- **Edit-tunnel Node v2 Iran server fix (هسته):** the Edit form's "سرور ایران / سرور خارج" pre-selection now resolves stored `v2:<id>` (prefixed) or bare ids correctly, including stale IDs matched to an online Node v2 by host/IP, and creates missing options so the dropdown is never blank. Previously a tunnel stored with `entry_node = "v2:<id>"` opened with "سرور ایران" blank, and save failed with "سرور ایران و سرور خارج را انتخاب کنید". Submit now validates against the actual live selection and passes `v2:<id>`, `self`, and legacy ids identically.
- **PPv2 persistence fix:** `/api/core/tunnels` now returns `proxy_protocol` per tunnel, so the PPv2 checkbox survives reload + reopening Edit (was silently off).
- **Tests:** `TestV218EditTunnelV2IranPersistsPPv2`, `TestV218EditTunnelMissingMetaGraceful`, `TestV218EditTunnelStaleV2ByIPFallback`; updated `TestV215EditTunnelStaleNodePreselection` for the robust pre-selection path.
- **No changes to core-v0.6.2, sing-box, support-bot/, or any live server.** coreTagDefault stays `core-v0.6.2`.

## panel v2.1.7 — jooony-panel (جووونی‌پنل)

- **Node v2 in the jooony-core Install Target dropdown:** online Node v2 agent servers now appear (name + IP + `Node v2` badge + installed core version when known), selectable as `v2:<id>`. Remote core install/update on a Node v2 server routes through the agent WS `core_install` command (downloads the prebuilt binary from GitHub Releases, version-checks, swaps into place) and returns clear status/error feedback. Legacy SSH servers keep the HTTP remote-install path.
- **Deduplication of "همین سرور":** the local self server now appears exactly once in the Install Target list (previously shown twice).
- **Graceful orphan meta.json handling:** a missing/corrupt `meta.json` on an orphan core-tunnel directory (e.g. `tun-2`) no longer throws a raw filesystem path error in the UI; it is logged server-side as a warning and skipped without breaking other tunnels.
- **Tests:** `TestV217InstallTargetsIncludeV2NodesAndDedupSelf`, `TestV217RemoteCoreInstallRoutesToV2Agent`, `TestV217MissingMetaJSONGraceful`.
- **No changes to core-v0.6.2, sing-box, support-bot/, or any live server.** coreTagDefault stays `core-v0.6.2`.

## panel v2.1.6 — jooony-panel (جووونی‌پنل)

- **PROXY Protocol v2 toggle (حفظ IP واقعی کاربر):** new checkbox in the جووونی‌کور create/edit form (default OFF) — "PROXY Protocol v2 (حفظ IP واقعی کاربر)" / "PROXY Protocol v2 (Real Client IP)" with a one-line hint: enable *Accept Proxy Protocol* in 3x-ui / Pasargad first. Wired through panel JSON config generation, meta persistence, edit pre-selection, and a small **PPv2** badge on tunnel cards (only when enabled). Generated core config carries `proxy_protocol` only when enabled (default: zero extra bytes, 100% legacy behavior). Panel default core tag bumped to **core-v0.6.2**.
- **Tests:** `TestV216ProxyProtocolDefaultOff`, `TestV216ProxyProtocolConfigEmittedWhenEnabled`, `TestV216ProxyProtocolPersistenceRoundtrip`, `TestV216ProxyProtocolWiringInUI`. Core tag unchanged from panel perspective: core-v0.6.2.

## core-v0.6.2 — جووونی‌کور

- **HAProxy PROXY Protocol v2 (binary), optional per-tunnel flag `proxy_protocol` (default false):** exit side emits the exact v2 header (12-byte signature `0D 0A 0D 0A 00 0D 0A 51 55 49 54 0A`, command 0x21) once per new upstream TCP connection — 28-byte TCPv4 (0x11, len 12) or 52-byte TCPv6 (0x21, len 36), ports big-endian — BEFORE any payload bytes. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is normalized to TCPv4 so 3x-ui / Xray / Pasargad always parse cleanly; mixed families use the v6 form. The entry sends the real client address in-band on the mux stream; UDP flows are skipped gracefully. `proxy_protocol: false` (default) sends zero extra bytes — exact legacy behavior.
- **Tests:** byte-for-byte 28-byte IPv4 and 52-byte IPv6 headers, mapped-v6 normalization, default-off config back-compat, peer-prefix roundtrip, and an end-to-end mock-upstream test (header arrives once before payload, bidirectional streaming stays clean).

## panel v2.1.5 — jooony-panel (جووونی‌پنل)

- **Cyber Jooony mascot logo (lightweight):** the chibi mascot is embedded as `web/jooony-login.webp` (256×256 WebP, ~16 KB) shown centered at the top of the Login card (rounded, Warm Daylight border, soft shadow) and as a tiny 26px mini-avatar in the top header brand mark. Favicons are embedded 32/64 PNG (3/10 KB) and served from the Go binary via `/favicon-32.png`, `/favicon-64.png`, `/jooony-login.webp` — no extra static files, binary stays small. Tunnel/server cards are NOT cluttered.
- **Settings → Support/Docs Warm Daylight card:** the tiny footer links are replaced by a clear card "پیشنهاد، گزارش باگ و حمایت از جووونی / Ideas, Bug Reports & Support" with a one-line warm subtitle (no fake goal bar) and two clean buttons — primary amber to https://t.me/Ss124support_bot and secondary outline to the docs. Login screen keeps subtle Docs/Support links below the button.
- **i18n polish:** "حذف پنل / Uninstall Panel" now renders "حذف پنل" in fa and "Uninstall Panel" in en (pure strings). "تنظیمات پیشرفته (اختیاری) / Advanced (Optional)" is pure fa/en (removed the mixed "/ Advanced" line).
- **Edit-tunnel stale-node bug fixed:** when editing a جووونی‌کور tunnel whose entry/exit node id is stale (removed/offline), the pre-selection now falls back to matching host/IP, blanks the dropdown with a "re-select" hint when unresolved, and validates against CURRENT node ids on save (never the stale stored id) before the v2 pair call. Offline/apply errors pass through `jcErrWithNames`, which swaps raw hex node ids for their friendly server names. Added `TestV215EditTunnelStaleNodePreselection`.
- **Tests:** `TestV215EditTunnelStaleNodePreselection`. Core tag unchanged: core-v0.6.1.

## panel v2.1.4 — jooony-panel (جووونی‌پنل)

- **Real IPv4/IPv6 detection & pair selection for جووونی‌کور tunnels:** global unicast IPv4 and IPv6 detection on Mother, Node v2 agent hello/telemetry (backward-compatible with older v2.0.x–v2.1.3 agents without IP fields), and existing remote endpoints — strictly ignoring loopback, link-local (fe80::), ULA (fc00::/7), Docker/bridge, and tun interfaces. Crisp IPv4/IPv6 badges on server cards with "IPv6 ندارد" / "No IPv6" when absent. New IP Mode selector (Auto/IPv4/IPv6) in the جووونی‌کور pair wizard: when both endpoints have real public IPv6, Auto/IPv4/IPv6 are allowed and endpoints render as `[IPv6]:port`; when either endpoint lacks public IPv6, the IPv6 option is locked with a clear Persian/English message naming the server, and Auto automatically uses IPv4.
- **In-panel Update & Uninstall info (Settings):** safe atomic Update button kept working smoothly with a clear note that updating does not touch tunnels or require SSH. New compact "حذف پنل / Uninstall Panel" card in Settings showing the official `panel/uninstall.sh` curl one-liner with a one-tap Copy button and short explanation (previews files/logs/services first, `--dry-run` supported, `[0] Cancel / [1] Full wipe / [2] Keep config backup`). No dangerous 1-click self-destruct button in the web UI.
- **Docs & Support Bot links in panel:** subtle, compact links to Documentation (https://mjmjmull123-collab.github.io/jooony/) and Support & Donate Bot (https://t.me/Ss124support_bot) on the login screen and in the Settings help footer (uncluttered at 390px mobile).
- **Standardized curl one-liners:** README.md, README_FA.md and docs/ (index.html, fa/index.html, en/index.html) now use the official `panel/install.sh`, `panel/update.sh`, `panel/uninstall.sh` one-liners with clear notes (update leaves tunnels untouched; uninstall previews, supports --dry-run, offers [0]/[1]/[2]). No `support-bot/install.sh` mention.
- **Read-only findings:** core-v0.6.1 already parses and dials/binds `[IPv6]:port` cleanly; sing-box (1.14.9) supports IPv4/IPv6 selection for pairs; sing-box natively supports PROXY Protocol v2 (`proxy_protocol: true`).
- **Tests:** `TestV214GlobalIPv4Filter`, `TestV214GlobalIPv6Filter`, `TestV214OneSideMissingIPv6Lock`, `TestV214AutoFallbackToIPv4`, `TestV214IPv6PortFormatting`, `TestV214BackwardCompatOldAgent`. Core tag unchanged: core-v0.6.1.
- **Core tag unchanged:** core-v0.6.1 (no jooony-core changes for v2.1.4).

## panel v2.1.3 — jooony-panel (جووونی‌پنل)

- **Node v2 buttons fixed (no more `Unexpected token '<'`):** all `/api/nodes/v2/*` routes (ping, edit, action, update, clean-tunnels, bootstrap, list, pairs, remove) are registered from one shared map on both the main mux and the `PANEL_PATH` prefix, plus a JSON 404 fallback for unknown `/api/nodes/v2/*` paths — the SPA HTML fallback is gone. All errors/auth/offline responses are clean Persian JSON. The five card buttons each define `d = I18N[lang]` locally (fixed undefined `d`). `nodeV2` record now carries role/quota_gb + telemetry, and `/api/server/update` accepts Node v2 ids (role + quota saved on the hub record).
- **ZERO-SSH atomic updates for Mother AND Node v2 agents:** `panel/update.sh` now detects both layouts — `jooony-agent.service` (default `/usr/local/bin/jooony-panel`, or `ExecStart` path) and `jooony-panel.service` (`$SB_DIR/bin/jooony-panel`) — writes a temp file in the same directory, `chmod 0755`, keeps `.bak`, atomically `mv -f`s over the target (no `Text file busy`), then restarts the owning unit (`systemctl restart jooony-agent.service` / `jooony-panel.service`) and waits for health/active. Two targets on one host are de-duplicated and both updated. `agentUpdate` now uses the same shared `atomicSwapBinary` helper (temp file + rename + `.bak`), replies before restarting `jooony-agent.service`, and auto-reconnects; Mother's `node_update` RPC waits up to 15s for the agent's new version and returns it in the JSON. Updating Mother never restarts agent units.
- **Node v2 wired into Settings & Dashboard:** Settings → بهینه‌سازی سرور (ظرفیت بالا) and سنجش مسیر دو سرور dropdowns include Node v2 agents (`v2:<id>` → label `… · Node v2`); tuning status/apply/rollback and pair-probe resolve `v2:<id>` and bare hub ids, sending `tuning_*` / `probe_pair` RPCs to the agent. Dashboard connected-servers cards merge legacy + Node v2 cards (CPU/RAM/TX/RX/version). Node v2 cards in Servers tab show the editable ایران ✎ / خارج ✎ role pill and quota mini-box.
- **Iran-only TX/RX aggregation:** `/api/net/stats` now returns an `iran` block (`servers`, `tx_total`, `rx_total`, `quota_total_gb`, `iface`) strictly from servers tagged `role=iran` (legacy + Node v2 telemetry), never falling back to Mother Finland's eth0 traffic. With 0 Iran servers the slim Dashboard bar shows «سرور ایران ثبت نشده» with 0 B and hides the interface/quota rows.
- **Balanced Servers desktop grid:** both legacy and Node v2 grids now use the same responsive `.grid.srv-grid` (`1fr` on mobile, `repeat(auto-fit,minmax(320px,1fr))` ≥768px, `minmax(340px,1fr)` ≥1200px) — cards no longer squish/stretch or sit skinny right of empty space.
- **Legacy terminal CLI removed from GitHub:** `jooony.sh` and `sb-tunnel.sh` removed from the repo (full byte-identical backups remain in `/root/backup-cli/` along with `jooony-beta.sh` and `jooony-panel.prev`); README.md / README_FA.md no longer advertise the old CLI menu.
- **Tests:** `TestV213NodeV2RoutesAllExistAndJSON`, `TestV213AtomicSwapBinary`, `TestV213IranOnlyTrafficAggregation`, `TestV213NodeV2MetaAndVersionWait`, `TestV213TuningV2Resolution`, `TestV213ScriptsAndFrontendWiring`. Core tag unchanged: core-v0.6.1.

## panel v2.1.2 — jooony-panel (جووونی‌پنل)

- **Node v2 i18n fixed:** v2 card labels (CPU/RAM/Disk/Uptime, Ping/Edit/Restart/Update/Clean) now resolve through `I18N[lang]` — no raw `v2*` keys ever render. fa + en translations added.
- **`/api/net/stats` fixed:** `iface` returns the real primary interface (never empty / never "face"); JSON fields match the JS reader (`rx_bytes`/`tx_bytes` + `rx_total`/`tx_total`/`rx_rate`/`tx_rate`). Delta accumulation persists TX/RX totals in `panel.conf` so reboot does not reset accumulated usage. New `POST /api/net/stats/reset` + "ریست ماهانه" button.
- **Slim Dashboard summary bar:** one slim card shows "مصرف سرورهای ایران (N سرور)" with combined TX/RX progress bars, quota bar, and "مشاهده جزئیات ←" → Servers tab.
- **Per-Iran-server card:** auto-detected Iran/foreign role with 1-click editable pill (ایران ✎ / خارج ✎). Iran servers show live TX/RX mini-box, optional quota GB with % bar, and "ویرایش سقف" / "ریست ماهانه".
- **Old v2.0.0 agent message:** clicking "به‌روزرسانی نود" on a v2.0.0 agent lacking `node_update` RPC shows a clear Persian message telling the user to run `panel/update.sh` once — never fails silently.
- **SSL/HTTPS cleanup:** "آستانه هشدار آپلود (%)" moved out of the SSL accordion into its own row. RTL fixed: "خاموش (فقط HTTP)". SSL status shows "فعال تا <expiry>" or clear Persian error.
- **Tests:** `TestV212I18nV2KeysComplete`, `TestV212NoRawV2KeyRenders`, `TestV212NetStatsDeltaAccumulation`, `TestV212NetStatsIfaceNotFace`, `TestV212PerIranServerFilter`. Core tag unchanged: core-v0.6.1.

## panel v2.1.1 — jooony-panel (جووونی‌پنل)

- **Node v2 server card parity:** v2 node cards now match legacy nodes: live metrics (CPU load, RAM, Disk, Uptime) via agent heartbeat/status RPC, plus actions پینگ, ویرایش, ریستارت, به‌روزرسانی نود, پاک‌سازی سرگردان and keptIP/نسخه پنل/نسخه هسته/آخرین به‌روزرسانی/Arch/حذف ایمن. Old v2.0.0 agents that never send telemetry render «—» gracefully (no UI crash).
- **Node v2 pair cards by tab:** `#v2PairsCard` is strictly filtered — هسته جووونی (core) pairs under the هسته جووونی tab, sing-box pairs under the sing-box tab.
- **Live Upload/Download (TX/RX) + asymmetric ratio:** primary non-loopback interface counters from `/proc/net/dev` shown on the Dashboard and in the Server section (amber TX, blue RX, ratio % pill). Settings has an upload warning threshold (default 90%) with a soft amber badge when exceeded — informational only, no synthetic traffic.
- **Optional Let's Encrypt HTTPS (autocert):** Settings lets users with a domain pointing to the server enable automatic TLS on :443. Fail-safe: empty/invalid domain or DNS mismatch keeps the HTTP listener running and shows a Persian error; the panel is never locked out.
- **Tests:** `TestV211TelemetryBackwardCompat`, `TestV211PairTabFilter`, `TestV211TxRxRatioAndThreshold`, `TestV211HTTPSDomainValidation`, `TestV211HTTPSSettingsHandlerFallback`, `TestV211SettingsJSONRoundTrip`. Core tag unchanged: core-v0.6.1.

## panel v2.1.0 — jooony-panel (جووونی‌پنل)

- **Mother self ⇄ Node v2 pairing:** `self` is now a first-class orchestrator node (`hub.orbResolve` → `localOrchNode` with real IPv4 + hostname). Covers `self → v2` and `v2 → self` for both jooony-core and sing-box (sing-box v2 stays direct-only). Pair UI/backends no longer say «برای جفت Node v2 باید هم ورودی و هم خروجی نود v2 باشن» when one side is this server.
- **Same-node self-loop rejected:** `validatePairSpec` and legacy `createPairedTunnel` reject entry == exit (UI shows «ورودی و خروجی نمی‌توانند یک نود باشند»). Fixed node-id → select-option mapping in `jcEdit` (self / legacy / `v2:<id>` / IP fallback so both sides never render the same name) and `v2NodeName("self")` → «این سرور (مادر)».
- **Sing-box wizard & port probe resolve Node v2 + Mother:** `/api/probe/exit-ports` resolves `self` locally, Node v2 by id or registered IP via new `probe_listen` RPC (`probeListenResults` shared with the local endpoint), then legacy; wizard passes `node_id` from the orchestrator id (`data-v2` / `data-self` / `data-id`). Wizard creation routes any pair with a v2 side through `/api/nodes/v2/pairs` (self counts as orchestrator side); legacy/self-only pairs stay on `/api/tunnel/create`.
- **Deleted legacy node ids never shown raw:** new JS `jcNodeLabel(name, ip, id)` → name, else peer IP, else «نود حذف‌شده» / "deleted node". Applied to core cards, roads and unified dashboard list. Backend `/api/core/tunnels` resolves `entry_node_name`/`exit_node_name`/IPs for `self` and v2 nodes too (fallback `localOrchIP()` / hub records).
- **Update checker root fix:** `validUpdateTag` accepts any `vN.x.y` with N ≥ 1 (v1/v2/v3/v5+ forever; v0.x and garbage rejected). `checkUpdate()` shows the real backend `error` text when `ok:false` instead of always the mirror-down string.
- **Node v2 hello metadata:** agent hello carries `core_version` from `jooony-core version` (2s timeout, empty when absent); record + `/api/nodes/v2/list` expose `core_version`, so node cards show the installed core version.
- **Installer guard (`panel/install.sh`):** detects an existing install (unit, binary or `panel.conf`) *before* port selection; refuses without `--reinstall` (tells user to run `jooony update`), and with `--reinstall` stops the service, reuses the recorded `PANEL_PORT`, preserves `panel.conf`/nodes/tunnels. A live panel is never moved to a random port and credentials are never regenerated.
- **`jooony update` + `panel/update.sh`:** panel binary ONLY — `/releases/latest` → arch binary → size + ELF magic check → `jooony-panel.bak` backup → atomic swap → restart only `jooony-panel.service` + `/api/health` wait. Never touches core, config, port, password, NODE_TOKEN or tunnels.
- **`jooony uninstall` + `panel/uninstall.sh`:** prints the exact list of jooony-owned items and asks `[y/N]` (default NO; `-y` skips). Removes `jooony-panel.service`, `jooony-agent.service`, legacy `sb-tunnel-panel.service` / `sb-tunnel.service`, `jc-tun-*` / `sb-tun-*` units, `/usr/local/bin/jooony*` + panel/agent binaries, `/opt/sb-tunnel`, `/var/log/jooony-*.log`. Unrelated services (3x-ui, Marzban, Docker, gre-panel, SSH, nginx) untouched.
- **Tests:** `TestV210ValidUpdateTag`, `TestV210SelfNodeAndPairValidation`, `TestV210ProbeResolvesNodeV2`, `TestV210DeletedNodeLabelFallback`, `TestV210AgentHelloCoreVersionField`, `TestV210ScriptsGuards` (bash -n + guard ordering + uninstall default-NO dry run); `TestV111UpdateSemver` updated for the vN rule; `startV2Agent` now waits for agent exit before TempDir cleanup (fixes a flaky cleanup race). Core tag unchanged: core-v0.6.1.

# Changelog

Full release notes also live on [GitHub Releases](https://github.com/mjmjmull123-collab/jooony/releases).

## panel v2.0.0 — jooony-panel (جووونی‌پنل)

- **Node v2 control plane (reverse WebSocket):** replaces the legacy node HTTP bridge with one outbound WebSocket per node to the mother panel (`/node/v2/ws`). JSON RPC envelope `{id,cmd,payload,ts,mac}` signed HMAC-SHA256 with a per-node secret; only the first `hello` is unsigned (bootstrap token or saved secret); replay and >90s skew are rejected. 12s RPC timeout, reconnect backoff 300ms→3s.
- **15-minute one-time bootstrap token:** `POST /api/nodes/v2/bootstrap {name}` returns `{ok,token,command,ws_url,name,expires_in:900}`; first hello mints the per-node secret (`agent_secret.json`, chmod 600) and burns the token.
- **One-line installs `jooony-agent.service`:** downloads Mother's own binary from `/download/jooony-panel-linux-<arch>`, writes a dedicated systemd unit (`Restart=always`, nohup fallback), `systemctl daemon-reload && enable && restart jooony-agent.service`. Never references or restarts `jooony-core`, `sing-box` or any tunnel unit.
- **Unified orchestrator (jooony-core + sing-box):** `POST /api/nodes/v2/pairs` ops `create|apply|status|ping|action|delete|list`. Listener-first lifecycle (listener apply → wait ready → dialer apply → rollback listener on dialer failure). Core pairs mint the shared keypair + peer addressing on Mother; sing-box pairs apply exit (`foreign`) first, read its `connect_code`, then apply entry (`iran`). One normalized status/ping schema for both engines: `{active, sessions, profile, transport, listener, dialer}` + `tcp_ok`/`verdict`, per side `{node_id, node_name, role, online, active, state, sessions, profile, transport, listen_port, error}`.
- **Node registry API:** `GET /api/nodes/v2/list` (`id,name,online,arch,version,ip,created_at,last_seen`), `POST /api/nodes/v2/remove {id}` (kicks conn, deletes record, prunes pairs referencing it → `removed_pairs`). New `/api/nodes/v2/*` and `/node/v2/ws` routes also dispatch under `PANEL_PATH`; the bootstrap one-liner carries the secret prefix.
- **Panel UI (Warm Daylight preserved):** Add Server calls `/api/nodes/v2/bootstrap` first (legacy `/api/servers/provision` fallback) and shows the exact command with 1-tap copy (`#srvCmdText`, `#srvCmdExpiry` 15-minute note); Servers tab renders v2 nodes (`#v2NodesCard`) with online/offline badge, panel/core version, last seen and safe remove; legacy nodes stay visible/read-only-compatible. Tunnels tab renders v2 pairs (`#v2PairsCard`) with apply/start/stop/restart/status/ping/delete, honest RTL status chips (overall + per-side entry/exit lines, `TCP: OK/down`, active profile/transport, «فعال — بدون نشست» only when `active && sessions===0`). jooony-core selects (entry/exit as `v2:<id>`, install target excludes v2 ids) and the 5-step sing-box wizard (`data-v2`) route both-v2 pairs through Node v2.
- **Fix:** `copySrvInstallCmd` read the hidden legacy `#srvInstallCmdText`; now reads the visible `#srvCmdText` first, then delegates to `copyText`. `journalTail` runs `journalctl -u` directly (was `systemctl: invalid option -- 'u'`).
- **Deps:** `github.com/gorilla/websocket v1.5.3` (single writer per conn guarded by mutex; agent dispatches signed requests sequentially for deterministic listener/dialer order).
- **Core tag unchanged:** core-v0.6.1 (no jooony-core changes for v2.0.0). Tests: `TestNodeV2*` (7 tests) — join/single-use token, remote pair lifecycle + normalized status/ping, rollback on dialer failure, reconnect restores online, envelope/bootstrap auth (401), one-liner bash syntax + sandboxed unit render + systemctl calls, pair list + safe node remove.

## panel v1.9.5 — jooony-panel (جووونی‌پنل)

- **Bugfix:** `remote_pair` start/restart now starts the LISTENER side first (exit on `direct`, entry on `reverse`) and waits for it to accept (~2 s / poll-ready) before starting the dialer, so the dialer never races into `Connection refused` — applies to `apiCoreActionHandler`, `apiCoreCreateHandler`/`apiCoreApplyHandler` create/edit, and Mother→remote apply.
- **Bugfix:** `apiCoreTunnelsHandler` now aggregates per-tunnel health from BOTH entry and exit nodes (`/api/core/health?id=`) instead of node-level `/api/health` on the first node only, so `sessions`, `active_profile`, `active_transport` are real and the badge never shows stale «بدون نشست» / `inactive`.
- **Bugfix:** `jcHealth()` / `jcPing()` render `remote_pair` per-node results (`nodes[]`); `jcPing` no longer reads missing top-level `tcp_ok`/`sessions`.
- **Feature:** `renderRoads()` updates road cards in place (text nodes + `classList`) instead of `innerHTML` rebuilds, so CSS car animations are never restarted mid-drive; 50/50 smoothing over ~2–3 ticks with one-tick hold for brief 0 B/s, zero cars on sustained idle, `قطع / خاموش` when down.
- **Fix:** `apiCoreApplyHandler` no longer merges `stripe_lanes`/`ratio_balance` from old meta, so explicit resets to auto/off reach both remote nodes; edit now syncs profile + lanes to both entry and exit.
- **Core tag unchanged:** core-v0.6.1 (no jooony-core changes for v1.9.5). Regression tests added: `TestV195*` (6 tests) covering listener-first ordering, profile sync to both nodes, and health/ping/status aggregation.

## panel v1.9.4 — jooony-panel (جووونی‌پنل)

- **Bugfix:** `entry node not found` / `exit node not found` error on remote_pair tunnel **delete**. `apiCoreDeleteHandler` now applies the same Mother-vs-remote guard already used for action/health/ping: Mother (both pair nodes registered) forwards delete to both remote endpoints then drops its record; a remote endpoint executes local `removeJCLocal` only and never re-resolves Mother's `entry_node`/`exit_node` IDs against its own (empty) node registry. Added regression tests `TestV194RemotePairDeleteRemoteEndpoint`, `TestV194RemotePairDeleteMother`, and `TestV194RemotePairCreateRollbackNoNodeNotFound` verifying zero "node not found" errors.
- **Core tag unchanged:** core-v0.6.1 (no jooony-core changes for v1.9.4).

## panel v1.9.3 — jooony-panel (جووونی‌پنل)

- **Bugfix:** `ReferenceError: d is not defined` crash on Nodes tab ("سرورها") and Tunnels → jooony-core tab ("تانل‌ها → هسته جووونی") on live v1.9.2. Root cause: `renderKPI()` referenced `d.kpiSB`/`d.kpiJC` without declaring `var d = I18N[lang];`. Declared `d` at the top of `renderKPI()`. Both tabs now load without crashing.
- **Bugfix:** `entry node not found` / `exit node not found` error on remote_pair tunnel actions (start/stop/restart/health/ping). Mother forwards the action to both remote endpoints so each executes it as a LOCAL single-node tunnel; a remote endpoint no longer re-resolves Mother's `entry_node`/`exit_node` IDs against its own (empty) node registry — it falls back to running the action on its own unit. Added Go integration test `TestV193RemotePairNoNodeNotFound` (Mother → Entry → Exit HTTP) verifying zero "node not found" errors.
- **Login Donate:** Escape-key close, `aria-hidden` toggling, and `z-index: 9999` on the Donate modal so it renders above the login card; copy helper uses `execCommand('copy')` fallback on HTTP.
- **Core tag unchanged:** core-v0.6.1 (no jooony-core changes for v1.9.3).

## panel v1.9.2 — jooony-panel (جووونی‌پنل)

- **Bugfix:** `ReferenceError: d is not defined` crash on Nodes tab ("سرورها") and Tunnels → jooony-core tab ("تانل‌ها → هسته جووونی"). Root cause: `renderKPI()` referenced `d.kpiSB`/`d.kpiJC` without declaring `var d = I18N[lang];`; fixed by declaring `d` at the top of `renderKPI()`. Both tabs now load without crashing.
- **Bugfix:** Login-screen "♥ حمایت از جووونی" button now opens the shared Donate modal (the modal markup is outside the auth-gated `appView` container); added Escape-key close, `aria-hidden` toggling, and `z-index: 9999` so it renders above the login card. Copy helper works on HTTP via `execCommand('copy')` fallback when `navigator.clipboard` is unavailable.
- **Core tag unchanged:** core-v0.6.1 (no jooony-core changes for v1.9.2).

## panel v1.9.1 — jooony-panel (جووونی‌پنل)

- **Honest two-way road animations:** green rx lane animates right→left, amber tx lane left→right (true bidirectional), each gated on its own real rx_bps/tx_bps — zero cars at 0 B/s, cars only on real traffic tiers, down tunnels show «قطع / خاموش».
- **Global donate button:** sleek ♥ حمایت button in the persistent top header (every tab, mobile-safe) and on the Login screen footer; both open the same Donate modal (USDT BEP20/TRC20, 1-tap copy + network warning). Settings button kept.
- **Accurate «تانل‌های فعال» KPI:** Dashboard counts active tunnels across BOTH sing-box and jooony-core, with a sing-box/core breakdown.
- **Core tag unchanged:** core-v0.6.1 (no jooony-core changes for v1.9.1).

## panel v1.9.0 — jooony-panel (جووونی‌پنل)

- **UI redesign (Warm Daylight, mobile-first RTL/LTR):** ivory cards/borders palette (#FAF7F2 / #FFFFFF / #E8DFD3 / #C26A27 / #059669 / #DC2626), Persian branding جووونی / هسته جووونی / جووونی‌کور.
- **Dashboard:** replaced the old vague live animation with a Connected Servers grid (name, IP, live dot, CPU/RAM, tunnel count, tap for details), real-data straight tunnel roads («جاده‌ی زنده تانل‌ها») and a unified search/filter/list across jooony-core + sing-box + remote tunnels (badges جووونی / sing-box / ریموت).
- **Honest live roads:** rates come from real byte-counter deltas (Δrx/Δt, Δtx/Δt via `/api/live/traffic` rx_bps/tx_bps); idle (0 B/s) shows «آرام · 0 B/s» with zero cars, down shows «قطع / خاموش» with zero cars; cars only appear on real traffic tiers (<100 KB/s = 1, 100 KB/s–2 MB/s = 2, >2 MB/s = 3) on separate green rx / amber tx lanes.
- **Tunnels tab:** segmented switcher (هسته جووونی | sing-box); jooony-core segment shows a friendly install card («نصب هسته جووونی (core-v0.6.1)») when not installed, or a slim bar with target selector + «بروزرسانی / تغییر نسخه» when installed.
- **Donate:** ♥ حمایت از جووونی button in Settings opens a modal with USDT BEP20/TRC20 addresses and 1-tap copy + network warning.
- **Removed:** all seasonal particle/animation effects (CSS/JS particles + Settings toggle); the triple calendar (Jalali/Gregorian/Hijri) is kept intact.
- **Kept:** all existing backend APIs, tunnel logic (incl. v1.8.10 remote_pair fixes and Add Server one-line auto-join), Settings accordions, Reports tab.
- **Core tag unchanged:** core-v0.6.1 (no jooony-core changes for v1.9.0).

## panel v1.8.10 — jooony-panel (جووونی‌پنل)

- **Fix:** removed the extra 1-line install helper box from Add Server; restores the clean «نصب سریع (تک خطی)» auto-join flow (type name → generate join command → auto-detect IP/arch/port → auto-connect).
- **Fix remote_pair edit/list:** entry_node and exit_node are always returned by the list API and read accurately by jcEdit — never falling back to "this server" for a remote_pair tunnel. Editing a remote_pair tunnel preserves both entry_node and exit_node and re-applies to both remote nodes with the same exit-first rollback on failure.
- **Fix remote_pair card:** tunnel card shows both sides in RTL (e.g. شاتل ⇄ هلند) with a clean "ریموت" badge (dir="auto", not the broken "ر remote").
- **Fix remote_pair live status:** list API forwards a short-timeout health check to entry_node and exit_node so the card never shows stale "inactive" when a remote node is reachable/running.
- **Core tag unchanged:** core-v0.6.1 (no jooony-core changes for v1.8.10).

## panel v1.8.9 — jooony-panel (جووونی‌پنل)

- **Remote node-to-node tunnel orchestration**: a user logged into any Mother panel can create and manage a jooony-core tunnel between any two other added nodes (entry + exit), reusing existing panel + NODE_TOKEN APIs. The local <-> remote path is 100% unchanged; remote-pair is an isolated branch applied exit-first then entry-first, with rollback + "peer out of sync" error on persistent peer failure, and a lightweight Mother-panel record (remote_pair, entry_node, exit_node) shown with a badge in the tunnel list.
- **1-line node setup helper**: Add Server modal now shows a copy-pasteable install command for new nodes, plus a note to paste the printed panel URL + NODE_TOKEN back into the form.
- **Frontend**: remote-pair badge in the tunnel list + en/fa i18n strings.
- **Core tag unchanged**: core-v0.6.1 (no jooony-core changes for v1.8.9).

## panel v1.8.8 — jooony-panel v1.8.8

- **Peer apply retried + honest failure**: remote `/api/core/tunnels/apply` now retries twice (2s/6s backoff) before giving up; on persistent failure the panel returns a clear "peer out of sync" error instead of silently leaving entry and exit on divergent transports (which broke tunnel handshakes and UDP forwarding).
- **Default core tag bumped to core-v0.6.1** (binary install, fallback profiles JSON).

## core-v0.6.1 — jooony-core (جووونی‌کور)

- **Real UDP sessions**: the entry now keeps ONE persistent mux UDP stream per client SocketAddr with concurrent send/receive loops — datagrams are no longer serialized behind a 5s reply wait, so multi-packet handshakes (WireGuard, Hysteria2/QUIC) flow instead of stalling.
- **Stable exit source port**: the exit binds ONE UdpSocket per UDP stream for the whole session (evicted after 60s idle) — stateful local services (WireGuard, Hysteria2/QUIC, xray) always see the same source port per client session and stop dropping packets as "new peers".
- **E2E regression test** `loopback_udp_multipacket_session`: direct AND reverse, protocol="both", transport=tcp (auto chain[0]), profile=adaptive; 5 back-to-back datagrams (148 B + 1300 B mix) all echoed intact with the exit mock service seeing one consistent source port.
- CI GREEN (52 passed / 0 failed); jooony-core-linux-amd64 + jooony-core-linux-arm64 released.

## panel v1.8.7 — jooony-panel v1.8.7

- **Forwarding protocol forced to "both" (TCP+UDP)** on every tunnel in direct & reverse — the manual protocol dropdown is gone; legacy meta values tcp/udp/empty are tolerated without error.
- **Clean transport menu**: auto (recommended), tcp, httpupgrade (+TLS toggle, auto-enabled when SNI is set), kcp; quic removed from the UI (legacy quic/tls/ws/httpupgrade_tls metas stay compatible and are normalized).
- **4 final profiles**: adaptive (default), balanced, ultra_speed, gaming; legacy aliases throughput/low_latency/fast/extreme/stealth normalize cleanly.
- **TCPMux Stripe**: Auto (0) or 1..8 exposed in create/edit; Auto leaves stripe_lanes unset so core picks per profile (gaming 1, others 4).
- **publish.sh fixed**: release `tag_name` always carries the leading `v` (e.g. `v1.8.7`, matching the git tag); release body references core-v0.6.0.

## core-v0.6.0 — jooony-core (جووونی‌کور)

- **Always-on TCP+UDP ("both")** forwarding by default for all transports (tcp, httpupgrade, kcp, auto) in both direct & reverse modes; legacy explicit "tcp"/"udp" values still parse cleanly.
- **Reverse UDP-forward fixed** — entry-side session lookup for reverse-mode datagrams; per-stream UDP kind tag (stream-id bit 1) keeps TCP reliable under "both".
- **quic/quinn removed entirely** (3 transports + auto).
- **4 profiles**: adaptive (default), balanced, ultra_speed, gaming; aliases throughput→ultra_speed, low_latency→gaming.
- `DEFAULT_FWD_LISTEN = "0.0.0.0"`; `stripe_lanes` manual 1..=8 or auto; protocol default "both".
- CI GREEN (51 passed / 0 failed); jooony-core-linux-amd64 + jooony-core-linux-arm64 released.

## panel v1.8.6 — UDP/kcp ping check fix

## core-v0.5.1 — reverse TCP listener 0.0.0.0 fix

## panel v1.8.5 & core-v0.5.0 — kcp + tls toggle + live status

## panel v1.8.4 — Warm Daylight mobile UI polish

## v1.7.0 (panel) + core-v0.3.0 — Living jooony-core (phase 2)

- **TCPMux striping / multi-lane** — every tunnel now spreads new user streams across up to 8 encrypted mux lanes (`stripe_lanes`, default 4 for balanced/throughput/adaptive, 1 for gaming/stealth; legacy configs keep their old behavior). Lanes are chosen least-loaded with a round-robin tie-break so one heavy download cannot pin latency for other users. Each lane keeps full end-to-end Noise IK encryption and works on any Linux kernel (no kernel 6.6+ requirement).
- **Optional IPv6 failover** — `peer_v6` (dialer) and `listen_v6` (listener) are additive; when configured, alternating lanes prefer IPv6 and immediately fall back to IPv4, while IPv4-only servers stay byte-for-byte compatible.
- **Optional Traffic Ratio Balancer (OFF by default)** — `ratio_balance`, `target_rx_ratio` (default 1.0) and `ratio_cap_mb_per_hour` (default 25) on Entry top up the download side with bounded zero-fill streams (mux port 0) when rx/tx falls below target. The hourly cap is clamped by the Resource Governor tier (25/50/100 MB/h) and the balancer is never enabled unless explicitly requested. It balances traffic ratios within the cap; it does not remove real user download bytes.
- **Security hardening** — (1) **Session rekeying**: after 16 MB of tunnel traffic or 300 s, the initiator runs a fresh Noise IK handshake inside the live encrypted stream and both directions swap keys together, giving forward secrecy; tested both ways across rekeys. (2) **Anti-replay**: every record carries a monotonic sequence checked against a 128-bit sliding window; duplicates/old frames are dropped immediately and counted as `replays_dropped` in health JSON. (3) **Active-probe resistance**: httpupgrade now defers the `101` reply until the Noise handshake succeeds, so scanners that send an invalid handshake/PSK receive zero bytes and a clean close; no tunnel error strings or version banners are emitted.
- **Health JSON additions** — `stripe_lanes`, `lanes` (live lanes), `traffic` (`tx_bytes`/`rx_bytes`), `ratio` (`enabled`, `target_rx_ratio`, `cap_mb_per_hour`, `used_bytes_hour`, `filled_bytes`), `rekeys`, `replays_dropped`; existing keys unchanged.
- **CDN probe error details fixed** — the probe now always returns a concise reason or HTTP status (`HTTP 521`, `HTTP 525`, `HTTP 526`, `HTTP 404`, `TLS handshake failed`, `timeout`, `connection refused`), and the UI renders `ip:port · reason` without the trailing colon glitch.
- **Panel integration** — tunnel create/edit form gained optional `stripe_lanes` (1–8, default 4), `ratio_balance` toggle with `target_rx_ratio` and `ratio_cap_mb_per_hour` plus the one-line Persian/English note; health details show lanes, tx/rx, rekeys and replays_dropped without cluttering the mobile card. Default core tag is `core-v0.3.0`; existing tunnel configs and meta (lacking the new fields) remain valid and unchanged.

## v1.6.0 (panel) + core-v0.2.0 — Living jooony-core (phase 1)

- **Entry dead-session detection fixed** — when the Exit is killed or drops, `secure::wrap` now propagates EOF both ways via explicit stop signals + half-close shutdown, so the Entry mux reader sees EOF immediately, the pooled handle is marked closed, the dead session is evicted, and `sessions` drops back to 0 instead of lingering in `CLOSE-WAIT`. Regression tests: `peer_death_propagates_eof_to_wrapped_stream` (secure) and `dial_session_closes_promptly_when_exit_dies` (proxy).
- **Resource Governor (`core/src/governor.rs`)** — on startup measures CPU cores (`available_parallelism`), total/available RAM (`/proc/meminfo` MemAvailable) and disk for the tunnel state dir (`statvfs`), derives RAM-tier bounded limits (4/8/16 sessions) and the dynamic learning-memory cap: full **15 MB** on spacious disks, scaled to 1–3 MB when free space is tight, with a 256 MB safe margin. Exposed in health JSON as `governor` (`cpu_cores`, `ram_free_mb`, `disk_free_mb`, `mem_cap_bytes`, `mem_used_bytes`, `tier`).
- **Bounded adaptive engine (`core/src/adaptive.rs`) + 5th profile `adaptive`** — per-peer scores for each (transport, profile) pair from real events (handshake fail, reset, timeout, dead-session drop, RTT); repeated failures or sharp RTT degradation trigger exponential cooldown (30 s → 5 min) with automatic re-probe; state persisted atomically to `adaptive-state.json` in the tunnel state dir, strictly bounded by the governor cap and pruned only by lowest value / oldest entries when tight. Pure local statistics — no self-modification, no external API. The four manual profiles (balanced, gaming, throughput, stealth) and all legacy aliases/transports are unchanged.
- **Panel integration** — `adaptive` is valid and the default profile for newly created tunnels (existing tunnels untouched), labelled «هوشمند (تطبیقی)» with a one-line inline Persian note, and the tunnel card / health view shows governor tier, learning memory used/cap (of 15 MB) and the active adaptive choice. Default core tag is `core-v0.2.0`.

## v1.5.5 (panel) + core-v0.1.5

- **Cloudflare CDN rules are now enforced** — with a **CDN IP** set the panel rejects everything that could never work: `auto` transport (its listener only serves plain `tcp`), `reverse` mode (the origin would be the Iran side), a `sni` that is blank or an IP (it silently became `www.microsoft.com`), and a tunnel port outside Cloudflare's HTTPS set (443/2053/2083/2087/2096/8443). The CDN fields only appear for **httpupgrade + direct**.
- **Free port 443 is no longer reserved** — `jcCheckConflicts` only reserves 22 and the panel port; 80/443 count as busy only when something is actually listening. Cloudflare dials the origin on **443** by default, so the old blanket reserve made the default CDN setup impossible from the UI.
- **CDN-aware Ping / Reachability** — the probe now dials `cdn_ip:tunnel_port` (was the exit's raw IP, which flipped ping red/amber whenever the CDN IP was toggled) and returns a concrete hint: Cloudflare SSL/TLS must be **Full**, origin port 443 or an Origin Rule, SNI = the orange-cloud domain.
- **Honest status colors** — tunnel card chip and the Health line are amber (`بدون نشست`) while `sessions == 0` instead of bright green; green now means a live session.
- **CDN helper text rewritten** (fa/en) — A record → Exit IP with orange cloud ON, SSL/TLS mode **Full** (Flexible and Full (strict) fail with the self-signed origin cert), origin port 443 or an Origin Rule, direct + httpupgrade + SNI = the domain.
- **End-to-end CDN probe** (`panel/cdn.go`) — replaces the hardcoded `:443`/`cloudflare.com` handshake scan: it performs the real dial (TCP → TLS with the entered SNI → HTTP upgrade with `Host` = the domain on the real tunnel port) and reports the measured RTT, TLS time and the HTTP status code (`101` = works; `400/403/521/526` shown as-is). An unreachable/unknown Iran entry node is now an error instead of a silent local scan.
- **`jooony-core` 0.1.5** — client sockets now wait up to 800 ms for the first tunnel session (`pool.pick` warm-up/reconnect retry) instead of being closed immediately, and the httpupgrade `101` reply carries a proper `Sec-WebSocket-Accept` header.

## v1.5.4 (panel) + core-v0.1.4

- **Fixed httpupgrade through Cloudflare CDN (sessions: 0)** — root cause: `httpupgrade` spoke plaintext HTTP (no TLS) to the Cloudflare HTTPS edge on ports like 2053, so the edge dropped it. `jooony-core` 0.1.4 adds `httpupgrade_tls`: when a **CDN IP** is set with `httpupgrade`/`auto`, the dialer does TLS (SNI = domain) → HTTP upgrade (Host = domain) → 101, and the exit origin accepts TLS too. Added a clear warning in «هسته جونی» when CDN IP is set: A record → Exit IP with orange cloud ON, mode `direct`, and a Cloudflare-supported port (HTTPS: 443/2053/2083/2087/2096/8443 · HTTP: 80/8080/8880/2052/2082/2086/2095).
- **Fixed topology card peer resolution** — Iran/Foreign node cards now resolve names, IPs, CPU %, RAM % and online state from the live links' far-end IP + `servers.json`, working on both the Iran and Foreign panel (no more «سرور مقابل ثبت نشده» while a tunnel is live).
- **Fixed live throughput showing —** — `ss -tInp` used an invalid `-I` flag (iproute2: `invalid option -- 'I'`), so sampling always failed. Now runs `ss -tinp` (with `-tnpi` fallback) and also accepts `bytes_acked` when `bytes_sent` is absent. Unknown stays `—`.
- **Compact mobile topology card** — on phones (~390px) Iran | Exit micro-cards sit side by side with a slim animated SVG bridge and inline metric pills (rate / conns / RTT) underneath, roughly half the previous height with no horizontal overflow.

## v1.5.3 (panel) + core-v0.1.3

- **Live network topology card** at the top of the dashboard (Warm Daylight): Iran (entry) node card on the right, Foreign (exit) node card on the left with live CPU/RAM %, online dots, and an SVG dual-lane curved bridge with CSS/SMIL animated flow dots (green outbound, amber inbound). Floating real metric badges show total live throughput, active connection count and measured RTT — `—` when unavailable, never invented numbers.
- **Compact live tunnel rows** for both `sb-tun-*` and `jc-tun-*`: engine type, direction (مستقیم / معکوس), active transport badge (`auto → tls`), live throughput, connection count, RTT and a lightweight inline SVG sparkline built from the last 15 real browser-side samples.
- **Real `active_transport` reporting** — `jooony-core` now reports the transport actually carrying sessions in its health JSON (`active_transport`, e.g. `tcp`, `tls`, `httpupgrade`); the panel shows `auto → <active_transport>` on the tunnel card and dashboard row.
- **Cloudflare CDN support** for `httpupgrade` / `auto`: optional **Host / SNI** (orange-cloud domain) and **CDN IP** fields. When a CDN IP is set the dialer connects TCP to that IP while TLS SNI and HTTP Host stay the domain; the listener side is unchanged.
- **Clean-IP scanner** — «اسکن آی‌پی تمیز» runs a real TCP/443 + TLS handshake probe (~2s timeout, concurrency capped at 4) against a small built-in set of Cloudflare IPv4 anycast ranges **from the entry (Iran) node** and returns the 5 fastest reachable IPs with measured RTT; clicking one fills the CDN IP field.

## v1.5.2 (panel) + core-v0.1.2

- **Critical reverse-mode fix in `jooony-core` 0.1.2** — forward listeners (`fwd_ports`) are now bound only on `role=entry`, never on the exit node, in both `direct` and `reverse` modes (fixes `bind forward listener 0.0.0.0:2340: Address in use` against local services like 3x-ui). The exit always dials `127.0.0.1:<port>`. Regression test covers a mock backend already owning the exit's forwarded port.
- **4 distinct profiles** — `balanced` (عادی), `gaming` (گیمینگ / پینگ پایین), `throughput` (پهنای باند بالا / دانلود), `stealth` (ضد-DPI سنگین); `fast` / `extreme` remain accepted as legacy aliases with dynamic Persian explanations and built-in auto-tuned mux.
- **Live traffic strip** — real per-link throughput from kernel counters (`ss -tInp` byte deltas), active connection counts (established sockets / health sessions) for both `sb-tun-*` and `jc-tun-*`, online/degraded/offline dots, `—` when unknown.

## v1.5.1 (panel)

- «هسته جونی» tab polish and core installation UX improvements.

## v1.5.0 (panel)

- **New «هسته جونی» (jooony-core) tab** — a separate, compact tab in the Warm Daylight navigation (now 5 short tabs: Dashboard / Core / Servers / Settings / Reports) for running the Rust chameleon core alongside existing tunnels. Existing sing-box / anytls / reality / sni-spoof / hysteria2 tunnels are untouched.
- **Core binary manager** — checks `binPath("jooony-core")` and shows the installed version (`jooony-core version`); one-click **Install / Update** downloads the matching prebuilt binary (`jooony-core-linux-amd64` / `jooony-core-linux-arm64`) strictly from GitHub Releases (`core-v*`, default `core-v0.1.0`), `chmod +x`, verifies with `version`. Works for this node and for registered remote nodes.
- **Isolated jooony-core tunnels** — separate systemd prefix `jc-tun-<id>.service` and config dir `$SB_DIR/core-tunnels/<id>/` (never collides with `sb-tun-*`), paired create across Iran (entry) and Foreign (exit) nodes, real keys from `jooony-core genkey`, forwarded ports reuse the v1.4.1 multi-port/range parser, `direct` and `reverse` directions, `tcp` / `tls` / `httpupgrade` / `ws` / `auto` transports with optional SNI + `ws_path`, IPv4 and IPv6 (bracketed) peers, and the 4 profiles (balanced / fast / stealth / extreme) with Iran/Exit min CPU/RAM recommendations loaded from `jooony-core --list-profiles` (static fallback before install). Config JSON matches `core/src/config.rs` exactly.
- **Per-card actions** — Start / Stop / Restart, Health status from the loopback `health_listen` JSON, and paired Delete that cleans the local side even when the peer is offline.
- **Offline node delete fix** — deleting a node (e.g. an unreachable/pending node stuck in «در انتظار اتصال») now always succeeds on the mother panel: the node record write is locked against concurrent refresh, no remote HTTP validation is performed, stale paired-tunnel references pointing at the deleted node are unlinked (reported back to the UI) without touching unrelated active tunnels or configs, and the UI confirms + surfaces errors instead of silently swallowing them.

## v1.4.1

- **Multi-port & port-range forwarding in one tunnel** — Step 4 now accepts a single port (`2340`), a comma list (`2083,2340,8990`), a range (`2000-2005`), or a mix (`2083, 2000-2005`). Ports are trimmed, deduplicated, sorted ascending and capped at 64 per tunnel with clear Persian validation errors.
- **Shared Go parser + live UI preview** — the backend normalizes/ranges into explicit direct forward inbounds for anytls, reality, and hysteria2 (Entry binds every forwarded port over the single tunnel core; Exit routes every target port through its direct outbound). Single-port state stays 100% backward compatible (`"2340"` is unchanged). Step 4 shows a live parsed chip preview with port count, resolves every forwarded port in conflict checks, edit self-exclusion, random free port, and ping/watchdog listener checks.
- **sni-spoof guard** — multi-port input is rejected cleanly with a Persian message on both sides instead of emitting a broken single-port config.
- **Compact port chips on tunnel cards** — contiguous runs collapse to ranges (e.g. `2000-2005`) so cards stay readable on mobile; the Warm Daylight 4-tab UI is unchanged.

## v1.4.0

- **Warm Daylight UI redesign** — airy ivory/cream canvas (`#FAF7F2`), white cards with warm sand borders (`#E8DFD3`), amber/terracotta primary accent (`#C26A27`), and emerald/amber/red semantic status tints. Single cohesive theme (no theme toggle).
- **Mobile-first 4-tab navigation** — fixed bottom tab bar on phones (`<768px`) and a clean horizontal top bar on desktop with **Dashboard / Servers / Settings / Reports**. The dashboard now combines compact 2-up server health cards (online dot, thin CPU/RAM/Disk meters, ping, tuned chip), the tunnel accordion list with inline 3-mode watchdog controls, and a prominent rounded **+ Create Tunnel** button.
- **Honest Reports tab** — a read-only activity view built only from live client/API state already fetched by the panel: tunnel health/latency/watchdog rows, latest path-probe metrics, optimizer status, SNI health, and the existing logs viewer, plus quick refresh and copy-report actions. No new backend endpoints, no fabricated percentages or timelines.
- **Every existing flow preserved** — login, 5-step paired tunnel wizard (port checks, edit self-exclusion, random free port, UDP forward), ping/restart/edit/delete, orphan cleanup, server add modal + one-line join command, update badge/in-place updater, optimizer apply/rollback + pair probe + 3-mode watchdog + auto-restart timer. Zero backend or tunnel engine logic changed.

## v1.3.1

- **Real pair path measurement & adaptive tuning** — new read-only `POST /api/tuning/probe-pair` measures from the selected source node to a target peer: ICMP RTT (min/avg/max), jitter and packet loss, with a clearly labelled TCP-connect RTT fallback when ICMP is blocked; bounded binary-search Path MTU discovery (reports Unknown / ICMP blocked instead of guessing); kernel/host snapshot (kernel, BBR, conntrack, `default_qdisc`, `tcp_congestion_control`, `somaxconn`, `file-max`, RAM tier, `sb-tun-*` LimitNOFILE). The adaptive recommended profile sizes socket buffers at 2×BDP using a conservative per-tier design rate, rounded to a power of two and hard-capped by the node's RAM tier; MTU is only suggested when the measured path is truly below 1500 — the NIC MTU is never rewritten.
- **Transparent optimizer checklist** — Settings → Server optimizer shows a grouped **Before → After** checklist in plain Persian: network speed/queueing (BBR + fq), concurrent capacity (`file-max`, `somaxconn`, `syn_backlog`, outbound port range, `LimitNOFILE=1048576`), memory/buffers sized to RAM and real path latency, and connection stability/recovery (`tcp_tw_reuse`, keepalive, `tcp_fastopen`, `tcp_mtu_probing`). Scope is explicit: kernel keys live only in `/etc/sysctl.d/99-jooony-tuning.conf` + limits drop-ins and are fully reversible with one-click Rollback; the systemd limits drop-in targets **only** jooony tunnel services (`sb-tun-*`). `/etc/sysctl.conf`, SSH, firewall rules and 3x-ui/Marzban/gre-panel are never touched, and live tunnels are never restarted.
- **Smart watchdog 3-mode permission** — each tunnel now chooses **off** / **alert** (check and alert only, never restarts automatically) / **auto** (safe automatic restart, Exit first → verify up → Entry), with a plain-Persian inline description: checks service state, TCP/UDP port, socket queue pressure and paired peer health every ~60–90s, acts after 3 consecutive failures, and respects the 4-minute cooldown and 3-per-hour cap. Backward compatible with v1.3.0 saved state: `watchdog_enabled: true` → **auto**, `false`/unset → **off**; new tunnels default to **off**.
- **v1.3.0 features kept** — RAM-tiered optimizer with Apply/Status/Rollback, isolated drop-in files and no tunnel restarts; existing anytls, reality, hysteria2 and sni-spoof tunnels remain intact.
