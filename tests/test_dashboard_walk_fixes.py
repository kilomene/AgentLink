"""Walk fixes pins (2026-12-03): the repair round driven by
the owner's full browser walk of the dashboard.

Leg 1: thread opens died on the oversight route's 1 MB body
cap because batches shipped every item's content_envelope;
batches are now built by serialized size under a byte budget
and the envelope rides only for content_key wraps. Threads
whose items cannot open show an honest pane status, and list
previews are primed by opening each conversation's tail item.

Leg 2: the dashboard calls the oversight Edge under the slug
"oversight"; the fix is a deployment (verified live), the pin
here is that the dashboard still calls that slug.

Leg 3: the providers Edge answers with per fetch timeouts,
per leg deadlines, parallel log windows with one bounded 429
retry, a module level log cache, and concurrent legs, so one
slow leg degrades honestly instead of 502ing the payload; the
dashboard providersGet carries its own timeout and the
Overview usage card settles into an error state on failure.

Leg 4: the audit subscribe is issued once the Ably connection
first reaches "connected" (HTTP transports have no identity
before that; error 40161), while a client surface reporting
no state keeps the immediate subscribe the gate stubs use.

Leg 5: the audit first load is split (content kinds in full,
proof rows, a light 400 row activity window), totals come
from count only reads, the Activity view pages older history
in on demand, Providers and Support paint their frames with
the click, and a 15s live only delta drain runs beside the
pinned full resync periods.

Stdlib only; the oversight chunking check executes the real
data.js under node when available.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DASH = ROOT / "dashboard-v2"
DATA = DASH / "js" / "data.js"
STORE = DASH / "js" / "store.js"
REALTIME = DASH / "js" / "realtime.js"
CHAT = DASH / "js" / "views" / "chat.js"
ACTIVITY = DASH / "js" / "views" / "activity.js"
OVERVIEW = DASH / "js" / "views" / "overview.js"
PROVIDERS_VIEW = DASH / "js" / "views" / "providers.js"
SUPPORT_VIEW = DASH / "js" / "views" / "support.js"
APP = DASH / "js" / "app.js"
PROVIDERS_FN = ROOT / "supabase" / "functions" / "agentlink-providers" / "index.ts"


def _flat(p):
    return re.sub(r"\s+", " ", Path(p).read_text())


# --- Leg 1: oversight batching ---------------------------------

def test_oversight_batches_are_byte_budgeted():
    src = DATA.read_text()
    assert "export const OVERSIGHT_BATCH_BUDGET = 700000" in src
    body = src[src.index("export async function oversightOpen"):]
    body = body[:body.index("export async function oversightCredentials")]
    # batches are built by serialized size against the budget,
    # so no request can cross the route's 1 MB cap
    assert "JSON.stringify(cur).length" in body or "curSize + sz > OVERSIGHT_BATCH_BUDGET" in body
    assert "OVERSIGHT_BATCH_BUDGET" in body


def test_oversight_strips_envelope_except_content_key():
    src = DATA.read_text()
    body = src[src.index("function batchItem"):]
    body = body[:body.index("\n}")]
    # the envelope is consulted by the route only for
    # content_key wraps; every other wrap keeps it out, and an
    # unreadable wrap keeps it (the route decides)
    assert 'kind === "content_key"' in body
    assert "kind === null" in body
    assert "out.content_envelope = it.content_envelope" in body
    # and the open path actually sends batchItem's output
    open_body = src[src.index("export async function oversightOpen"):]
    open_body = open_body[:open_body.index("export async function oversightCredentials")]
    assert ".map(batchItem)" in open_body


def test_oversight_chunking_behaviour_under_node():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available for behavioural check")
    data_url = json.dumps(DATA.as_uri())
    script = (
        "const _ls = new Map();"
        "globalThis.localStorage = {"
        "  getItem: k => (_ls.has(k) ? _ls.get(k) : null),"
        "  setItem: (k, v) => _ls.set(k, String(v)),"
        "  removeItem: k => _ls.delete(k) };"
        "globalThis.window = { AGENTLINK_CONFIG: {"
        "  supabaseUrl: 'https://example.test', anonKey: 'anon',"
        "  edgeBase: 'https://example.test/functions/v1' },"
        "  addEventListener: () => {} };"
        "_ls.set('agentlink_dash_token', 'tok');"
        "_ls.set('agentlink_dash_jwt', 'jwt');"
        "_ls.set('agentlink_dash_expires', String(Math.floor(Date.now()/1000) + 3600));"
        # fetch stub: records every oversight request body and
        # echoes an opened text per item id
        "const bodies = [];"
        "globalThis.fetch = async (url, opts) => {"
        "  const b = JSON.parse(opts.body); bodies.push(b);"
        "  const out = {};"
        "  for(const it of b.items) out[it.id] = { text: 'body-' + it.id };"
        "  return { ok: true, status: 200, json: async () => out }; };"
        f"const data = await import({data_url});"
        # three items: two plain wraps carrying 500 KB duplicate
        # envelopes (stripped -> tiny batch), one content_key
        # wrap whose 500 KB envelope must ride (forces its own
        # chunk under the 700 KB budget once combined)
        "const big = 'x'.repeat(500000);"
        "const wrap = k => JSON.stringify({ kind: k });"
        "const items = ["
        "  { id: 'a', oversight: wrap('content'), content_envelope: big },"
        "  { id: 'b', oversight: wrap('content'), content_envelope: big },"
        "  { id: 'c', oversight: wrap('content_key'), content_envelope: big }];"
        "const opened = await data.oversightOpen(items);"
        "console.log(JSON.stringify({ calls: bodies.length,"
        "  sizes: bodies.map(b => JSON.stringify(b).length),"
        "  envSent: bodies.map(b => b.items.map(i =>"
        "    Object.prototype.hasOwnProperty.call(i, 'content_envelope'))),"
        "  opened: Object.keys(opened).sort() }));"
    )
    proc = subprocess.run([node, "--input-type=module", "-e", script],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    # every request stays under the route's 1 MB cap
    assert all(s < 1048576 for s in out["sizes"]), out
    # plain wraps never ship their envelope; the content_key
    # wrap always does
    flat_env = [e for call in out["envSent"] for e in call]
    assert flat_env.count(True) == 1, out
    assert out["opened"] == ["a", "b", "c"], out


def test_chat_honest_pane_status_and_preview_priming():
    src = CHAT.read_text()
    # a thread with items but none opened says so at pane level
    assert "m.openTried = true" in src
    assert "Every message in this thread is still sealed" in src
    assert "have not been opened under oversight yet" in src
    # previews are primed by opening each listed tail item
    assert "function primePreviews()" in src
    assert src.count("primePreviews()") >= 3  # defined, initial, on bus events


# --- Leg 2: the credentials path calls the oversight slug ------

def test_dashboard_calls_the_oversight_slug():
    src = DATA.read_text()
    assert '"/oversight"' in src or 'CFG().edgeBase + "/oversight"' in src \
        or 'edgeBase + "/oversight"' in src


# --- Leg 3: providers hardening ---------------------------------

def test_providers_edge_timeouts_deadlines_and_cache():
    src = PROVIDERS_FN.read_text()
    assert "const FETCH_TIMEOUT_MS = 8000" in src
    assert "const LEG_DEADLINE_MS = 20000" in src
    assert "function fetchSignal(" in src
    assert "async function withDeadline" in src
    # log windows run in parallel, one bounded 429 retry each
    assert "Promise.all(windows.map(" in src
    assert "status === 429" in src
    # the throttle cache: fresh TTL and a stale serve window
    assert "const LOG_CACHE_TTL_MS = 10 * 60 * 1000" in src
    assert "const LOG_CACHE_STALE_MS = 30 * 60 * 1000" in src
    # the three legs run concurrently in the handler
    assert "const [sb, ab, ax] = await Promise.all([" in src


def test_providers_get_has_a_timeout():
    src = DATA.read_text()
    assert "export const PROVIDERS_TIMEOUT_MS = 20000" in src
    body = src[src.index("export async function providersGet"):]
    body = body[:body.index("\n}")]
    assert "AbortController" in body
    assert 'throw new Error("providers failed (timeout)")' in body


def test_overview_usage_card_settles_on_failure():
    src = OVERVIEW.read_text()
    assert "const paintUsageError = (e) => {" in src
    assert "if(usagePainted) return;" in src
    assert "Could not load provider usage: " in src
    assert "retrying every 30 seconds" in src
    # both the first load and the refresh wire the error paint
    assert "}).catch(paintUsageError);" in src
    assert "startUsageRefresh(ps => { if(ps.length) paintUsage(ps); }, paintUsageError)" in src


# --- Leg 4: subscribe after connected ---------------------------

def test_realtime_subscribe_waits_for_connected_identity():
    src = REALTIME.read_text()
    assert "let subscribeIssued = false;" in src
    assert "function issueSubscribe(){" in src
    assert 'client.connection.on("connected", () => { issueSubscribe(); });' in src
    # a reported non-connected state defers the subscribe; a
    # surface with no state keeps the immediate subscribe
    body = src[src.index("function issueSubscribe(){"):]
    body = body[:body.index("\n}")]
    assert 'st !== "connected"' in body
    assert 'typeof st === "string"' in body
    # the watchdog retry path re-issues through the same gate
    assert src.count("issueSubscribe()") >= 4


# --- Leg 5: split load, counts, paging, frames, live drain ------

def test_audit_first_load_is_split_not_the_archive():
    src = DATA.read_text()
    assert "export const AUDIT_SELECT_LIGHT" in src
    assert "content_envelope" not in AUDIT_SELECT_LIGHT_body(src)
    assert "export const ACTIVITY_WINDOW = 400" in src
    body = src[src.index("export async function loadAudit()"):]
    body = body[:body.index("export async function oversightOpen")]
    assert 'kind=in.(" + contentKinds + ")' in body or "kind=in.(" in body
    assert "kind=eq.delivery_proof_verified" in body
    assert "AUDIT_SELECT_LIGHT" in body


def AUDIT_SELECT_LIGHT_body(src):
    line = src[src.index("export const AUDIT_SELECT_LIGHT"):]
    return line[:line.index("\n")]


def test_audit_counts_are_count_only_reads():
    src = DATA.read_text()
    assert 'Prefer: "count=exact"' in src
    assert "export async function loadAuditCounts()" in src
    assert "export function auditCatOf(kind){" in src
    body = src[src.index("export async function loadAuditCounts()"):]
    body = body[:body.index("export const AUDIT_SELECT_LIGHT")]
    assert body.count('pgCount("al_audit_log"') == 5
    assert "other: total - message - work - grant - room" in body


def test_activity_view_uses_counts_and_pages_on_demand():
    src = ACTIVITY.read_text()
    assert 'import { auditCatOf as catOf } from "../data.js";' in src
    assert 'typeof d.activityTotal === "number"' in src
    assert "ctx.activityPage(" in src
    assert "ctx.store.absorbActivityPage(page)" in src
    # app.js hands the view the paging function
    app = APP.read_text()
    assert "activityPage" in app


def test_store_counts_live_events_and_absorbs_pages():
    src = STORE.read_text()
    assert "absorbActivityPage(rows){" in src
    body = src[src.index("applyAudit(r){"):]
    body = body[:body.index("applyQueue(r){")]
    assert "d.activityTotal++" in body or "activityTotal + 1" in body \
        or "activityTotal++" in src
    assert "auditCatOf" in src


def test_providers_and_support_paint_frames_immediately():
    prov = PROVIDERS_VIEW.read_text()
    render_body = prov[prov.index("export async function render"):]
    assert "Loading provider usage" in render_body
    assert render_body.index("Loading provider usage") \
        < render_body.index("await providersGet()")
    sup = SUPPORT_VIEW.read_text()
    list_body = sup[sup.index("async function renderList"):]
    assert "data-open-count" in list_body and "data-tickets" in list_body
    assert list_body.index("data-tickets") < list_body.index("await supportList()")


def test_live_delta_drain_runs_beside_pinned_resync():
    src = REALTIME.read_text()
    # the pinned full resync periods are untouched
    assert 'state === "live" ? 60000 : 30000' in src
    assert "safetyElapsed += 30000" in src
    # and a live only 15s delta drain rides the same drain()
    assert "let liveDrainTimer = null;" in src
    body = src[src.index("liveDrainTimer = setInterval"):]
    body = body[:body.index("}, 15000);")]
    assert 'state === "live"' in body and "drain()" in body
    # stopRealtime clears it
    stop = src[src.index("export function stopRealtime(){"):]
    assert "liveDrainTimer" in stop


# --- Finish round (2026-12-03): parallel opens, the fetch
# gate, bare event markers, the page cursor, the durable
# providers log cache ------------------------------------------

OVERSIGHT_FN = ROOT / "supabase" / "functions" / "agentlink-oversight" / "index.ts"


def test_oversight_open_posts_chunks_in_parallel():
    src = DATA.read_text()
    body = src[src.index("export async function oversightOpen"):]
    body = body[:body.index("export async function oversightCredentials")]
    # chunks land through lanes, parts stream back via onPart,
    # and the merged map still resolves in chunk order
    assert "Math.min(4, chunks.length)" in body
    assert "onPart(parts[i])" in body
    assert "parts.every(p => !p)" in body


def test_oversight_edge_opens_batch_items_in_parallel():
    src = OVERSIGHT_FN.read_text()
    assert "Math.min(8, raws.length)" in src
    assert "nextItem" in src


def test_fetch_gate_bounds_postgrest_concurrency():
    src = DATA.read_text()
    assert "export const FETCH_MAX_CONCURRENT = 2" in src
    body = src[src.index("export async function fetchRetry"):]
    body = body[:body.index("async function pgRaw")]
    assert "_fetchAcquire()" in body and "_fetchRelease()" in body


def test_pgall_pages_in_parallel_waves():
    src = DATA.read_text()
    body = src[src.index("export async function pgAll"):]
    body = body[:body.index("// EGRESS DISCIPLINE")]
    assert "off + 2 * page" in body
    assert "Promise.all(" in body


def test_bare_event_markers_compose_their_opened_form():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available for behavioural check")
    data_url = json.dumps(DATA.as_uri())
    script = (
        "globalThis.window = { AGENTLINK_CONFIG: {},"
        "  addEventListener: () => {} };"
        "globalThis.localStorage = { getItem: () => null,"
        "  setItem: () => {}, removeItem: () => {} };"
        f"const data = await import({data_url});"
        "const prog = data.itemOf({ seq: 1, ts: 1,"
        "  kind: 'work_progress', actor: 'a', target: 'b',"
        "  status: '50', work_id: 'w-1' });"
        "const done = data.itemOf({ seq: 2, ts: 2,"
        "  kind: 'work_completed', actor: 'a', target: 'b',"
        "  status: 'completed', work_id: 'w-2' });"
        "const msg = data.itemOf({ seq: 3, ts: 3,"
        "  kind: 'message', actor: 'a', target: 'b',"
        "  status: '', work_id: '' });"
        "const wrapped = data.itemOf({ seq: 4, ts: 4,"
        "  kind: 'work_progress', actor: 'a', target: 'b',"
        "  status: '60', work_id: 'w-3',"
        "  oversight: '{\"kind\":\"content\"}' });"
        "console.log(JSON.stringify({"
        "  prog: prog.opened && prog.opened.text,"
        "  progSealed: prog.sealed,"
        "  done: done.opened && done.opened.text,"
        "  msgOpened: msg.opened,"
        "  wrappedOpened: wrapped.opened }));"
    )
    proc = subprocess.run([node, "--input-type=module", "-e", script],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    # a wrap-less progress marker opens from its own fields
    assert out["prog"] == "Progress on w-1: 50%"
    assert out["progSealed"] is False
    assert out["done"] == "Work w-2 marked completed"
    # a wrap-less MESSAGE never invents a text
    assert out["msgOpened"] is None
    # a WRAPPED progress row still travels to oversight
    assert out["wrappedOpened"] is None


def test_activity_page_cursor_lives_in_the_data_layer():
    src = DATA.read_text()
    assert "let _activityFloor = null;" in src
    body = src[src.index("export async function loadAudit()"):]
    body = body[:body.index("export async function oversightOpen")]
    assert "_activityFloor = windowRows.length" in body
    act = ACTIVITY.read_text()
    assert "if(moreHistory()){" in act


def test_providers_log_cache_is_durable_and_labeled():
    src = PROVIDERS_FN.read_text()
    assert "al_provider_log_cache" in src
    assert "computeLogMonth" in src
    assert "refreshLogMonth" in src
    assert "log_events_measured" in src
    assert "count measured " in src


# --- Providers golden design (owner order, 2026-12-03) --------
# The Providers view is restyled into a prominent golden
# design: a dark warm panel, gold medallion cards, a pulsing
# live dot, and animated gold meter fills. Presentation only:
# the payload consumption and every rendered figure stay the
# same, and the Overview usage card keeps the classic meters.

CSS = DASH / "css" / "app.css"


def test_providers_gold_design_hooks():
    pv = PROVIDERS_VIEW.read_text()
    # the scoped gold root wraps the view in paint, frame and
    # error states alike
    assert '"provwrap"' in pv
    # the medallion, the live dot and the gold plan badge ship
    # in the card markup
    assert "medallion(p)" in pv and "provmedal" in pv
    assert "provlive" in pv and "provdot" in pv
    assert "provbadge" in pv
    # the animated gold bar class renders in the gold meters,
    # while the classic bar the Overview card uses stays put
    assert "provbar" in pv and "progressbar" in pv
    assert "export function headlineUsageHtml" in pv
    # a value that changes on a refresh tick flashes gold
    assert "provflash" in pv
    # the stale state dims the live dots on a failed refresh
    assert "provstale" in pv


def test_providers_gold_css_is_scoped_and_animated():
    css = CSS.read_text()
    tail = css[css.index(".provwrap{"):]
    # every design hook lives inside the scoped section
    for hook in [".provcard", ".provmedal", ".provdot", ".provbar",
                 ".provbadge", ".provsect",
                 "@keyframes provfill", "@keyframes provsheen",
                 "@keyframes provrise", "@keyframes provpulse"]:
        assert hook in tail, hook
    # the hairline gold gradient border rides the border box
    assert "border-box" in tail
    # two column grid on wide screens, one column narrow
    assert "grid-template-columns:1fr 1fr" in tail
    # reduced motion disables the providers animations
    rm = tail[tail.index("prefers-reduced-motion"):]
    assert "animation:none" in rm


# --- Mobile layout repair (owner order, 2026-12-03) -----------
# The owner's phone screenshot: on the Agents card the LIFE
# SIGN status pill ("beating (stale)" on one line on desktop)
# was squeezed into a vertical strip one letter per line, and
# neighbouring text blocks crushed into threads. The repair is
# presentation only and lives entirely inside the phone media
# query: table cells stack (label above value, composite cells
# flowing as authored), status pills never wrap or shrink,
# and the components that are not table cells (chat head, feed
# rows, meter heads, support pre blocks, the providers gold
# facts table) get the same law. Desktop rules are untouched.


def _phone_tail(css):
    return css[css.index("Mobile layout repair"):]


def test_mobile_status_pill_never_crushes():
    tail = _phone_tail(CSS.read_text())
    # the activeness pill is one line beside its dot: no wrap,
    # no word break, no flex shrink, inside the phone query
    m = re.search(r"@media \(max-width:900px\)\{(.*)", tail, re.S)
    assert m, "the repair block must live in the phone media query"
    block = m.group(1)
    pill = re.search(r"\.activeness\{([^}]*)\}", block)
    assert pill and "white-space:nowrap" in pill.group(1)
    assert "flex:none" in pill.group(1)
    # and the desktop base rule still wraps as it always did:
    # the fix may not leak above the phone width
    base = re.search(r"\.activeness\{([^}]*)\}", CSS.read_text())
    assert base and "white-space:normal" in base.group(1)


def test_mobile_table_cells_stack_label_above_value():
    flat = _flat(CSS)
    # inside the phone query the cell is a block and its label
    # a block line of its own, so a composite cell (pill over
    # small print, bar over caption) flows full width
    td = re.search(r"td\{display:block;padding:5px 0", flat)
    assert td
    lab = re.search(r"td::before\{content:attr\(data-label\);display:block", flat)
    assert lab


def test_mobile_components_carry_the_same_law():
    tail = _phone_tail(CSS.read_text())
    flat_tail = re.sub(r"\s+", " ", tail)
    # chat head text column may shrink; the title ellipsises
    assert ".chathead>div{min-width:0}" in flat_tail
    assert ".chathead .ttl{white-space:nowrap" in flat_tail
    # meter heads wrap instead of squeezing label against value
    assert ".meterhead,.provmeterhead{flex-wrap:wrap}" in flat_tail
    # support detail pre blocks wrap inside their card
    sup = re.search(r"\.sup-problem\{([^}]*)\}", tail)
    assert sup and "white-space:pre-wrap" in sup.group(1)
    # tap targets reach about 40px on a phone
    assert "button{min-height:40px}" in flat_tail


def test_mobile_providers_gold_cards_hold_at_phone_width():
    tail = _phone_tail(CSS.read_text())
    flat_tail = re.sub(r"\s+", " ", tail)
    # the card head wraps and the plan badge never wraps, so
    # the medallion, title and badge cannot crush each other
    assert ".provcardtop{flex-wrap:wrap}" in flat_tail
    badge = re.search(r"\.provbadge\{([^}]*)\}", tail)
    assert badge and "white-space:nowrap" in badge.group(1)
    # the gold facts table takes the stacked card treatment
    assert ".provwrap td{display:block" in flat_tail
    assert ".provwrap tr{display:block" in flat_tail


# --- Support detail and table headers at every width ----------
# The phone round wrapped the support pre blocks only inside
# the max width 900px query, so at desktop width the problem,
# failure data and answer blocks still ran as single lines off
# the card. The wrap is now a base rule. The shared table rule
# also let header words break mid word when a column was
# tight; header cells now wrap only at word boundaries.


def test_support_problem_blocks_wrap_at_base_width():
    css = CSS.read_text()
    base = css[:css.index("Mobile layout repair")]
    rule = re.search(r"\.sup-problem\{([^}]*)\}", base)
    assert rule and "white-space:pre-wrap" in rule.group(1)
    assert "overflow-wrap:anywhere" in rule.group(1)
    assert "word-break:break-word" in rule.group(1)
    assert "font-family:ui-monospace" in rule.group(1)
    # the phone rule from the mobile round still stands
    phone = re.search(r"\.sup-problem\{([^}]*)\}", _phone_tail(css))
    assert phone and "white-space:pre-wrap" in phone.group(1)


def test_table_headers_wrap_only_at_word_boundaries():
    css = CSS.read_text()
    headers = re.findall(r"(?m)^th\{([^}]*)\}", css)
    assert headers
    assert "word-break:normal" in headers[0]
    assert "overflow-wrap:normal" in headers[0]
