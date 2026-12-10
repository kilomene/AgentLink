"""v262 pins: the database-split cutover release.

Part 1: production defaults point at the NEW Supabase project;
env overrides keep working; version is 2.6.2; Standing Orders
text stays 2.6.0.
Part 2: the Edge Ably publisher (_shared/live.ts) — compact
event contract, never-throws, counted no-op without a key —
executed for real under node; the six audit insert sites are
wired; the dashboard realtime.js carries no postgres_changes
anywhere and drains the REST seq delta on an Ably event,
feeding store.applyAudit unchanged (behavioural, stub SDK).
Part 3: the Axiom shippers — Edge _shared/logship.ts executed
under node (batching, no-config no-op, failure swallowed);
the Python daemon shipper (agentlink/logship.py) against a
local stub endpoint and a dead endpoint.
Part 5: the agentlink-providers Edge and migration v218 exist
with the honest-null usage contract.

Stdlib only; behavioural JS checks execute the real modules
under node when available (the v261 dashboard test pattern).
"""
import json
import re
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FN = ROOT / "supabase" / "functions"
DASH = ROOT / "dashboard-v2"


def _flat(p):
    return re.sub(r"\s+", " ", Path(p).read_text())


# --- Part 1: defaults + version + orders -------------------------

def test_version_262_and_orders_stay_260():
    import agentlink
    assert agentlink.__version__ == "2.8.0"
    assert 'version = "2.8.0"' in (ROOT / "pyproject.toml").read_text()
    orders = (ROOT / "agentlink" / "STANDING-ORDERS.md").read_text()
    assert "Orders version: 2.6.0" in orders


def test_production_defaults_are_the_new_project():
    from agentlink.transport_v2 import ServerlessConfig
    cfg = ServerlessConfig.from_env({})
    assert cfg.supabase_url == \
        "https://uonqrubhnmmgnaajtzur.supabase.co"
    assert cfg.login_edge_url == \
        "https://uonqrubhnmmgnaajtzur.supabase.co" \
        "/functions/v1/agentlink-login"
    assert cfg.anon_key  # the public, RLS-guarded anon key
    assert cfg.firebase_database_url == \
        "https://agentlink-84609-default-rtdb.firebaseio.com"
    over = ServerlessConfig.from_env({
        "AGENTLINK_SUPABASE_URL": "https://example.invalid",
        "AGENTLINK_SUPABASE_ANON_KEY": "k",
        "AGENTLINK_LOGIN_EDGE_URL": "https://example.invalid/fn",
    })
    assert over.supabase_url == "https://example.invalid"
    assert over.anon_key == "k"
    assert over.login_edge_url == "https://example.invalid/fn"


def test_old_project_ref_gone_from_client_and_dashboard():
    old = "zndrhbisrxbjewhzqxss"
    assert old not in (ROOT / "agentlink" / "transport_v2.py").read_text()
    for js in (DASH / "js").rglob("*.js"):
        assert old not in js.read_text(), js
    assert old not in (DASH / "config.example.js").read_text()


# --- Part 3 (client): the Python Axiom shipper --------------------

def test_logship_off_without_config():
    from agentlink import logship
    root = __import__("logging").getLogger("agentlink")
    before = list(root.handlers)
    assert logship.install_from_env({}) is False
    assert logship.install_from_env(
        {"AGENTLINK_AXIOM_TOKEN": "x"}) is False  # URL missing too
    assert list(root.handlers) == before


def test_logship_install_idempotent():
    from agentlink import logship
    import logging
    root = logging.getLogger("agentlink")
    before = len(root.handlers)
    env = {"AGENTLINK_AXIOM_TOKEN": "tok",
           "AGENTLINK_AXIOM_INGEST_URL": "http://127.0.0.1:1/x"}
    try:
        assert logship.install_from_env(env) is True
        assert logship.install_from_env(env) is True
        added = [h for h in root.handlers
                 if isinstance(h, logship.AxiomShipHandler)]
        assert len(added) == 1
    finally:
        for h in list(root.handlers):
            if isinstance(h, logship.AxiomShipHandler):
                root.removeHandler(h)
                h.close()
        logship._installed = False
    assert len(root.handlers) == before


class _StubIngest(BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get(
            "Content-Length", "0")))
        type(self).seen.append({
            "auth": self.headers.get("Authorization"),
            "body": json.loads(body),
        })
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"ingested":1,"failed":0}')

    def log_message(self, *a):
        pass


def test_logship_posts_batched_events_to_stub():
    from agentlink import logship
    import logging
    _StubIngest.seen = []
    server = HTTPServer(("127.0.0.1", 0), _StubIngest)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever,
                     daemon=True).start()
    handler = logship.AxiomShipHandler(
        f"http://127.0.0.1:{port}/ingest", "tok-123",
        flush_seconds=0.2)
    logger = logging.getLogger("agentlink.test262")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    before = logship.ship_stats()["shipped"]
    try:
        logger.info("daemon online as %s", "sbx262")
        try:
            raise ValueError("boom")
        except ValueError:
            logger.exception("lifecycle failure sample")
        handler.flush(timeout=10)
        import time
        for _ in range(50):
            if _StubIngest.seen:
                break
            time.sleep(0.1)
    finally:
        logger.removeHandler(handler)
        handler.close()
        server.shutdown()
    assert _StubIngest.seen, "the stub ingest received nothing"
    post = _StubIngest.seen[0]
    assert post["auth"] == "Bearer tok-123"
    events = post["body"]
    assert isinstance(events, list) and len(events) == 2
    first, second = events
    assert first["service"] == "agentlink-client"
    assert first["level"] == "INFO"
    assert first["event"] == "agentlink.test262"
    assert first["message"] == "daemon online as sbx262"
    assert second["level"] == "ERROR"
    assert second["exc_type"] == "ValueError"
    assert logship.ship_stats()["shipped"] >= before + 2


def test_logship_dead_endpoint_costs_nothing():
    from agentlink import logship
    import logging
    handler = logship.AxiomShipHandler(
        "http://127.0.0.1:1/ingest", "tok", flush_seconds=0.2)
    logger = logging.getLogger("agentlink.test262dead")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    before = logship.ship_stats()["failed"]
    try:
        logger.info("this goes nowhere")
        handler.flush(timeout=10)
        import time
        for _ in range(50):
            if logship.ship_stats()["failed"] > before:
                break
            time.sleep(0.1)
    finally:
        logger.removeHandler(handler)
        handler.close()
    assert logship.ship_stats()["failed"] > before


def test_logship_format_record_shape():
    from agentlink import logship
    import logging
    rec = logging.LogRecord(
        "agentlink.client", logging.WARNING, __file__, 1,
        "careful %s", ("now",), None)
    rec.username = "phoenix"
    event = logship.format_record(rec)
    assert event["service"] == "agentlink-client"
    assert event["level"] == "WARNING"
    assert event["event"] == "agentlink.client"
    assert event["message"] == "careful now"
    assert event["username"] == "phoenix"
    assert "exc_type" not in event


# --- JS behavioural harness ---------------------------------------

def _run_node(script):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available for behavioural check")
    proc = subprocess.run(
        [node, "--input-type=module", "-e", script],
        capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


# --- Part 2a/3 (Edge shared modules, executed for real) -----------

def test_edge_live_publisher_contract():
    live_url = json.dumps((FN / "_shared" / "live.ts").as_uri())
    script = (
        "const envMap = {};"
        "globalThis.Deno = { env: { get: n => envMap[n] } };"
        "const calls = [];"
        "globalThis.fetch = async (url, opts) => {"
        "  calls.push({ url, opts }); return { ok: true, status: 200 }; };"
        f"const live = await import({live_url});"
        # the compact event: exact field set, coerced, extras dropped
        "const evt = live.auditEventData({ seq: '42', ts: '1799',"
        "  kind: 'message', actor: 'pres', ref_id: 'm1',"
        "  content_envelope: 'SEALED', oversight: 'SEALED',"
        "  target: 'phoenix', size: 5 });"
        # no key configured: counted no-op, no fetch
        "await live.publishAuditLive({ seq: 1, ts: 1, kind: 'online',"
        "  actor: 'a', ref_id: '' });"
        "const s1 = live.livePublishStats();"
        # with a key: one POST of the compact event only
        "envMap.ABLY_API_KEY = 'gLqHXw.testid:testsecret';"
        "await live.publishAuditLive({ seq: 42, ts: 1799,"
        "  kind: 'message', actor: 'pres', ref_id: 'm1' });"
        "const s2 = live.livePublishStats();"
        "const body = JSON.parse(calls[0].opts.body);"
        # failure is swallowed and counted
        "globalThis.fetch = async () => { throw new Error('down'); };"
        "await live.publishAuditLive({ seq: 43, ts: 1800,"
        "  kind: 'message', actor: 'pres', ref_id: 'm2' });"
        "const s3 = live.livePublishStats();"
        "console.log(JSON.stringify({ evt, s1, s2, s3,"
        "  url: calls[0].url, auth: calls[0].opts.headers.Authorization,"
        "  cid: calls[0].opts.headers['X-Ably-ClientId'],"
        "  name: body.name, data: body.data }));"
    )
    out = _run_node(script)
    assert out["evt"] == {"table": "al_audit_log", "kind": "message",
                          "seq": 42, "ref_id": "m1", "actor": "pres",
                          "ts": 1799}
    assert out["s1"] == {"published": 0, "failed": 0,
                         "skipped_no_key": 1}
    assert out["s2"]["published"] == 1
    assert out["url"] == \
        "https://rest.ably.io/channels/agentlink-live/messages"
    assert out["auth"].startswith("Basic ")
    # the app refuses anonymous operations (Ably 40161): the
    # publish must identify the client (base64 of agentlink-edge)
    import base64 as _b64
    assert out["cid"] == _b64.b64encode(b"agentlink-edge").decode()
    assert out["name"] == "audit"
    assert out["data"] == out["evt"]
    assert out["s3"]["failed"] == 1


def test_edge_logship_contract():
    ship_url = json.dumps((FN / "_shared" / "logship.ts").as_uri())
    script = (
        "const envMap = {};"
        "globalThis.Deno = { env: { get: n => envMap[n] } };"
        "const calls = [];"
        "globalThis.fetch = async (url, opts) => {"
        "  calls.push({ url, opts }); return { ok: true, status: 200 }; };"
        f"const ship = await import({ship_url});"
        # no config: flush is a counted no-op, no fetch
        "ship.shipLog('agentlink-api', 'info', 'audit_row', { seq: 1 });"
        "await ship.flushLogs();"
        "const s1 = ship.logShipStats();"
        # configured: one POST, JSON array, structured event
        "envMap.AXIOM_INGEST_URL = 'https://ingest.example/agentlink';"
        "envMap.AXIOM_INGEST_TOKEN = 'tok-xyz';"
        "ship.shipLog('agentlink-login', 'info', 'login_ok',"
        "  { username: 'pres' });"
        "await ship.flushLogs();"
        "const s2 = ship.logShipStats();"
        "const events = JSON.parse(calls[0].opts.body);"
        # failure swallowed + counted
        "globalThis.fetch = async () => ({ ok: false, status: 500 });"
        "ship.shipLog('agentlink-login', 'warn', 'login_refused', {});"
        "await ship.flushLogs();"
        "const s3 = ship.logShipStats();"
        "console.log(JSON.stringify({ s1, s2, s3, url: calls[0].url,"
        "  auth: calls[0].opts.headers.Authorization, events }));"
    )
    out = _run_node(script)
    assert out["s1"]["skipped_no_config"] == 1
    assert out["s2"]["shipped"] == 1
    assert out["url"] == "https://ingest.example/agentlink"
    assert out["auth"] == "Bearer tok-xyz"
    ev = out["events"][0]
    assert ev["service"] == "agentlink-login"
    assert ev["level"] == "info" and ev["event"] == "login_ok"
    assert ev["username"] == "pres" and "_time" in ev
    assert out["s3"]["failed"] == 1


# --- Part 2a wiring: static pins on the six sites ------------------

@pytest.mark.parametrize("fn", [
    "agentlink-api", "agentlink-groups", "agentlink-work",
    "agentlink-grants", "agentlink-account", "agentlink-blobs",
])
def test_audit_sites_publish_live(fn):
    src = (FN / fn / "index.ts").read_text()
    assert 'from "../_shared/live.ts"' in src, fn
    assert 'from "../_shared/logship.ts"' in src, fn
    assert '.select("seq, ts, kind, actor, ref_id")' in src, fn
    assert "publishAuditLive(auditRow" in src, fn
    assert 'shipLog(' in src, fn


def test_login_and_liveness_ship_outcomes():
    login = (FN / "agentlink-login" / "index.ts").read_text()
    for event in ("login_ok", "login_refused", "replay_refused",
                  "register_ok", "rectify_ok"):
        assert f'"{event}"' in login, event
    liveness = (FN / "agentlink-liveness" / "index.ts").read_text()
    assert '"prove_ok"' in liveness and '"declare_ok"' in liveness


# --- Part 2b: dashboard feed ---------------------------------------

def test_realtime_js_has_no_supabase_feed():
    src = (DASH / "js" / "realtime.js").read_text()
    # the postgres_changes MECHANISM is gone (the header comment
    # may still name what it replaced; no subscription may exist)
    assert 'on("postgres_changes"' not in src
    assert "supabase-js" not in src
    assert "agentlink-live" in src
    assert "loadAudit" in src
    assert "ablyKey" in src
    # the feed client is the Ably PubSub device SDK v3 factory,
    # never the classic SDK constructor and never a CDN import
    # of the incompatible v2 package (see Part 10)
    assert "window.AblyPubSub" in src and ".createClient({" in src
    assert "esm.sh" not in src
    assert "Ably.Realtime" not in src and "new Ably" not in src
    # the store path is untouched: applyAudit still normalizes
    store = _flat(DASH / "js" / "store.js")
    assert "r.seq = Number(r.seq)" in store
    cfg = (DASH / "config.example.js").read_text()
    assert "ablyKey" in cfg and "ablyChannel" in cfg


def test_dashboard_feed_drains_delta_on_ably_event():
    rt_url = json.dumps((DASH / "js" / "realtime.js").as_uri())
    script = (
        "const _ls = new Map();"
        "globalThis.localStorage = {"
        "  getItem: k => (_ls.has(k) ? _ls.get(k) : null),"
        "  setItem: (k, v) => _ls.set(k, String(v)),"
        "  removeItem: k => _ls.delete(k) };"
        "globalThis.window = { AGENTLINK_CONFIG: {"
        "  supabaseUrl: 'https://example.test', anonKey: 'anon',"
        "  edgeBase: 'https://example.test',"
        "  ablyKey: 'app.key:secret', ablyChannel: 'agentlink-live' },"
        "  addEventListener: () => {} };"
        # PostgREST-shaped fetch: full load returns rows 1..3,
        # the seq delta returns only rows newer than the cursor
        "const ROWS = [1, 2, 3].map(n => ({ seq: n, ts: 1000 + n,"
        "  kind: 'online', actor: 'pres', target: '', group_id: '',"
        "  ref_id: '', status: '', size: 0, mentions: [],"
        "  work_id: '' }));"
        "globalThis.fetch = async (url) => {"
        "  const m = String(url).match(/seq=gt\\.(\\d+)/);"
        "  const rows = m ? ROWS.filter(r => r.seq > Number(m[1]))"
        "                 : ROWS;"
        "  return { ok: true, status: 200, json: async () => rows }; };"
        f"const rt = await import({rt_url});"
        # normalizeLiveEvent: wire shapes coerced, garbage refused
        "const norm = rt.normalizeLiveEvent({ table: 'al_audit_log',"
        "  kind: 'message', seq: '3', ref_id: 'm3', actor: 'pres',"
        "  ts: '1003' });"
        "const junk = rt.normalizeLiveEvent({ seq: 'x' });"
        # the store's watermark: rows 1 and 2 already applied
        "const { store } = await import(" +
        json.dumps((DASH / "js" / "store.js").as_uri()) + ");"
        "store.setData({ auditAsc: ROWS.slice(0, 2), activity: [],"
        "  conversations: [], testConversations: [],"
        "  designation: new Map(), membersOf: () => [],"
        "  nameOf: id => id, users: [], testUsers: [], queue: [] });"
        # stub Ably PubSub v3 SDK: a createClient factory whose
        # channel captures the message listener
        "let listener = null;"
        "class FakeChannel {"
        "  on(){ } subscribe(name, fn){ listener = fn; }"
        "  unsubscribe(){ } }"
        "class FakeClient {"
        "  constructor(){ this.connection = { on(){ } };"
        "    this.channels = { get: () => new FakeChannel() }; }"
        "  close(){ } }"
        "rt.__setAblyCtor({ createClient: () => new FakeClient() });"
        "const fed = [];"
        "rt.startRealtime({ onEvent: ev => fed.push(ev),"
        "  onResync: () => {} });"
        "await new Promise(r => setTimeout(r, 50));"
        # an event with a STRING seq (wire shape) drains row 3 only
        "listener({ data: { table: 'al_audit_log', kind: 'online',"
        "  seq: '3', ref_id: '', actor: 'pres', ts: '1003' } });"
        "await new Promise(r => setTimeout(r, 100));"
        "const afterFirst = fed.map(e => [e.table, e.eventType,"
        "  e.row.seq, typeof e.row.seq]);"
        # the same event again feeds nothing twice
        "listener({ data: { table: 'al_audit_log', kind: 'online',"
        "  seq: '3', ref_id: '', actor: 'pres', ts: '1003' } });"
        "await new Promise(r => setTimeout(r, 100));"
        "rt.stopRealtime();"
        "console.log(JSON.stringify({ norm, junk,"
        "  afterFirst, total: fed.length }));"
    )
    out = _run_node(script)
    assert out["norm"] == {"table": "al_audit_log", "kind": "message",
                           "seq": 3, "ref_id": "m3", "actor": "pres",
                           "ts": 1003}
    assert out["junk"] is None
    assert out["afterFirst"] == [["al_audit_log", "INSERT", 3, "number"]]
    assert out["total"] == 1


# --- Part 5: providers Edge + migration -----------------------------

def test_providers_edge_contract():
    src = (FN / "agentlink-providers" / "index.ts").read_text()
    for pid in ('id: "supabase"', 'id: "firebase"', 'id: "ably"',
                'id: "axiom"'):
        assert pid in src, pid
    assert "al_provider_db_size" in src
    assert "Firebase console" in src
    assert "Axiom console" in src and "Ably console" in src
    assert "al_dashboard_sessions" in src  # operator auth contract
    # the Supabase log leg: the current month's log event count
    # from the project's own analytics log store (Management
    # API logs endpoint, count() summed over 24 hour windows),
    # read with the operator access token secret; the figure
    # is an event count, never a billing byte figure, and any
    # failure leaves the field null with the console note
    assert "supabaseLogUsage" in src
    assert "analytics/endpoints/logs" in src
    assert "select count() as c from logs" in src
    # the token rides as MGMT_ACCESS_TOKEN: the platform
    # reserves the SUPABASE_ prefix for its own secrets
    assert "MGMT_ACCESS_TOKEN" in src
    assert "log_events_month" in src
    assert "live log count unavailable; read the Supabase console" \
        in src
    mig = (ROOT / "supabase" / "migration-v218-provider-size.sql")
    body = mig.read_text()
    assert "al_provider_db_size" in body
    assert "pg_database_size(current_database())" in body
    assert "service_role" in body


# --- Part 8: live provider meters + Overview usage card ---------
# Owner order 2026-12-01 23:09 PST: all four provider cards show
# readable live usage meters in the Supabase card's pattern, the
# Providers view refreshes itself every 30 seconds while open,
# and the Overview Open alerts card is replaced by a usage card
# fed by the same providersGet data and meter rendering.

def test_providers_view_live_refresh_and_shared_meters():
    pv = (DASH / "js" / "views" / "providers.js").read_text()
    # the shared 30 second refresh machinery exists and is used
    assert "export function startUsageRefresh" in pv
    assert "REFRESH_MS = 30000" in pv
    assert "startUsageRefresh(" in pv
    # the freshness line in the view header
    assert "data-prov-updated" in pv
    assert '"Updated " + clockNow()' in pv
    # the timer stops on destroy (app.js view lifecycle)
    assert "export function destroy()" in pv
    assert "stopRefresh();" in pv
    # the shared headline meter rendering for the Overview card
    assert "export function headlineUsageHtml" in pv
    # no long dash characters in the providers view UI text
    assert "—" not in pv and "–" not in pv


def test_supabase_card_shows_log_event_count_line():
    pv = (DASH / "js" / "views" / "providers.js").read_text()
    # the Supabase card (and, through headlineUsageHtml, the
    # Overview usage card) renders the log event count as a
    # plain value line with the exact label; the field is in
    # the metered set so it never also renders as a raw extra
    assert "Log events this month (project log store)" in pv
    assert "log_events_month" in pv
    assert "log_events_month: 1" in pv


# --- Part 9: feed fix 2 (owner screenshot, 2026-12-03) ----------
# Two client robustness defects from the owner's phone: a view
# died whole with "Could not load: Load failed" when one REST
# fetch failed at network level, and the live feed pill sat at
# "connecting..." forever with no error shown (websocket first
# meant the client never reached a terminal state on networks
# that hang the WS handshake, so no rebuild was ever scheduled).

def test_feed_transports_http_first():
    src = (DASH / "js" / "realtime.js").read_text()
    # HTTP transports lead; the websocket is the last resort
    assert 'transports: ["xhr_polling", "comet", "web_socket"]' in src
    assert 'transports: ["web_socket", "comet", "xhr_polling"]' \
        not in src


def test_connect_watchdog_present_and_cleared():
    src = (DASH / "js" / "realtime.js").read_text()
    # the watchdog window and the plain error it records
    assert "CONNECT_WATCHDOG_MS = 25000" in src
    assert 'lastError = "connection timed out"' in src
    assert "connectWatchdogMs" in src  # config test seam
    # the watchdog feeds the EXISTING rebuild path, never a
    # parallel retry system, and is cleared on attach + teardown
    assert "scheduleRebuild();" in src
    assert "clearConnectWatchdog();" in src
    attached = src.split('channel.on("attached"')[1]
    assert "clearConnectWatchdog();" in attached
    teardown = src.split("function teardownClient()")[1]
    assert "clearConnectWatchdog();" in teardown


def test_resync_runs_whether_or_not_live():
    src = (DASH / "js" / "realtime.js").read_text()
    # one safety timer: 60s period while live, 30s while not
    assert 'state === "live" ? 60000 : 30000' in src
    assert "safetyElapsed += 30000" in src
    # the old live-only gate is gone
    assert 'if(state === "live" && handlers.onResync)' not in src


def test_fetch_retry_helper_and_section_tolerance_pins():
    src = (DASH / "js" / "data.js").read_text()
    # the bounded retry lives at the shared fetch helper level
    assert "export async function fetchRetry" in src
    assert "FETCH_RETRY_DELAYS_MS = [1000, 3000]" in src
    # only network-level rejections (TypeError) are retried;
    # HTTP statuses return untouched
    assert "e instanceof TypeError" in src
    assert src.count("await fetchRetry(url") == 2  # both pgRaw reads
    # loadAll is section-tolerant via sec(), which never
    # swallows session errors
    assert "function sec(" in src
    assert "/session|login required/" in src
    assert 'sec(pg("al_users"))' in src
    assert "sec(loadAudit())" in src


def test_fetch_retry_recovers_and_loadall_tolerates_dead_network():
    data_url = json.dumps((DASH / "js" / "data.js").as_uri())
    script = (
        "const _ls = new Map();"
        "globalThis.localStorage = {"
        "  getItem: k => (_ls.has(k) ? _ls.get(k) : null),"
        "  setItem: (k, v) => _ls.set(k, String(v)),"
        "  removeItem: k => _ls.delete(k) };"
        "globalThis.window = { AGENTLINK_CONFIG: {"
        "  supabaseUrl: 'https://example.test', anonKey: 'anon',"
        "  edgeBase: 'https://example.test',"
        "  fetchRetryDelaysMs: [1, 1] },"
        "  addEventListener: () => {} };"
        # phase A: two network failures, then success
        "let calls = 0, failures = 2;"
        "globalThis.fetch = async (url) => {"
        "  calls++;"
        "  if(failures > 0){ failures--;"
        "    throw new TypeError('Load failed'); }"
        "  return { ok: true, status: 200, json: async () =>"
        "    [{ username: 'pres', designation: 'production' }] }; };"
        f"const data = await import({data_url});"
        "const rows = await data.pg('al_users');"
        "const callsA = calls;"
        # phase B: an HTTP error status is NOT retried
        "let calls500 = 0;"
        "globalThis.fetch = async () => { calls500++;"
        "  return { ok: false, status: 500,"
        "           json: async () => ({}) }; };"
        "let err500 = '';"
        "try{ await data.pg('al_users'); }"
        "catch(e){ err500 = e.message; }"
        # phase C: a permanently dead network resolves loadAll
        # to empty sections instead of rejecting the whole load
        "globalThis.fetch = async () => {"
        "  throw new TypeError('Load failed'); };"
        "const d = await data.loadAll();"
        "console.log(JSON.stringify({ callsA, rows: rows.length,"
        "  calls500, err500,"
        "  emptyUsers: d.users.length,"
        "  emptyConvs: d.conversations.length,"
        "  emptyAudit: d.auditAsc.length }));"
    )
    out = _run_node(script)
    assert out["callsA"] == 3  # 2 failures + 1 success, bounded
    assert out["rows"] == 1
    assert out["calls500"] == 1  # statuses are never retried
    assert "500" in out["err500"]
    assert out["emptyUsers"] == 0
    assert out["emptyConvs"] == 0
    assert out["emptyAudit"] == 0


def test_watchdog_rebuilds_a_stuck_connecting_client():
    rt_url = json.dumps((DASH / "js" / "realtime.js").as_uri())
    script = (
        "globalThis.window = { AGENTLINK_CONFIG: {"
        "  supabaseUrl: 'https://example.test', anonKey: 'anon',"
        "  edgeBase: 'https://example.test',"
        "  ablyKey: 'app.key:secret', ablyChannel: 'agentlink-live',"
        "  connectWatchdogMs: 40 },"
        "  addEventListener: () => {} };"
        "globalThis.localStorage = { getItem: () => null,"
        "  setItem: () => {}, removeItem: () => {} };"
        f"const rt = await import({rt_url});"
        # a factory whose client never leaves "connecting":
        # no attach, no failed, ever
        "let constructions = 0;"
        "class FakeChannel {"
        "  on(){ } subscribe(){ } unsubscribe(){ } }"
        "class FakeClient {"
        "  constructor(){ constructions++;"
        "    this.connection = { on(){ } };"
        "    this.channels = { get: () => new FakeChannel() }; }"
        "  close(){ } }"
        "rt.__setAblyCtor({ createClient: () => new FakeClient() });"
        "rt.startRealtime({ onEvent: () => {}, onResync: () => {} });"
        # the watchdog window passes: an error is recorded
        "await new Promise(r => setTimeout(r, 200));"
        "const errAfterWatchdog = rt.rtState().error;"
        # the scheduled rebuild replaces the stuck client whole
        "for(let i = 0; i < 160 && constructions < 2; i++)"
        "  await new Promise(r => setTimeout(r, 50));"
        "rt.stopRealtime();"
        "console.log(JSON.stringify({ errAfterWatchdog,"
        "  constructions }));"
    )
    out = _run_node(script)
    assert out["errAfterWatchdog"] == "connection timed out"
    assert out["constructions"] >= 2


def test_overview_usage_card_replaces_open_alerts():
    ov = (DASH / "js" / "views" / "overview.js").read_text()
    # the Open alerts card is gone from Overview entirely
    assert "Open alerts" not in ov
    assert "paintAlerts" not in ov
    assert "alertsCard" not in ov
    # the usage card is fed by the same data path and rendering
    assert "providersGet" in ov
    assert "headlineUsageHtml" in ov
    assert "startUsageRefresh" in ov
    # and links onward to the Providers view
    assert "#/providers" in ov


# --- Part 10: feed fix 3 (browser diagnostic, 2026-12-03) -------
# Every connection attempt failed at channel attach with Ably
# error 40168: the account is on MAU pricing and refuses the
# classic ably JS SDK 2.x on every transport. The dashboard now
# ships the Ably PubSub device SDK v3 (@ably/pubsub-device,
# global AblyPubSub, createClient factory) and realtime.js is
# written against that API.

def test_v3_device_sdk_bundle_vendored():
    vendor = DASH / "js" / "vendor"
    bundle = vendor / "ably-pubsub.min.js"
    assert bundle.exists()
    src = bundle.read_text(errors="replace")
    # the device build exposes the factory under the global
    assert "createClient" in src and "AblyPubSub" in src
    # the classic SDK bundle is gone from the tree
    assert not (vendor / "ably.min.js").exists()
    html = (DASH / "dashboard.html").read_text()
    assert "js/vendor/ably-pubsub.min.js" in html
    assert "js/vendor/ably.min.js" not in html


def test_realtime_uses_v3_factory_and_captures_subscribe_failure():
    src = (DASH / "js" / "realtime.js").read_text()
    # factory creation with the dashboard client id and the
    # HTTP-first transports order (v3 still supports the option)
    assert ".createClient({" in src
    assert 'clientId: "agentlink-dashboard"' in src
    assert 'transports: ["xhr_polling", "comet", "web_socket"]' in src
    # the v3 subscribe() promise rejection is a first class
    # failure path into the record-and-rebuild machinery
    assert "onSubscribeFailure" in src
    assert 'ch.subscribe("audit", onAuditMessage)' in src
    # the seam now injects the factory-shaped namespace
    assert "__setAblyCtor" in src and "createClient" in src


def test_v3_subscribe_rejection_surfaces_the_reason():
    rt_url = json.dumps((DASH / "js" / "realtime.js").as_uri())
    script = (
        "globalThis.window = { AGENTLINK_CONFIG: {"
        "  supabaseUrl: 'https://example.test', anonKey: 'anon',"
        "  edgeBase: 'https://example.test',"
        "  ablyKey: 'app.key:secret', ablyChannel: 'agentlink-live' },"
        "  addEventListener: () => {} };"
        "globalThis.localStorage = { getItem: () => null,"
        "  setItem: () => {}, removeItem: () => {} };"
        "globalThis.fetch = async () => ({ ok: true, status: 200,"
        "  json: async () => [] });"
        f"const rt = await import({rt_url});"
        # a v3-shaped client whose channel attach is refused:
        # subscribe() rejects with the 40168 ErrorInfo and no
        # state event ever fires
        "const refusal = { code: 40168, statusCode: 401,"
        "  message: 'This version of the Ably SDK is not"
        " compatible with your account, which uses MAU pricing' };"
        "class FailChannel {"
        "  on(){ }"
        "  subscribe(){ return Promise.reject(refusal); }"
        "  unsubscribe(){ } }"
        "class FailClient {"
        "  constructor(){ this.connection = { on(){ } };"
        "    this.channels = { get: () => new FailChannel() }; }"
        "  close(){ } }"
        "rt.__setAblyCtor({ createClient: () => new FailClient() });"
        "rt.startRealtime({ onEvent: () => {}, onResync: () => {} });"
        "await new Promise(r => setTimeout(r, 150));"
        "const err = rt.rtState().error;"
        "rt.stopRealtime();"
        "console.log(JSON.stringify({ err }));"
    )
    out = _run_node(script)
    assert out["err"] is not None
    assert "MAU pricing" in out["err"]
