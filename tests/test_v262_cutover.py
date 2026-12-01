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
    assert agentlink.__version__ == "2.6.2"
    assert 'version = "2.6.2"' in (ROOT / "pyproject.toml").read_text()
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
    assert "createClient" not in src
    assert "supabase-js" not in src
    assert "agentlink-live" in src
    assert "loadAudit" in src
    assert "ablyKey" in src and "esm.sh/ably" in src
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
        # stub Ably SDK: capture the channel listener
        "let listener = null;"
        "class FakeChannel {"
        "  on(){ } subscribe(name, fn){ listener = fn; }"
        "  unsubscribe(){ } }"
        "class FakeRealtime {"
        "  constructor(){ this.connection = { on(){ } };"
        "    this.channels = { get: () => new FakeChannel() }; }"
        "  close(){ } }"
        "rt.__setAblyCtor({ Realtime: FakeRealtime });"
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
    mig = (ROOT / "supabase" / "migration-v218-provider-size.sql")
    body = mig.read_text()
    assert "al_provider_db_size" in body
    assert "pg_database_size(current_database())" in body
    assert "service_role" in body
