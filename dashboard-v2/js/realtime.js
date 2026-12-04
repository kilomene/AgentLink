// Real-time core (2.6.2): the Ably live feed. This replaces the
// Supabase Realtime postgres_changes feed wholesale — that feed
// was 8.25 of the old organisation's 8.252 GB egress, the single
// meter that broke the quota. The shape of the data path is now:
//
//   Edge writes an al_audit_log row -> the Edge publishes ONE
//   compact event {table, kind, seq, ref_id, actor, ts} to the
//   Ably channel "agentlink-live" (see supabase/functions/
//   _shared/live.ts) -> this module hears the event and drains
//   the new rows by seq through the EXISTING REST delta path
//   (data.js loadAudit: full load once, then seq=gt.maxSeq
//   deltas) -> each fresh row is handed to the caller's onEvent
//   exactly as a pushed row used to be, so store.js applyAudit
//   (with its 2.6.1 normalization and dedupe) runs unchanged.
//
// The compact event is a doorbell, never data: no row content
// crosses Ably. Rows whose audit write did not come from an Edge
// (the Postgres sweep functions write theirs in SQL) carry no
// event; the seq delta still picks them up on the next event or
// on the labelled safety resync, so nothing is ever lost —
// Edge-written rows are instant, the rest are at most a resync
// behind, and the REST load + resync logic remains the safety
// net it always was.
//
// Auth: the dashboard build embeds a SUBSCRIBE-ONLY Ably key
// (capability subscribe+history on this one channel, generated
// into config.js at deploy time as ablyKey). The key can never
// publish and touches no other channel. The operator JWT no
// longer rides this module at all; RLS reads are unaffected.
//
// The non-audit tables no longer have a push feed by design:
// they refresh through loadAll on resync, exactly the fallback
// this module always kept. rtState() keeps its shape for the
// header pill: there is now ONE feed, named by its channel;
// "live" means that channel is attached; "unconfirmed" means
// attached but no event has arrived yet this session (a quiet
// platform, not a missing migration).
import { loadAudit } from "./data.js";
import { store } from "./store.js";

const CFG = () => window.AGENTLINK_CONFIG || {};
const FEED = "agentlink-live";

// The compact event's seq/ts arrive as JSON numbers from the
// Edge publisher, but identity is coerced to Number here anyway:
// the store's dedupe guards use strict identity, and one shape
// at this boundary is the 2.6.1 lesson. Malformed events (no
// coercible seq) are ignored — the delta drain keys off the
// store's own watermark, not off the event's claim.
export function normalizeLiveEvent(data){
  if(!data || typeof data !== "object") return null;
  const seq = Number(data.seq);
  if(!Number.isFinite(seq) || seq <= 0) return null;
  return { table: String(data.table || "al_audit_log"),
    kind: String(data.kind || ""), seq,
    ref_id: String(data.ref_id || ""), actor: String(data.actor || ""),
    ts: Number(data.ts || 0) };
}

let AblySdk = null;
// Test seam (gate tests inject a stub SDK namespace of the
// shape {createClient}). Production uses the VENDORED Ably
// PubSub device SDK v3 (js/vendor/ably-pubsub.min.js, the
// @ably/pubsub-device browser build, loaded by dashboard.html
// as a classic script from this same origin and exposed as the
// global AblyPubSub): the feed must not depend on a third-party
// CDN answering inside the operator's browser, and it must be
// the device SDK at all. The Ably account is on MAU pricing
// and refuses the classic ably JS SDK 2.x at channel attach
// with error 40168 ("This version of the Ably SDK is not
// compatible with your account, which uses MAU pricing"),
// which is why every connection attempt failed at attach on
// every transport while the client wore out the watchdog and
// rebuild paths (browser diagnostic, 2026-12-03). There is
// deliberately NO dynamic-import fallback: the old CDN
// fallback loaded that same incompatible v2 package. A missing
// vendored script is a build error the deploy check catches,
// not a runtime condition to paper over; loadAbly() throws,
// connect() records the reason, and a rebuild is scheduled.
export function __setAblyCtor(sdk){ AblySdk = sdk; }
async function loadAbly(){
  if(AblySdk) return AblySdk;
  if(typeof window !== "undefined" && window.AblyPubSub
      && typeof window.AblyPubSub.createClient === "function"){
    AblySdk = window.AblyPubSub;
    return AblySdk;
  }
  throw new Error("Ably PubSub SDK not loaded");
}

let client = null;
let channel = null;
let subscribed = false;
let subscribeIssued = false;
let everSubscribed = false;
let seenEvent = false;
let state = "connecting";   // connecting | live | reconnecting | offline
let wasLive = false;
let safetyTimer = null;
let liveDrainTimer = null;
let retryTimer = null;
let draining = false;
let drainQueued = false;
let fedMaxSeq = 0;
let running = false;
let activeChannelName = FEED;
let lastError = "";
let rebuildTimer = null;
let rebuildAttempts = 0;
let connectWatchdog = null;
let safetyElapsed = 0;
// A freshly built client that has not reached channel attach
// within this window is treated as failed (see connect()).
// CFG().connectWatchdogMs overrides it as a test seam.
export const CONNECT_WATCHDOG_MS = 25000;
let handlers = { onEvent: null, onResync: null };
const stateCbs = new Set();

export function rtState(){
  return { state,
    pending: subscribed ? [] : [FEED],
    unconfirmed: subscribed && !seenEvent ? [FEED] : [],
    error: lastError || null };
}
export function onRtState(cb){ stateCbs.add(cb); cb(state); return () => stateCbs.delete(cb); }
function setState(s){
  if(s === state) return;
  state = s;
  stateCbs.forEach(cb => { try{ cb(s); }catch(_){} });
}
function recompute(){
  if(typeof navigator !== "undefined" && navigator.onLine === false){ setState("offline"); return; }
  if(subscribed){ setState("live"); wasLive = true; }
  else setState(wasLive ? "reconnecting" : "connecting");
}

function seenMaxSeq(){
  let m = 0;
  if(store && store.seenAuditSeq) for(const s of store.seenAuditSeq) if(s > m) m = s;
  return m;
}

// Drain the REST seq delta and feed every fresh row to the
// caller's onEvent in seq order. Two watermarks guard the feed:
// the store's seenAuditSeq (rows already applied are never
// re-fed) and this module's own fedMaxSeq (a row fed once is
// never fed twice, even if the consumer could not apply it —
// e.g. the store had no dataset yet when it arrived). A failed
// drain moves neither, so the next event (or the safety
// resync's own loadAll) retries the same range.
async function drain(){
  if(draining){ drainQueued = true; return; }
  draining = true;
  try{
    const cache = await loadAudit();
    const from = Math.max(seenMaxSeq(), fedMaxSeq);
    const fresh = (cache || []).filter(r => Number(r.seq) > from)
      .sort((a, b) => Number(a.seq) - Number(b.seq));
    for(const row of fresh){
      fedMaxSeq = Math.max(fedMaxSeq, Number(row.seq));
      handlers.onEvent && handlers.onEvent({
        table: "al_audit_log", eventType: "INSERT", row, old: {} });
    }
  }catch(_){ /* connectivity already reported by the data layer */ }
  draining = false;
  if(drainQueued){ drainQueued = false; drain(); }
}

// startRealtime({onEvent, onResync}): onEvent({table, eventType,
// row, old}) for every drained audit row; onResync() when the
// feed re-attaches after having been live (events may have been
// missed while down — the caller re-reads state once) and on the
// labelled 60s safety net.
// Tear down the current client (if any) without touching the
// timers or handlers: used by stopRealtime and by the rebuild
// path, where a terminally failed client must be replaced
// whole. Re-subscribing on a failed Ably client never revives
// it, which is why the old 30s retry could spin forever.
function clearConnectWatchdog(){
  if(connectWatchdog){ clearTimeout(connectWatchdog); connectWatchdog = null; }
}

function teardownClient(){
  clearConnectWatchdog();
  if(channel){ try{ channel.unsubscribe(); }catch(_){} channel = null; }
  if(client){ try{ client.close(); }catch(_){} client = null; }
  subscribed = false;
  subscribeIssued = false;
}

// Schedule a whole-client rebuild with backoff. Every failure
// path in connect() lands here: the feed either connects or
// keeps trying, and the reason is logged for diagnosis.
function scheduleRebuild(){
  if(!running || rebuildTimer) return;
  const delay = Math.min(60000, 5000 * Math.pow(2, rebuildAttempts));
  rebuildAttempts++;
  rebuildTimer = setTimeout(() => { rebuildTimer = null; connect(); }, delay);
}

// The audit doorbell listener: a v3 message carries the same
// .name and .data fields the classic SDK delivered, and the
// payload is still the compact event normalizeLiveEvent has
// always consumed, so the drain path is unchanged.
function onAuditMessage(msg){
  const evt = normalizeLiveEvent(msg && msg.data);
  if(!evt) return;
  seenEvent = true;
  drain();
}

// A subscribe failure on a channel that has since been torn
// down or replaced belongs to a dead client; ignore it.
function onSubscribeFailure(ch, e){
  if(!running || ch !== channel) return;
  subscribed = false; recompute();
  lastError = (e && (e.message || e.code)) || "subscribe failed";
  try{ console.error("agentlink live feed: subscribe failed:", lastError); }catch(_){}
  scheduleRebuild();
}

// Subscribe to the audit doorbells. In the v3 SDK subscribe()
// returns a promise that REJECTS with the attach error: the
// 40168 class of failure surfaces here directly, not only via
// the channel "failed" event, so the rejection is wired into
// the same record-and-rebuild path instead of being left as
// an unhandled rejection.
function subscribeAudit(ch){
  let p;
  try{ p = ch.subscribe("audit", onAuditMessage); }
  catch(e){ onSubscribeFailure(ch, e); return; }
  if(p && typeof p.catch === "function")
    p.catch(e => onSubscribeFailure(ch, e));
}

// Issue the audit subscription for the current client, once.
// The subscription waits for the connection to hold an
// identity: on the HTTP transports the v3 client is not an
// identified client until the connection reaches "connected",
// and a subscribe sent before that is refused outright
// (error 40161, "operation not permitted as it requires an
// identified client" — the pure xhr_polling trial of the v3
// diagnostic, 2026-12-03, while the websocket trial, which
// identifies during its handshake, attached). The real v3
// client always reports connection.state, so the gate keys
// off it: a reported state other than "connected" waits for
// the connected event wired in connect(); a client surface
// that reports no state at all has no identity race to wait
// out and keeps the immediate subscribe it always had. A
// rebuild builds a fresh client and teardown reset the flag,
// so the subscription is re-issued per client exactly once.
function issueSubscribe(){
  if(subscribeIssued || !client || !channel) return;
  const st = client.connection && client.connection.state;
  if(typeof st === "string" && st !== "connected") return;
  subscribeIssued = true;
  subscribeAudit(channel);
}

// (Re)build the Ably client and channel from scratch.
function connect(){
  if(!running) return;
  const cfg = CFG();
  const key = cfg.ablyKey || "";
  if(!key) return;
  loadAbly().then(Ably => {
    if(!running) return; // stopped meanwhile
    teardownClient();
    // v3 createClient is a factory, not a constructor. The
    // transports option survives in v3 (ClientOptions in
    // @ably/pubsub-core) and the HTTP-first order is kept: xhr
    // polling and comet ride ordinary HTTPS requests, the same
    // path the rest of this dashboard already loads over
    // successfully from the operator's phone, while websocket
    // handshakes were observed hanging on the operator's
    // networks. The 40168 refusal itself was never transport
    // related (it fired at attach on every transport); the SDK
    // swap above is what fixes it.
    client = Ably.createClient({ key, clientId: "agentlink-dashboard",
      transports: ["xhr_polling", "comet", "web_socket"] });
    // Connecting watchdog: a client whose handshake HANGS (as
    // opposed to being refused) never emits a "failed" state,
    // so without this timer the feed would sit at "connecting"
    // forever with lastError empty. On expiry the stuck attempt
    // is treated as a failure: the reason is recorded for the
    // pill and the existing rebuild path takes over.
    const wdMs = Number(cfg.connectWatchdogMs) > 0
      ? Number(cfg.connectWatchdogMs) : CONNECT_WATCHDOG_MS;
    connectWatchdog = setTimeout(() => {
      connectWatchdog = null;
      if(!running || subscribed) return;
      lastError = "connection timed out";
      try{ console.error("agentlink live feed: connection timed out"); }catch(_){}
      scheduleRebuild();
    }, wdMs);
    client.connection.on("connected", () => { issueSubscribe(); });
    client.connection.on("disconnected", () => { subscribed = false; recompute(); });
    client.connection.on("suspended", () => { subscribed = false; recompute(); });
    client.connection.on("failed", (sc) => {
      clearConnectWatchdog();
      subscribed = false; recompute();
      lastError = (sc && sc.reason && (sc.reason.message || sc.reason.code)) || "connection failed";
      try{ console.error("agentlink live feed: connection failed:", lastError); }catch(_){}
      scheduleRebuild();
    });
    channel = client.channels.get(activeChannelName);
    channel.on("attached", () => {
      clearConnectWatchdog();
      const resub = everSubscribed;
      subscribed = true; everSubscribed = true;
      rebuildAttempts = 0;
      recompute();
      if(resub && handlers.onResync) handlers.onResync();
      drain();
    });
    channel.on("detached", () => { subscribed = false; recompute(); });
    channel.on("failed", (sc) => {
      clearConnectWatchdog();
      subscribed = false; recompute();
      lastError = (sc && sc.reason && (sc.reason.message || sc.reason.code)) || "channel failed";
      try{ console.error("agentlink live feed: channel failed:", lastError); }catch(_){}
      scheduleRebuild();
    });
    issueSubscribe();
  }).catch((e) => {
    lastError = (e && e.message) || "SDK load failed";
    try{ console.error("agentlink live feed: SDK load failed:", lastError); }catch(_){}
    scheduleRebuild();
  });
}

export function startRealtime({ onEvent, onResync } = {}){
  stopRealtime();
  running = true;
  handlers = { onEvent, onResync };
  const cfg = CFG();
  activeChannelName = cfg.ablyChannel || FEED;
  recompute();
  connect();
  // Subscription retry: if the channel never attached (transient
  // failure at connect), re-subscribe on a slow timer. This
  // retries the subscription only — data still arrives by event
  // plus the REST delta, never by polling.
  retryTimer = setInterval(() => {
    if(channel && !subscribed){
      // Nudge the one-shot subscribe: it fires only if the
      // connected event was somehow missed, and it honours
      // the same identity gate, so this timer can never push
      // a subscribe out ahead of the connection's identity.
      // A subscribe that was issued but never attached is the
      // watchdog's and the rebuild path's business, not this
      // timer's.
      issueSubscribe();
    }
  }, 30000);
  // Safety re-sync (seatbelt, NOT the mechanism): the Ably event
  // plus seq delta is the mechanism; this only heals the dataset
  // if an event was somehow missed. Labelled honestly — it is
  // not how data arrives. The resync runs whether or not the
  // feed is live: every 60s while live, every 30s while not, so
  // a dead feed never also freezes the data (owner report,
  // 2026-12-03: the old gate on state === "live" left the view
  // stale for exactly as long as the feed was stuck). One timer,
  // ticking at 30s, fires when the elapsed time reaches the
  // period for the current state.
  safetyElapsed = 0;
  safetyTimer = setInterval(() => {
    if(!handlers.onResync) return;
    safetyElapsed += 30000;
    const period = state === "live" ? 60000 : 30000;
    if(safetyElapsed >= period){ safetyElapsed = 0; handlers.onResync(); }
  }, 30000);
  // Live delta drain (Leg 5, 2026-12-03): pushed events drain
  // instantly already (onAuditMessage -> drain), but rows the
  // platform writes in SQL carry no event, and while the feed
  // was live those waited for the 60s full resync above. While
  // live, a bare seq delta drain now runs every 15s — the same
  // drain() the events use, watermark-guarded, a single small
  // REST read when nothing is new — so sweep rows surface in
  // seconds. The labelled full resync keeps its periods; this
  // timer only drains the audit delta, it never reloads the
  // dataset.
  liveDrainTimer = setInterval(() => {
    if(state === "live") drain();
  }, 15000);
  window.addEventListener("online", recompute);
  window.addEventListener("offline", recompute);
  return client;
}

// Kept for app.js compatibility: the feed no longer rides the
// operator JWT (it authenticates with the subscribe-only key),
// so a JWT refresh has nothing to update here.
export function setRealtimeJwt(_jwt){}

export function stopRealtime(){
  running = false;
  if(safetyTimer){ clearInterval(safetyTimer); safetyTimer = null; }
  if(liveDrainTimer){ clearInterval(liveDrainTimer); liveDrainTimer = null; }
  if(retryTimer){ clearInterval(retryTimer); retryTimer = null; }
  if(rebuildTimer){ clearTimeout(rebuildTimer); rebuildTimer = null; }
  rebuildAttempts = 0;
  safetyElapsed = 0;
  teardownClient();
  everSubscribed = false;
  seenEvent = false;
  draining = false;
  drainQueued = false;
  fedMaxSeq = 0;
  handlers = { onEvent: null, onResync: null };
}
