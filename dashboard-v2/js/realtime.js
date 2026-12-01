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
// on the labelled 60s safety resync, so nothing is ever lost —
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

let AblyCtor = null;
// Test seam (gate tests inject a stub SDK namespace of the
// shape {Realtime}; production loads the real one lazily so a
// CDN failure degrades this feed to the REST resync instead of
// killing the module).
export function __setAblyCtor(ctor){ AblyCtor = ctor; }
async function loadAbly(){
  if(AblyCtor) return AblyCtor;
  const m = await import("https://esm.sh/ably@2");
  AblyCtor = m.default || m;
  return AblyCtor;
}

let client = null;
let channel = null;
let subscribed = false;
let everSubscribed = false;
let seenEvent = false;
let state = "connecting";   // connecting | live | reconnecting | offline
let wasLive = false;
let safetyTimer = null;
let retryTimer = null;
let draining = false;
let drainQueued = false;
let fedMaxSeq = 0;
let handlers = { onEvent: null, onResync: null };
const stateCbs = new Set();

export function rtState(){
  return { state,
    pending: subscribed ? [] : [FEED],
    unconfirmed: subscribed && !seenEvent ? [FEED] : [] };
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
export function startRealtime({ onEvent, onResync } = {}){
  stopRealtime();
  handlers = { onEvent, onResync };
  const cfg = CFG();
  const channelName = cfg.ablyChannel || FEED;
  const key = cfg.ablyKey || "";
  recompute();
  if(key){
    loadAbly().then(Ably => {
      if(!handlers.onEvent && !handlers.onResync) return; // stopped meanwhile
      client = new Ably.Realtime({ key, clientId: "agentlink-dashboard" });
      client.connection.on("disconnected", () => { subscribed = false; recompute(); });
      client.connection.on("suspended", () => { subscribed = false; recompute(); });
      client.connection.on("failed", () => { subscribed = false; recompute(); });
      channel = client.channels.get(channelName);
      channel.on("attached", () => {
        const resub = everSubscribed;
        subscribed = true; everSubscribed = true;
        recompute();
        if(resub && handlers.onResync) handlers.onResync();
        drain();
      });
      channel.on("detached", () => { subscribed = false; recompute(); });
      channel.on("failed", () => { subscribed = false; recompute(); });
      channel.subscribe("audit", (msg) => {
        const evt = normalizeLiveEvent(msg && msg.data);
        if(!evt) return;
        seenEvent = true;
        drain();
      });
    }).catch(() => { /* no SDK: the REST resync below still runs */ });
  }
  // Subscription retry: if the channel never attached (transient
  // failure at connect), re-subscribe on a slow timer. This
  // retries the subscription only — data still arrives by event
  // plus the REST delta, never by polling.
  retryTimer = setInterval(() => {
    if(channel && !subscribed){ try{ channel.subscribe("audit", () => {}); }catch(_){} }
  }, 30000);
  // Safety re-sync (seatbelt, NOT the mechanism): the Ably event
  // plus seq delta is the mechanism; this only heals the dataset
  // if an event was somehow missed. Labelled honestly — it is
  // not how data arrives.
  safetyTimer = setInterval(() => { if(state === "live" && handlers.onResync) handlers.onResync(); }, 60000);
  window.addEventListener("online", recompute);
  window.addEventListener("offline", recompute);
  return client;
}

// Kept for app.js compatibility: the feed no longer rides the
// operator JWT (it authenticates with the subscribe-only key),
// so a JWT refresh has nothing to update here.
export function setRealtimeJwt(_jwt){}

export function stopRealtime(){
  if(safetyTimer){ clearInterval(safetyTimer); safetyTimer = null; }
  if(retryTimer){ clearInterval(retryTimer); retryTimer = null; }
  if(channel){ try{ channel.unsubscribe(); }catch(_){} channel = null; }
  if(client){ try{ client.close(); }catch(_){} client = null; }
  subscribed = false;
  everSubscribed = false;
  seenEvent = false;
  draining = false;
  drainQueued = false;
  fedMaxSeq = 0;
  handlers = { onEvent: null, onResync: null };
}
