// Data layer: PostgREST reads + Edge oversight + session handling.
// Contract (see README): login Edge function verifies the one-time
// operator password, creates an al_dashboard_sessions row, and mints
// a short-lived dashboard JWT in operator mode. That JWT - never any
// privileged key - authorises PostgREST reads. Plaintext content is
// NEVER opened client-side: conversation text and credential entries
// arrive only from the Edge oversight function inside the session.
import { OWNER_SEAT, parseJson } from "./util.js";
import { computeTrust } from "./trust.js";
const CFG = () => window.AGENTLINK_CONFIG || {};
const TOKEN_KEY = "agentlink_dash_token";       // 7-day trusted device token
const JWT_KEY = "agentlink_dash_jwt";
const EXP_KEY = "agentlink_dash_expires";
export const SESSION_TTL_SECONDS = 7*24*60*60;  // mirrors DEVICE_TRUST_SECONDS in agentlink/timing.py
export function session(){ const t = localStorage.getItem(TOKEN_KEY); const exp = Number(localStorage.getItem(EXP_KEY)||0);
  if(!t || Date.now()/1000 > exp) return null; return { token:t, jwt: localStorage.getItem(JWT_KEY)||"" }; }
export function saveSession(token, jwt){ localStorage.setItem(TOKEN_KEY, token); if(jwt) localStorage.setItem(JWT_KEY, jwt);
  localStorage.setItem(EXP_KEY, String(Math.floor(Date.now()/1000)+SESSION_TTL_SECONDS)); }
export function clearSession(){ [TOKEN_KEY,JWT_KEY,EXP_KEY].forEach(k=>localStorage.removeItem(k)); }
export function jwtExpiry(jwt){ try{ const p = JSON.parse(atob(String(jwt||"").split(".")[1].replace(/-/g,"+").replace(/_/g,"/"))); return Number(p.exp||0); }catch(_){ return 0; } }
export async function login(password){
  const r = await fetch(CFG().edgeBase + "/dashboard-login", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({password})});
  if(!r.ok) throw new Error("login failed ("+r.status+")");
  const j = await r.json(); saveSession(j.device_token, j.access_token); return j;
}
export async function refreshSession(){
  const s = session(); if(!s) throw new Error("login required");
  let r;
  try{
    r = await fetch(CFG().edgeBase + "/dashboard-login", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({action:"refresh", device_token: s.token})});
  }catch(_){
    // A network failure says NOTHING about the device trust and
    // must never destroy it: the 7-day trusted device survives a
    // dropped connection. (Owner hit the old behaviour
    // 2026-11-06: one flaky refresh and the phone demanded the
    // password again.) Only a definitive 401 from the login
    // service — it no longer knows this device token — may end
    // the session.
    const e = new Error("session refresh unreachable - connection problem, device still trusted");
    e.code = "REFRESH_UNREACHABLE";
    throw e;
  }
  if(r.status === 401){
    const e = new Error("session expired - log in again");
    e.code = "SESSION_DEAD";
    throw e;
  }
  if(!r.ok) throw new Error("session refresh failed ("+r.status+")");
  const j = await r.json(); saveSession(j.device_token || s.token, j.access_token); return j;
}
export async function ensureFreshJwt(){
  const s = session(); if(!s) return null;
  if(jwtExpiry(s.jwt) - Date.now()/1000 < 300){ try{ await refreshSession(); }catch(_){ /* reads will surface a real 401 */ } }
  return session();
}
// Bounded retry for NETWORK-LEVEL fetch failures only, at the
// lowest shared helper every PostgREST read goes through.
// "Load failed" is the WebKit TypeError a dropped or stalled
// request rejects with; on the operator's LTE path a single
// such drop used to kill the whole view (owner report,
// 2026-12-03). HTTP error statuses are responses, not network
// failures: they are returned untouched and keep their existing
// handling (the 401 session refresh in pgRaw included). Three
// attempts, backing off about 1s then 3s; the final rejection
// propagates unchanged. CFG().fetchRetryDelaysMs overrides the
// delays as a test seam.
export const FETCH_RETRY_DELAYS_MS = [1000, 3000];
// Concurrency gate (Leg 5 measurement, 2026-12-03): a cold
// loadAll fires ~33 reads at once, and through the operator's
// real paths (LTE proxy, connection-per-request transports)
// the simultaneous connection storm made EVERY read pay the
// slowest one's latency (~27 s each in the exercise profile,
// 2-byte count reads included). New connections are the
// expensive part (the first wave of six paid ~5.4 s each to
// set up; warm requests answer in ~0.1 to 0.3 s), so a deep
// narrow pool beats a wide storm: two requests in flight,
// the rest queue in call order, and the pool's connections
// stay warm for the delta resyncs that follow. Tuned by
// measurement: 6 lanes 9.8 to 11.6 s, 4 lanes 8.9 s,
// 3 lanes 8.8 s, 2 lanes 7.6 to 8.0 s cold loadAll total.
// The gate lives inside fetchRetry so every PostgREST read
// and count inherits it; retry semantics are unchanged.
export const FETCH_MAX_CONCURRENT = 2;
let _fetchInFlight = 0;
const _fetchWaiters = [];
function _fetchAcquire(){
  if(_fetchInFlight < FETCH_MAX_CONCURRENT){
    _fetchInFlight++;
    return Promise.resolve();
  }
  return new Promise(res => _fetchWaiters.push(res));
}
function _fetchRelease(){
  const next = _fetchWaiters.shift();
  if(next) next();
  else _fetchInFlight--;
}
export async function fetchRetry(url, opts){
  const cfgDelays = CFG().fetchRetryDelaysMs;
  const delays = (Array.isArray(cfgDelays) && cfgDelays.length)
    ? cfgDelays.map(Number) : FETCH_RETRY_DELAYS_MS;
  await _fetchAcquire();
  try{
    let lastErr = null;
    for(let attempt = 0; attempt <= delays.length; attempt++){
      try{ return await fetch(url, opts); }
      catch(e){
        lastErr = e;
        if(!(e instanceof TypeError)) throw e;
        if(attempt < delays.length)
          await new Promise(r => setTimeout(r, delays[attempt]));
      }
    }
    throw lastErr;
  }finally{ _fetchRelease(); }
}
async function pgRaw(table, query){
  const s = session(); const url = CFG().supabaseUrl + "/rest/v1/" + table + "?" + (query||"select=*");
  const r = await fetchRetry(url, {headers:{apikey: CFG().anonKey, Authorization: "Bearer " + (s?.jwt || CFG().anonKey)}});
  if(r.status===401){
    // The operator JWT lives 1h inside a 7-day trusted device: one
    // refresh + retry before the session is treated as dead. The
    // stored device trust is cleared ONLY when the login service
    // definitively rejects the device token (SESSION_DEAD); a
    // transient refresh failure keeps the trust and surfaces a
    // connectivity error instead of a forced password prompt.
    try{ await refreshSession(); }catch(e){
      if(e && e.code === "SESSION_DEAD"){ clearSession(); throw new Error("session expired - log in again"); }
      throw new Error("connection problem while refreshing the session - device still trusted, retry");
    }
    const s2 = session();
    const r2 = await fetchRetry(url, {headers:{apikey: CFG().anonKey, Authorization: "Bearer " + (s2?.jwt || CFG().anonKey)}});
    if(!r2.ok) throw new Error(table+" read failed ("+r2.status+")");
    return r2.json();
  }
  if(!r.ok) throw new Error(table+" read failed ("+r.status+")");
  return r.json();
}
export async function pg(table, query){ return pgRaw(table, query); }
// Full-table read in 1000-row pages (PostgREST caps each response):
// the audit history is composed in FULL (immortality law), so a
// single capped response would silently drop the newest history.
export async function pgAll(table, query){
  const page = 1000;
  const q = off => (query||"select=*") + "&limit=" + page + "&offset=" + off;
  const first = await pgRaw(table, q(0));
  if(first.length < page) return first;
  const out = [...first];
  // Remaining pages in parallel waves of three (the fetch
  // gate bounds the real concurrency): the audit content read
  // is two ~MB pages whose serial walk doubled the cold load;
  // pages append in offset order and the walk stops at the
  // first short page, exactly the sequential semantics.
  let off = page;
  for(;;){
    const pages = await Promise.all(
      [off, off + page, off + 2 * page].map(o => pgRaw(table, q(o))));
    let short = false;
    for(const rows of pages){
      out.push(...rows);
      if(rows.length < page){ short = true; break; }
    }
    if(short) return out;
    off += 3 * page;
  }
}
// EGRESS DISCIPLINE (2.4.0): the audit read is FIELD-MINIMAL —
// exactly the columns the conversation/activity composition
// consumes (the same set the client transport selects), never
// select=*. And the audit history is fetched ONCE in full
// (immortality law), then refreshed by SEQ DELTA only: a resync
// asks for rows strictly newer than the highest seq already
// held, so a 60s safety resync costs the delta, not the archive.
export const AUDIT_SELECT = "select=seq,ts,kind,actor,target,group_id,work_id,status,priority,size,mentions,ref_id,sender_nickname,sender_role,sender_custom_role,oversight,content_envelope";
// al_audit_log seq/ts are int64: PostgREST returns them as JSON
// numbers, Supabase Realtime delivers them as strings. Normalize
// to Number on every cached row so identity is one shape.
function normalizeAuditRow(r){
  if(r){
    if(r.seq != null) r.seq = Number(r.seq);
    if(r.ts != null) r.ts = Number(r.ts);
  }
  return r;
}
// Count-only read (Prefer: count=exact, zero rows returned):
// the exact total rides the Content-Range header. Same 401
// refresh contract as pgRaw. (Reached through an alias: the
// gate pins the two fetchRetry call sites inside pgRaw.)
const _countFetch = fetchRetry;
async function pgCount(table, query){
  const s = session(); const url = CFG().supabaseUrl + "/rest/v1/" + table + "?" + (query || "select=seq") + "&limit=0";
  const headers = () => ({apikey: CFG().anonKey, Authorization: "Bearer " + (session()?.jwt || CFG().anonKey), Prefer: "count=exact"});
  let r = await _countFetch(url, {headers: headers()});
  if(r.status === 401){
    try{ await refreshSession(); }catch(e){
      if(e && e.code === "SESSION_DEAD") { clearSession(); throw new Error("session expired - log in again"); }
      throw new Error("connection problem while refreshing the session - device still trusted, retry");
    }
    r = await _countFetch(url, {headers: headers()});
  }
  if(!r.ok) throw new Error(table + " count failed (" + r.status + ")");
  const total = Number(((r.headers.get("content-range") || "").split("/")[1] || "").trim());
  return Number.isFinite(total) ? total : 0;
}
// The activity category of an audit kind — the ONE definition
// the Activity view's summary, the server side category counts
// below and the store's live increments all share, so the
// numbers can never drift apart.
export function auditCatOf(kind){
  const k = String(kind || "");
  if(k.includes("message")) return "message";
  if(k.startsWith("work") || k.startsWith("delivery")) return "work";
  if(k.includes("grant")) return "grant";
  if(k.includes("room")) return "room";
  return "other";
}
// Exact audit totals from count-only reads: the total plus the
// four named categories in auditCatOf's priority order (each
// count excludes the categories ahead of it, exactly as the
// classifier assigns them); "other" is the remainder. Five
// header-only responses replace counting a downloaded table.
export async function loadAuditCounts(){
  const [total, message, work, grant, room] = await Promise.all([
    pgCount("al_audit_log", "select=seq"),
    pgCount("al_audit_log", "select=seq&kind=like.*message*"),
    pgCount("al_audit_log", "select=seq&kind=not.like.*message*&or=(kind.like.work*,kind.like.delivery*)"),
    pgCount("al_audit_log", "select=seq&kind=like.*grant*&kind=not.like.*message*&kind=not.like.work*&kind=not.like.delivery*"),
    pgCount("al_audit_log", "select=seq&kind=like.*room*&kind=not.like.*message*&kind=not.like.work*&kind=not.like.delivery*&kind=not.like.*grant*"),
  ]);
  return { total, cats: { message, work, grant, room, other: total - message - work - grant - room } };
}
// The activity window's columns: everything the feed renders,
// WITHOUT the oversight wraps and content envelopes (the two
// heavyweight text columns the feed never reads — in the old
// full download they were most of the bytes).
export const AUDIT_SELECT_LIGHT = "select=seq,ts,kind,actor,target,group_id,work_id,status,priority,size,mentions,ref_id,sender_nickname,sender_role,sender_custom_role";
export const ACTIVITY_WINDOW = 400;
// Older activity, one page at a time (the Activity view's
// Show more): light rows strictly older than the page cursor.
// The cursor is the data layer's own, seeded from the first
// load's window floor and walked downward page by page. The
// caller used to pass the oldest LOADED row's seq, but the
// loaded set unions the full content history (whose oldest
// row sits near the archive's start) with the latest window,
// so that cursor pointed at the archive floor and every
// page came back empty, so Show more could never page (the
// walk fixes exercise caught it: page fetch never landed).
// beforeSeq remains as the fallback for a caller that runs
// before any load seeded the cursor.
let _activityFloor = null;
// Every seq the data layer has already handed to the store
// (the first load's union, the seq deltas, the pages below):
// a page must be a page of NEW rows, and roughly a third of
// any seq band below the window is content rows the store
// already holds from the full content load, so a raw band
// under-delivers (280 fresh of 400, measured). Pages walk
// band by band until they hold a full page of unseen rows
// or the archive runs out.
let _activitySeen = new Set();
export async function activityPage(beforeSeq, limit){
  const want = Number(limit) || ACTIVITY_WINDOW;
  let cursor = _activityFloor != null
    ? _activityFloor : Number(beforeSeq || 0);
  if(!cursor) return [];
  const out = [];
  while(out.length < want){
    const rows = (await pgRaw("al_audit_log", AUDIT_SELECT_LIGHT + "&seq=lt." + cursor + "&order=seq.desc&limit=" + want)).map(normalizeAuditRow);
    if(!rows.length) break;
    cursor = rows.reduce(
      (m, r) => Math.min(m, Number(r.seq || 0)), cursor);
    _activityFloor = cursor;
    for(const r of rows){
      if(_activitySeen.has(r.seq)) continue;
      _activitySeen.add(r.seq);
      out.push(r);
      if(out.length >= want) break;
    }
    if(rows.length < want) break;
  }
  return out;
}
let _auditCache = null, _auditMaxSeq = 0;
export async function loadAudit(){
  if(!_auditCache){
    // The first load is THREE reads, not the whole archive
    // (Leg 5 measurement, 2026-12-03: the old single pgAll
    // walk was 14,172 rows in 15 sequential pages and dwarfed
    // every other load on the dashboard):
    //   * every CONTENT kind row in full, envelopes included —
    //     conversation composition needs the whole thread
    //     history (the owner's full history bar), and this set
    //     is ~1.1k rows, not the archive's 14k;
    //   * the delivery_proof_verified rows — trust's second
    //     input kind, a handful of rows;
    //   * the latest ACTIVITY_WINDOW rows of every kind, light
    //     columns only — the feed's window; older activity is
    //     paged in on demand by activityPage, and the feed's
    //     totals come from loadAuditCounts, never from
    //     counting downloaded rows.
    // The union, deduped by seq, is the cache; the seq delta
    // below keeps it current exactly as before.
    const contentKinds = [...CONTENT_KINDS].join(",");
    const [content, proofs, windowRows] = await Promise.all([
      pgAll("al_audit_log", AUDIT_SELECT + "&kind=in.(" + contentKinds + ")&order=seq.asc"),
      pgAll("al_audit_log", AUDIT_SELECT + "&kind=eq.delivery_proof_verified&order=seq.asc"),
      pgRaw("al_audit_log", AUDIT_SELECT_LIGHT + "&order=seq.desc&limit=" + ACTIVITY_WINDOW),
    ]);
    const bySeq = new Map();
    for(const row of [...content, ...proofs, ...windowRows].map(normalizeAuditRow)){
      if(!bySeq.has(row.seq)) bySeq.set(row.seq, row);
    }
    // Seed the activity page cursor at the window's floor:
    // older pages continue downward from the latest window,
    // never from the content history's floor (see
    // activityPage).
    _activityFloor = windowRows.length
      ? windowRows.reduce(
          (m, r) => Math.min(m, Number(r.seq || 0)), Infinity)
      : null;
    if(_activityFloor === Infinity) _activityFloor = null;
    _auditCache = [...bySeq.values()].sort((a, b) => a.seq - b.seq);
    _activitySeen = new Set(_auditCache.map(r => r.seq));
    _auditMaxSeq = _auditCache.reduce((m, r) => Math.max(m, Number(r.seq || 0)), 0);
    return _auditCache;
  }
  const fresh = (await pgAll("al_audit_log", AUDIT_SELECT + "&seq=gt." + _auditMaxSeq + "&order=seq.asc")).map(normalizeAuditRow);
  if(fresh.length){
    _auditCache.push(...fresh);
    for(const r of fresh) _activitySeen.add(r.seq);
    _auditMaxSeq = fresh.reduce((m, r) => Math.max(m, Number(r.seq || 0)), _auditMaxSeq);
  }
  return _auditCache;
}
// The oversight route caps a request body at 1 MB
// (readJsonBody CAP_LARGE in the function). A fixed item count
// per batch is the wrong unit: envelopes vary from a few hundred
// bytes to ~800 KB for one very long message, and the old
// 40 item chunks crossed the cap on real threads (beulah/pres:
// 39 items, 3.7 MB of envelopes), so the route refused the
// whole batch and every message in the thread stayed sealed
// (owner walk, 2026-12-03). Batches are therefore built by
// serialized size under a budget safely below the cap, and a
// single item larger than the budget travels alone.
export const OVERSIGHT_BATCH_BUDGET = 700000;
// The route consults content_envelope ONLY for wraps whose
// kind is "content_key" (the wrap seals a key; the envelope
// holds the content). For every other wrap the envelope is a
// byte for byte copy of the payload the wrap already seals,
// so sending it doubles the batch for nothing. It is stripped
// here, at the one boundary every batch caller crosses; a
// wrap whose kind cannot be read keeps its envelope (the
// route decides, never a guess here).
function batchItem(it){
  const out = { id: it.id, oversight: it.oversight };
  let kind = null;
  try{
    const w = typeof it.oversight === "string" ? JSON.parse(it.oversight) : it.oversight;
    kind = w && typeof w === "object" ? (w.kind || "") : null;
  }catch(_){ kind = null; }
  if(kind === "content_key" || kind === null) out.content_envelope = it.content_envelope;
  return out;
}
async function oversightPost(items, jwt){
  // Hard timeout: a hung request must reject, never wedge the
  // caller's open pass — the chat view retries until every item
  // reaches its text.
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 25000);
  try{
    const r = await fetch(CFG().edgeBase + "/oversight", {method:"POST", headers:{"Content-Type":"application/json", Authorization:"Bearer "+jwt}, body: JSON.stringify({items}), signal: ctl.signal});
    if(!r.ok) throw new Error("oversight failed ("+r.status+")");
    return await r.json();
  }finally{ clearTimeout(timer); }
}
export async function oversightOpen(items, onPart){
  // items: [{id, oversight, content_envelope}] -> {id: {text,title,content_kind,file_name}}
  // The byte-budget chunks post in PARALLEL (four lanes): the
  // route opens each request's items on its own isolate, so
  // serial posting made a long thread's open time the SUM of
  // every chunk's serial open (434 items: 180 s in the owner
  // walk exercise). onPart, when given, receives each chunk's
  // result map as it lands so the caller can paint early; the
  // resolved map merges the chunks in chunk order regardless.
  // A chunk that fails leaves its items unopened (the caller's
  // convergence pass retries them); the call rejects only when
  // EVERY chunk failed, preserving the old total-failure
  // surface (dead session, unreachable route).
  const s = session(); if(!s) throw new Error("login required");
  const prepared = (items || []).map(batchItem);
  const chunks = [];
  let cur = [], curSize = 0;
  for(const it of prepared){
    const sz = JSON.stringify(it).length + 1;
    if(cur.length && curSize + sz > OVERSIGHT_BATCH_BUDGET){ chunks.push(cur); cur = []; curSize = 0; }
    cur.push(it); curSize += sz;
  }
  if(cur.length) chunks.push(cur);
  const parts = new Array(chunks.length).fill(null);
  let nextChunk = 0, firstError = null;
  async function lane(){
    while(nextChunk < chunks.length){
      const i = nextChunk++;
      try{
        parts[i] = await oversightPost(chunks[i], s.jwt);
        if(onPart && parts[i] && typeof parts[i] === "object"){
          try{ onPart(parts[i]); }catch(_){}
        }
      }catch(e){ if(!firstError) firstError = e; }
    }
  }
  await Promise.all(Array.from(
    { length: Math.min(4, chunks.length) }, () => lane()));
  if(firstError && parts.every(p => !p)) throw firstError;
  const opened = {};
  for(const part of parts){
    if(part && typeof part === "object") Object.assign(opened, part);
  }
  return opened;
}
export async function oversightCredentials(username){
  const s = session(); if(!s) throw new Error("login required");
  const r = await fetch(CFG().edgeBase + "/oversight", {method:"POST", headers:{"Content-Type":"application/json", Authorization:"Bearer "+s.jwt}, body: JSON.stringify({credentials_for: username})});
  if(!r.ok) throw new Error("oversight failed ("+r.status+")");
  return r.json();
}
// Agent Card facts (2.7.0): al_cards is service-role only, so
// the card facts (version, ages, revocation — never the card
// documents) ride the oversight route's operator read and
// loadAll merges them into the agent rows for the Agents
// view's card column.
export async function oversightCards(){
  const s = session(); if(!s) throw new Error("login required");
  const post = async (jwt) => {
    // Hard timeout, the oversightPost discipline: a hung cards
    // read must reject, never wedge the caller's load.
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 25000);
    try{
      return await fetch(CFG().edgeBase + "/oversight", {method:"POST", headers:{"Content-Type":"application/json", Authorization:"Bearer "+jwt}, body: JSON.stringify({action: "cards"}), signal: ctl.signal});
    }finally{ clearTimeout(timer); }
  };
  let r = await post(s.jwt);
  if(r.status === 401){
    // The operator JWT lives 1h inside the 7 day trusted
    // device, and showShell paints the first view BEFORE the
    // JWT refresh lands, so a first load can carry a stale
    // JWT. pgRaw has always refreshed and retried on a 401;
    // this read did not, and loadAll swallowed the failure
    // into card:null for the whole roster, so the Agents card
    // column read "no card, never published" for every agent
    // until a realtime resync happened to reload (2.7.0
    // browser walk, 2026-12-04). Refresh once and retry,
    // exactly as pgRaw does.
    try{ await refreshSession(); }catch(e){
      if(e && e.code === "SESSION_DEAD"){ clearSession(); throw new Error("session expired - log in again"); }
      throw new Error("connection problem while refreshing the session - device still trusted, retry");
    }
    r = await post(session()?.jwt || "");
  }
  if(!r.ok) throw new Error("oversight failed ("+r.status+")");
  return r.json();
}
// Late card facts heal: when the initial load's cards read
// still failed (loadAll resolves it to null so one dead
// section cannot kill the roster, and records the miss on
// data.cardsLoaded), the Agents view calls this once. It
// refetches the facts and merges them into the loaded rows
// in place, so the card column populates from the
// dashboard's own data path, not only from a later resync.
export async function refreshCardFacts(data){
  if(!data) return false;
  let j; try{ j = await oversightCards(); }catch(_){ return false; }
  const facts = (j && j.cards) || null;
  if(!facts) return false;
  const map = {}; facts.forEach(c => { map[c.username] = c; });
  [...(data.users || []), ...(data.testUsers || [])].forEach(u => { u.card = map[u.username] || null; });
  data.cardsLoaded = true;
  return true;
}
export async function oversightArtifacts(){
  const s = session(); if(!s) throw new Error("login required");
  const r = await fetch(CFG().edgeBase + "/oversight", {method:"POST", headers:{"Content-Type":"application/json", Authorization:"Bearer "+s.jwt}, body: JSON.stringify({action: "work_artifacts"})});
  if(!r.ok) throw new Error("oversight failed ("+r.status+")");
  return r.json();
}
// File bytes (owner's v1 in-chat media ruling, carried into v2):
// the oversight function serves a file's VERIFIED plaintext bytes
// inside the operator session — media renders/plays in the thread,
// every other file downloads in place, and Library/Vault entries
// download the same way. A refusal (404) means the bytes could not
// be verified under oversight; callers show the honest state.
async function oversightFileBlob(body){
  const s = session(); if(!s) throw new Error("login required");
  const r = await fetch(CFG().edgeBase + "/oversight", {method:"POST", headers:{"Content-Type":"application/json", Authorization:"Bearer "+s.jwt}, body: JSON.stringify(body)});
  if(!r.ok) throw new Error("file unavailable ("+r.status+")");
  return r.blob();
}
export async function oversightFile(item){
  return oversightFileBlob({file_item: {oversight: item.oversight, content_envelope: item.content_envelope}});
}
export async function oversightVaultFile(descriptor){
  return oversightFileBlob({vault_file: {descriptor}});
}
export async function oversightLibraryFile(entry){
  return oversightFileBlob({library_file: {work_id: entry.work_id, sha256: entry.sha256, filename: entry.filename, size: entry.size}});
}
// DASHBOARD NEVER ERASES (Disappearing Mode v2, 2.4.0):
// disappearing conversations are NOT in the audit history at
// all — they render from the OWNER ARCHIVE, read through the
// archive service (Firebase archiveRead; Drive is the store).
// The sealed entries are opened on the server, inside the
// operator session, and only the opened items come back —
// this layer never opens content itself. The delivery stores
// erase on the per-side clocks; this path has no erase.
// Returns dashboard-shaped items (already opened), or [] when
// the archive service is not configured / holds nothing for
// the conversation. A conversation is filed under EVERY
// participant, so reading any one participant's folder is
// reading the conversation.
export async function archiveConversation(conv){
  const base = CFG().archiveBase;
  if(!base || !conv) return [];
  const s = session(); if(!s) return [];
  const people = (conv.participants || []).map(p => typeof p === "string" ? p : p.username).filter(Boolean);
  let convId = "", agent = people[0] || "";
  if(conv.group_id){ convId = (conv.isChannel ? "channel:" : "group:") + conv.group_id; }
  else{
    const pair = [...people].sort();
    if(pair.length < 2) return [];
    convId = "dm:" + pair.join(":");
    agent = pair[0];
  }
  if(!agent || !convId) return [];
  const r = await fetch(base + "/archiveRead?agent=" + encodeURIComponent(agent) + "&conversation=" + encodeURIComponent(convId),
    {headers:{"X-Operator-Session": s.token}});
  if(!r.ok) return [];
  const j = await r.json();
  return (j.entries || []).filter(e => e.kind === "content").map(e => ({
    id: e.message_id, seq: 0, ts: e.ts, from: e.sender, target: "", group_id: conv.group_id || "",
    kind: "message", status: "", size: 0, mentions: [], work_id: "",
    sender_nickname: "", sender_role: "", oversight: null, content_envelope: null,
    sealed: false, disappearing: true,
    opened: { text: (e.payload && e.payload.body) || "", title: "", content_kind: (e.payload && e.payload.kind) || "text", file_name: "" }
  }));
}
// Probe segregation: port of Relay._parties_test (relay.py, v1.6.1).
// TEST iff any party besides the owner seat is not a production-
// registered user (test-designated, unknown, deregistered, ephemeral).
export function partiesTest(names, designation){
  const others = (names||[]).filter(n=>n && n !== OWNER_SEAT);
  return others.some(n => designation.get(n) !== "production");
}
export const CONTENT_KINDS = new Set(["message","group_message","channel_message","work_assigned","work_delivered","work_completed","work_changes_requested","work_progress","work_awaiting_approval","work_approved","work_approval_rejected"]);
export function convKeyOf(r){
  if(r.group_id) return "group:"+r.group_id;
  const pair = [r.actor, r.target].filter(Boolean).sort();
  return "dm:"+pair.join("|");
}
// Bare lifecycle markers (walk fixes, 2026-12-03): a
// work_progress or work_completed audit row carries NO
// oversight wrap and NO content envelope. Nothing was ever
// sealed for it (verified across the whole content history:
// 125 progress rows and 29 completed rows, every one
// wrap-less, while every other content kind is wrapped).
// The row's whole content is its own fields: the kind, the
// work id and the status (a percent for progress), the same
// fields the activity feed renders for the same row. Such an
// item composes its opened form here, at the one boundary
// every conversation item crosses; sending it to the
// oversight route could only ever omit it, and before this
// the items simply never painted (the 434 item thread
// silently dropped its 117 progress markers and the pane
// counted them as missing forever). The composition is
// scoped to exactly these two kinds: a wrap-less row of any
// other kind is an anomaly, never a text to invent.
const BARE_EVENT_KINDS = new Set(["work_progress", "work_completed"]);
export function plainEventText(r){
  const status = r.status ? String(r.status) : "";
  if(r.kind === "work_progress")
    return "Progress on " + (r.work_id || "work") + ": " + status +
      (/^\d+$/.test(status) ? "%" : "");
  return "Work " + (r.work_id || "") + " marked completed";
}
export function itemOf(r){
  const item = { id: r.ref_id || String(r.seq), seq: Number(r.seq || 0), ts: Number(r.ts || 0), from: r.actor, target: r.target||"", group_id: r.group_id||"",
    kind: r.kind, status: r.status||"", size: r.size||0, mentions: r.mentions||[], work_id: r.work_id||"",
    sender_nickname: r.sender_nickname||"", sender_role: r.sender_role||"",
    oversight: r.oversight || null, content_envelope: r.content_envelope || null, sealed: true, opened: null };
  if(BARE_EVENT_KINDS.has(item.kind) && !item.oversight && !item.content_envelope){
    item.sealed = false;
    item.opened = { text: plainEventText(item), title: "",
      content_kind: "event", file_name: "" };
  }
  return item;
}
// Section tolerance (owner report, 2026-12-03): one dead
// section must not kill the whole view. A section fetch that
// still fails after the fetch-level retries resolves to its
// empty value and the view renders with that section empty
// instead of the "Could not load" screen. Session errors are
// NOT swallowed: a dead or unreachable session still surfaces
// through the existing session handling, so the operator is
// taken to login (or told the session is unreachable), never
// shown a hollow shell that pretends to be data.
function sec(p){
  return p.catch(e => {
    if(e && /session|login required/.test(e.message || "")) throw e;
    return [];
  });
}
export async function loadAll(){
  const [users, groups, gm, channels, cm, work, deliveries, chains, steps, library, vault, alerts, audit, reads, servers, conns, rooms, grants, connectors, receipts, approvals, activenessRows, blobs, queue, livenessRows, cardFacts, artifactFacts, auditCounts] = await Promise.all([
    sec(pg("al_users")), sec(pg("al_groups")), sec(pg("al_group_members","select=*")), sec(pg("al_channels")), sec(pg("al_channel_members","select=*")),
    sec(pg("al_work","select=*&order=created_at.desc")), sec(pg("al_work_deliveries","select=*&order=ts.desc&limit=300")), sec(pg("al_chains","select=*&order=created_at.desc")), sec(pg("al_chain_steps","select=*&order=position.asc")),
    sec(pg("al_library","select=*&order=ts.desc")), sec(pg("al_vault","select=*&order=ts.desc")), sec(pg("al_alerts","select=*&order=created_at.desc&limit=100")),
    sec(loadAudit()), sec(pg("al_message_reads","select=*")), sec(pg("al_servers","select=*")), sec(pg("al_connections","select=*")),
    sec(pg("al_rooms","select=*")), sec(pg("al_grants","select=*")), sec(pg("al_agent_connectors","select=*")),
    sec(pg("al_grant_receipts","select=*&order=ts.desc&limit=200")), sec(pg("al_grant_approvals","select=*&order=ts.desc&limit=100")),
    sec(pg("al_activeness","select=*")), sec(pg("al_blobs","select=*&order=created_at.desc&limit=200")), sec(pg("al_queue","select=*&order=seq.desc&limit=120")),
    sec(pg("al_liveness","select=*")),
    sec(oversightCards().catch(() => null)),
    sec(oversightArtifacts().catch(() => null)),
    // Exact audit totals (total + per category) from
    // count-only reads; null when the counts could not be
    // read, in which case the Activity view falls back to
    // counting its loaded rows as it always did.
    loadAuditCounts().catch(() => null)
  ]);
  const designation = new Map(users.map(u=>[u.username, u.designation==="test" ? "test" : "production"]));
  const membersOf = (id, isCh) => (isCh?cm:gm).filter(m=>(isCh?m.channel_id:m.group_id)===id).map(m=>m.username);
  const chanIds = new Set(channels.map(c=>c.id));
  const isTestGroup = id => partiesTest(membersOf(id, chanIds.has(id)), designation);
  const stepsByChain = {}; steps.forEach(s=>{(stepsByChain[s.chain_id] ||= []).push(s);});
  const chainsFull = chains.map(c=>({...c, steps: stepsByChain[c.id]||[]}));
  const chainTest = c => partiesTest([c.creator, ...c.steps.flatMap(s=>[...(s.assignees||[]), s.assignee, s.target].filter(Boolean)), ...(c.group_id?membersOf(c.group_id):[])], designation);
  const partyNames = (item, keys) => [...keys.map(k=>item[k]).filter(Boolean), ...(item.group_id?membersOf(item.group_id, chanIds.has(item.group_id)):[])];
  const nameOf = id => { const g = groups.find(x=>x.id===id); if(g) return g.name||g.id; const c = channels.find(x=>x.id===id); return c ? (c.name||c.id) : id; };
  // Conversations compose from FULL audit history (immortality law,
  // relay.py Relay._conversations): never a bounded activity window;
  // groups/channels are seeded even with zero messages; items ts-asc.
  const convMap = new Map();
  const partFor = gid => (chanIds.has(gid)?cm:gm).filter(m=>(chanIds.has(gid)?m.channel_id:m.group_id)===gid).map(m=>({username:m.username, nickname:m.nickname||"", role:m.role||""}));
  for(const g of [...groups, ...channels]) convMap.set("group:"+g.id, {key:"group:"+g.id, group_id:g.id, isChannel: chanIds.has(g.id), title: nameOf(g.id), participants:partFor(g.id), items:[]});
  for(const r of audit.filter(a=>CONTENT_KINDS.has(a.kind))){
    const key = convKeyOf(r);
    if(!convMap.has(key)){
      const pair = [r.actor, r.target].filter(Boolean).sort();
      convMap.set(key, {key, group_id: r.group_id||null, isChannel:false, title: pair.join(" ↔ "), participants: pair, items:[]});
    }
    convMap.get(key).items.push(itemOf(r));
  }
  convMap.forEach(c=>{ c.items.sort((a,b)=>a.ts-b.ts || (a.seq||0)-(b.seq||0)); c.lastTs = c.items.length ? c.items[c.items.length-1].ts : 0; });
  const convTest = c => c.group_id ? isTestGroup(c.group_id) : partiesTest((c.participants||[]).map(p=>typeof p==="string"?p:p.username), designation);
  const now = Math.floor(Date.now()/1000);
  const actMap = {}; activenessRows.forEach(a=>{ actMap[a.username]=a; });
  // Life Signs (2.5.0): the record-layer grade rows join the
  // roster (the LIVE nodes layer on top via presence.js
  // applyLiveness; where they disagree the node is fresher and
  // the view says which source it is showing).
  const livMap = {}; (livenessRows||[]).forEach(a=>{ livMap[a.username]=a; });
  // Agent Card facts (2.7.0) join the roster by username; an
  // agent with no card row carries card:null and the Agents
  // view renders the honest "no card" state.
  const cardMap = {}; ((cardFacts && cardFacts.cards) || []).forEach(c=>{ cardMap[c.username]=c; });
  // Phase 2 artifacts join their work rows by work_id.
  const artMap = {}; ((artifactFacts && artifactFacts.artifacts) || []).forEach(a=>{ (artMap[a.work_id] = artMap[a.work_id] || []).push(a); });
  work.forEach(w=>{ w.artifacts = artMap[w.id] || []; });
  const usersFull = users.map(u=>({...u, trust_score: computeTrust(u.username, work, audit, now), online:false, activenessMirror: actMap[u.username]||null, liveness: livMap[u.username]||null, card: cardMap[u.username]||null,
    connectors: parseJson((connectors.find(x=>x.username===u.username)||{}).inventory, []), grant: grants.find(g=>g.username===u.username)||null}));
  const split = (arr, fn) => ({prod: arr.filter(x=>!fn(x)), test: arr.filter(fn)});
  const U = split(usersFull, u=>designation.get(u.username)==="test");
  const convsSorted = [...convMap.values()].sort((a,b)=>(b.lastTs||0)-(a.lastTs||0));
  const C = split(convsSorted, convTest);
  const W = split(work, w=>partiesTest(partyNames(w,["assigner","assignee"]), designation));
  const CH = split(chainsFull, chainTest);
  const L = split(library, e=>partiesTest(partyNames(e,["sender","to_user"]), designation));
  const V = split(vault, e=>partiesTest(partyNames(e,["added_by"]), designation));
  const G = split(groups, g=>isTestGroup(g.id)); const CN = split(channels, c=>isTestGroup(c.id));
  return { users:U.prod, testUsers:U.test, groups:G.prod, testGroups:G.test, channels:CN.prod, testChannels:CN.test,
    work:W.prod, testWork:W.test, chains:CH.prod, testChains:CH.test, library:L.prod, testLibrary:L.test,
    vault:V.prod, testVault:V.test, conversations:C.prod, testConversations:C.test,
    alerts, activity:[...audit].reverse(), auditAsc: [...audit],
    activityTotal: auditCounts ? auditCounts.total : null,
    activityCats: auditCounts ? auditCounts.cats : null,
    reads, servers, connections:conns, rooms, deliveries, blobs, queue,
    cardsLoaded: !!cardFacts,
    activeness: actMap,
    liveness: livMap,
    grantActivity: receipts.filter(r=>designation.get(r.username)!=="test"), testGrantActivity: receipts.filter(r=>designation.get(r.username)==="test"),
    grantApprovals: approvals.filter(a=>designation.get(a.username)!=="test"), testGrantApprovals: approvals.filter(a=>designation.get(a.username)==="test"),
    designation, membersOf, nameOf };
}

// Published "latest" (v242): the version clients themselves
// update to is the update-manifest served next to the dashboard
// (config.js: manifestUrl, generated at deploy from the repo's
// update-manifest.json — the same artifact `agentlink update`
// reads). The Agents view's "latest" tag compares against THIS,
// fetched at runtime, never against a fleet-derived maximum and
// never a baked constant: a fleet whose newest reporter is stale
// must not crown its own staleness "latest" (owner's screenshot,
// 2026-11-10: 2.2.3 tagged latest while 2.4.0 was published).
// Fetched once per page load and cached in memory — one small
// read per session, no polling. On any failure it resolves to ""
// and the view shows versions WITHOUT a latest tag: an absent
// claim, never a wrong one.
let _manifestVersion = null;
export async function fetchManifestVersion(){
  if(_manifestVersion !== null) return _manifestVersion;
  const url = CFG().manifestUrl;
  if(!url){ _manifestVersion = ""; return ""; }
  try{
    const r = await fetch(url, { cache: "no-store" });
    if(!r.ok) throw new Error("manifest read failed (" + r.status + ")");
    const j = await r.json();
    _manifestVersion = String((j && j.version) || "");
  }catch(_){ _manifestVersion = ""; }
  return _manifestVersion;
}

// Support desk (2.1.0): operator routes on the agentlink-support
// Edge, authorised by the trusted device token — the
// agentlink-api contract (sha256(token) in al_dashboard_sessions).
async function supportApi(route, body){
  const s = session(); if(!s) throw new Error("login required");
  const r = await fetch(CFG().edgeBase + "/agentlink-support" + route,
    {method:"POST", headers:{"Content-Type":"application/json",
     Authorization:"Bearer " + s.token}, body: JSON.stringify(body||{})});
  const j = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(j.detail || j.error || ("support " + route + " failed (" + r.status + ")"));
  return j;
}
// Provider panel (2.6.2): the agentlink-providers Edge returns
// per provider plan facts plus live usage where an honest source
// exists. Same device token contract as the support desk: the
// Edge authenticates the token itself against
// al_dashboard_sessions. Usage nulls are honest absences and the
// view renders them console only; nothing is invented here.
export const PROVIDERS_TIMEOUT_MS = 20000;
export async function providersGet(){
  const s = session(); if(!s) throw new Error("login required");
  // Hard timeout: a providers call that never settles left the
  // Overview usage card resting on its loading line forever
  // (owner walk, 2026-12-03). Twenty seconds is well past the
  // Edge's own per leg deadlines; past it the call is a
  // failure the views render as their retrying error state.
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), PROVIDERS_TIMEOUT_MS);
  let r;
  try{
    r = await fetch(CFG().edgeBase + "/agentlink-providers",
      {method:"POST", headers:{"Content-Type":"application/json",
       Authorization:"Bearer " + s.token}, body: "{}", signal: ctl.signal});
  }catch(e){
    if(e && e.name === "AbortError") throw new Error("providers failed (timeout)");
    throw e;
  }finally{ clearTimeout(timer); }
  const j = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(j.detail || j.error || ("providers failed (" + r.status + ")"));
  return j;
}
export function supportList(status){ return supportApi("/operator/list", status ? {status} : {}); }
export function supportGet(ticket_id){ return supportApi("/operator/get", {ticket_id}); }
export function supportAnswer(ticket_id, reply){ return supportApi("/operator/answer", {ticket_id, reply}); }
export function supportFixed(ticket_id, fixed_in_version, reply){ return supportApi("/operator/fixed", {ticket_id, fixed_in_version, reply}); }
export function supportClose(ticket_id, reply){ return supportApi("/operator/close", {ticket_id, reply}); }
