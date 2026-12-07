import { esc, fmtBytes, table, states, empty } from "../util.js";
import { providersGet } from "../data.js";

// Providers (2.6.2): the split, watched. One card per provider
// in the four way split (Supabase database only, Firebase live
// layer, Ably realtime fan out, Axiom logs), each showing the
// plan facts the agentlink-providers Edge reports: role, plan,
// egress limit, log ingestion limit, storage limit and the
// binding capacity caps. Live usage renders only where the
// Edge returns a real number (Supabase database size and log
// events this month, Ably current month, Axiom log events
// this month); a null usage renders the Edge's own console
// only note. No number is ever invented in this view.
//
// Live refresh: while this view is open it refetches the
// provider data every 30 seconds and repaints the cards in
// place; the header carries an "Updated HH:MM:SS" line so the
// freshness is visible. The timer stops when the view is
// destroyed (the app.js view lifecycle calls destroy on route
// change), and a generation counter keeps a stale timer from
// repainting a view that has already been replaced. The
// Overview usage card rides the same startUsageRefresh timer
// and the same headlineUsageHtml meter rendering, so the two
// surfaces can never drift apart.

const DB_CAP_BYTES = 500 * 1024 * 1024;          // Supabase Free database cap
const ABLY_MSG_CAP = 6000000;                    // Ably Free delivered messages per month
const ABLY_BW_CAP = Math.floor(28.6 * 1024 * 1024 * 1024); // Ably Free message bandwidth
const REFRESH_MS = 30000;

let stopUsageRefresh = null;
let viewGen = 0;
let lastUpdatedText = "";

function stopRefresh(){
  if(stopUsageRefresh){ stopUsageRefresh(); stopUsageRefresh = null; }
}

// Shared 30 second usage refresh: refetches providersGet on
// the cadence and hands the provider list to onProviders;
// onError (optional) hears about a failed tick. Returns a
// stop function. One timer system for every surface that
// shows provider usage.
export function startUsageRefresh(onProviders, onError){
  let stopped = false;
  const timer = setInterval(async () => {
    if(stopped) return;
    try{
      const j = await providersGet();
      if(!stopped) onProviders((j && j.providers) || [], (j && j.programme) || null);
    }catch(e){ if(!stopped && onError) onError(e); }
  }, REFRESH_MS);
  return () => { stopped = true; clearInterval(timer); };
}

function clockNow(){
  return new Date().toLocaleTimeString("en-GB");
}

function num(n){ return Number(n || 0).toLocaleString("en-US"); }

function meter(pct){
  const w = Math.max(0, Math.min(100, pct));
  return '<div class="progressbar"><i style="width:' + w.toFixed(1) + '%"></i></div>';
}

function meterLine(label, valueText, pct){
  return '<div class="meterline"><div class="meterhead"><span>' + esc(label)
    + '</span><b>' + esc(valueText) + '</b></div>' + meter(pct) + '</div>';
}

// A usage figure with no honest cap ratio: the same left
// description / right strong value line, with no bar and no
// percentage, so nothing about it pretends to be a meter.
function valueLine(label, valueText){
  return '<div class="meterline"><div class="meterhead"><span>' + esc(label)
    + '</span><b>' + esc(valueText) + '</b></div></div>';
}

// Golden variants of the meter lines, used only inside the
// Providers view: the Overview usage card keeps the classic
// markup through headlineUsageHtml, byte for byte. The text
// contract is identical (description left, strong value
// right, bar under); only the classes change, so the gold
// stylesheet scoped under .provwrap can animate the fill.
function meterGold(pct){
  const w = Math.max(0, Math.min(100, pct));
  return '<div class="provbar"><i style="width:' + w.toFixed(1) + '%"></i></div>';
}

function meterLineGold(label, valueText, pct){
  return '<div class="provmeter"><div class="provmeterhead"><span>' + esc(label)
    + '</span><b>' + esc(valueText) + '</b></div>' + meterGold(pct) + '</div>';
}

function valueLineGold(label, valueText){
  return '<div class="provmeter"><div class="provmeterhead"><span>' + esc(label)
    + '</span><b>' + esc(valueText) + '</b></div></div>';
}

// Geometric marks for the gold medallion on each card,
// drawn as inline SVG strokes (no external images). Keyed
// by provider id; an unknown id falls back to its initial.
const PROV_MARKS = {
  supabase: '<ellipse cx="12" cy="5.6" rx="7" ry="2.7"/><path d="M5 5.6v12.8c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7V5.6"/><path d="M5 12c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7"/>',
  firebase: '<path d="M12 3.2c2.4 3.9 5.8 6.7 5.8 10.3a5.8 5.8 0 1 1-11.6 0C6.2 9.9 9.6 7.1 12 3.2z"/>',
  ably: '<circle cx="12" cy="12" r="1.6"/><path d="M8.7 15.3a4.7 4.7 0 0 1 0-6.6"/><path d="M15.3 8.7a4.7 4.7 0 0 1 0 6.6"/><path d="M6.1 17.9a9.2 9.2 0 0 1 0-11.8"/><path d="M17.9 6.1a9.2 9.2 0 0 1 0 11.8"/>',
  axiom: '<path d="M12 3.8l8.6 4.7L12 13.2 3.4 8.5z"/><path d="M4.6 12.6l7.4 4 7.4-4"/><path d="M4.6 16.4l7.4 4 7.4-4"/>',
};

function medallion(p){
  const inner = PROV_MARKS[p.id]
    ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + PROV_MARKS[p.id] + '</svg>'
    : '<span class="provletter">' + esc((p.name || "?").charAt(0).toUpperCase()) + '</span>';
  return '<div class="provmedal" aria-hidden="true">' + inner + '</div>';
}

// The meter and value lines for one provider's usage (the
// caller guarantees usage is non-null): the owner's pattern,
// description on the left, strong value on the right in the
// form "X of Y (Z%)", a progress bar under each metered line.
function usageMeters(p, gold){
  const u = p.usage;
  const ml = gold ? meterLineGold : meterLine;
  const vl = gold ? valueLineGold : valueLine;
  const noteCls = gold ? "provnote" : "sub";
  let h = '';
  if(p.id === "supabase"){
    if(u.database_bytes != null){
      const bytes = Number(u.database_bytes);
      const pct = bytes / DB_CAP_BYTES * 100;
      h += ml("Database size, against the 500 MB database cap",
        fmtBytes(bytes) + " of 500 MB (" + pct.toFixed(1) + "%)", pct);
    }
    // The Supabase log figure is an event count from the
    // project's own log store, never bytes: the platform
    // billing meter is gigabytes and this figure is events,
    // so it renders as a plain value line with no bar and no
    // percentage. When the Edge could not read it the field
    // is null and the Edge's note stands in place of the line.
    if(u.log_events_month != null)
      h += vl("Log events this month (project log store)",
        num(u.log_events_month));
    else if("log_events_month" in u)
      h += '<p class="' + noteCls + '">' + esc(p.usage_note
        || "live log count unavailable; read the Supabase console")
        + '</p>';
  } else if(p.id === "ably"){
    if(u.messages_out != null){
      const pct = Number(u.messages_out) / ABLY_MSG_CAP * 100;
      h += ml("Delivered messages this month (" + esc(u.month || "current") + "), against the 6M cap",
        num(u.messages_out) + " of 6,000,000 (" + pct.toFixed(2) + "%)", pct);
    }
    if(u.bandwidth_out_bytes != null){
      const pct = Number(u.bandwidth_out_bytes) / ABLY_BW_CAP * 100;
      h += ml("Message bandwidth out this month, against the 28.6 GiB cap",
        fmtBytes(u.bandwidth_out_bytes) + " of 28.6 GiB (" + pct.toFixed(2) + "%)", pct);
    }
    if(u.messages_in != null)
      h += vl("Messages in this month", num(u.messages_in));
  } else if(p.id === "axiom"){
    // The Axiom API returns an event count for the month and
    // no honest byte total, so this is a plain value line:
    // no percentage and no bar, because there is no honest
    // ratio to draw.
    if(u.events_month != null)
      h += vl("Log events this month (" + esc(u.month || "current") + ")",
        num(u.events_month));
  }
  // Any usage field not given a meter above still renders as a
  // plain value line, so a future Edge field is never hidden.
  const metered = { month: 1, database_bytes: 1, log_events_month: 1, log_month: 1, messages_in: 1, messages_out: 1, bandwidth_out_bytes: 1, events_month: 1 };
  const extra = Object.keys(u).filter(k => !metered[k]);
  if(extra.length)
    h += extra.map(k => vl(k.replace(/_/g, " "), String(u[k]))).join("");
  if(!h)
    h = '<p class="' + noteCls + '">No usage figures returned.</p>';
  return h;
}

function usageBlock(p){
  if(!p.usage){
    return '<h3 class="provsect">Live usage</h3><p class="provnote">Console only. '
      + esc(p.usage_note || "No live usage source for this provider.") + '</p>';
  }
  return '<h3 class="provsect">Live usage</h3>' + usageMeters(p, true);
}

// The headline usage for one provider, shared with the
// Overview usage card: the same meter lines the Providers
// view renders, without the "Live usage" heading. A null
// usage renders the compact console only note.
export function headlineUsageHtml(p){
  if(!p.usage){
    return '<p class="sub">Console only. '
      + esc(p.usage_note || "No live usage source for this provider.") + '</p>';
  }
  return usageMeters(p);
}

function providerCard(p, idx){
  const facts = [
    { k: "Egress limit", v: p.egress_limit },
    { k: "Log ingestion limit", v: p.log_ingest_limit },
    { k: "Storage limit", v: p.storage_limit },
  ].map(r => ({ k: r.k, v: r.v == null ? "not a separate meter on this plan" : r.v }));
  const caps = (p.binding_caps || []).length
    ? '<div class="caprow">' + p.binding_caps.map(c => '<span class="pill grey">' + esc(c) + '</span>').join("") + '</div>'
    : '<p class="provnote">No binding caps reported.</p>';
  return '<div class="provcard" style="--pidx:' + idx + '">'
    + '<div class="provcardtop">' + medallion(p)
    + '<div class="provtitle"><h3 class="provname">' + esc(p.name) + '</h3>'
    + '<p class="provrole">' + esc(p.role || "") + '</p></div>'
    + '<span class="provbadge">' + esc(p.plan || "") + ' plan</span></div>'
    + '<div class="provlive"><i class="provdot"></i>Live</div>'
    + table([["Measure", r => esc(r.k)], ["Limit", r => esc(r.v)]], facts)
    + '<h3 class="provsect">Binding capacity caps</h3>' + caps
    + usageBlock(p)
    + '</div>';
}

const PROV_SUB = 'The four way split, with the meter that binds each platform. '
  + 'Supabase holds the database only; Firebase carries the live layer; '
  + 'Ably carries the realtime fan out; Axiom carries the logs. '
  + 'Limits are the free plan facts the platform reports; live usage '
  + 'shows only where a real source exists, and console only where none does. '
  + 'This view refreshes itself every 30 seconds while it is open.';

function provHead(updatedText){
  return '<div class="vhead provhead"><div class="provkick">Live provider meters</div>'
    + '<h2>Providers</h2><div class="vsub">' + PROV_SUB + '</div>'
    + '<p class="provupdated" data-prov-updated>' + esc(updatedText) + '</p></div>';
}

// Meter values from the previous paint, keyed by provider id
// and line label: a value that changes on a refresh tick
// earns a brief gold flash on its strong element.
let prevMeterValues = {};
let paintedOnce = false;

let lastProgramme = null;
let viewCtx = null;

// "Cards live" carries ONE definition on every surface
// (2.7.0 browser walk, 2026-12-04): the number of production
// roster agents whose published card is live (a card fact
// merged into the roster row, not revoked) and exactly the set
// the Agents view's Card column renders. The providers Edge
// figure counts every non revoked al_cards row including
// test agents, who are segregated out of the roster by
// design, so the two disagreed (Agents 4, Providers 6). This
// view therefore counts from the dashboard's own loaded
// roster; the Edge figure stands only until the roster data
// lands in this session.
function rosterCardsLive(){
  const d = viewCtx && viewCtx.store && viewCtx.store.data;
  if(!d || !Array.isArray(d.users)) return null;
  return d.users.filter(u => u.card && !u.card.revoked_at).length;
}

function programmeCard(pg){
  if(!pg) return "";
  const line = (label, v) => '<div class="provmeter"><div class="provmeterhead"><span>' + esc(label) + '</span><b>' + esc(String(v)) + '</b></div></div>';
  const rosterCount = rosterCardsLive();
  return '<div class="card provcard"><h3>Advancement Programme (2.7.0)</h3>'
    + line("Cards live", rosterCount !== null ? rosterCount : pg.card_publishes_live)
    + line("Webhook enrolments", pg.webhook_enrolments)
    + line("Webhook deliveries this month", pg.webhook_deliveries_month)
    + line("Webhook dead this month", pg.webhook_dead_month)
    + line("Active device keys", pg.active_devices)
    + line("Long poll population (estimate)", pg.long_poll_population_estimate)
    + '</div>';
}

function paint(root, providers, programme){
  if(programme !== undefined) lastProgramme = programme;
  lastUpdatedText = "Updated " + clockNow();
  const host = document.createElement("div");
  host.className = "provwrap" + (paintedOnce ? "" : " provfirst");
  host.innerHTML = provHead(lastUpdatedText)
    + '<div class="provgrid">' + providers.map((p, i) => providerCard(p, i)).join("") + '</div>'
    + programmeCard(lastProgramme);
  const next = {};
  host.querySelectorAll(".provcard").forEach((card, i) => {
    const p = providers[i];
    card.querySelectorAll(".provmeter").forEach(m => {
      const label = m.querySelector("span");
      const val = m.querySelector("b");
      if(!label || !val) return;
      const key = (p && p.id) + "|" + label.textContent;
      next[key] = val.textContent;
      if(prevMeterValues[key] && prevMeterValues[key] !== val.textContent)
        val.classList.add("provflash");
    });
  });
  prevMeterValues = next;
  paintedOnce = true;
  root.replaceChildren(host);
}

export async function render(root, ctx){
  stopRefresh();
  viewCtx = ctx;
  const gen = ++viewGen;
  // The frame paints with the click (Leg 5, 2026-12-03): the
  // header and card skeletons land immediately and the cards
  // fill in when the providers call answers, instead of the
  // whole view resting on a bare skeleton until the slowest
  // leg of the Edge replied (the owner's 12 second skeleton).
  const frame = document.createElement("div");
  frame.className = "provwrap";
  frame.innerHTML = provHead("Loading provider usage…")
    + '<div class="provgrid"><div class="skel skelcard provskel"></div><div class="skel skelcard provskel"></div>'
    + '<div class="skel skelcard provskel"></div><div class="skel skelcard provskel"></div></div>';
  root.replaceChildren(frame);
  let j;
  try{ j = await providersGet(); }
  catch(e){
    const host = document.createElement("div");
    host.className = "provwrap";
    host.innerHTML = '<div class="vhead provhead"><div class="provkick">Live provider meters</div><h2>Providers</h2></div>'
      + '<p class="state err">Could not load provider data: ' + esc(e.message || e) + '</p>'
      + '<p><button id="provretry" class="provretry" type="button">Retry</button></p>';
    root.replaceChildren(host);
    host.querySelector("#provretry").onclick = () => render(root, ctx);
    return;
  }
  const providers = (j && j.providers) || [];
  if(!providers.length) return empty(root, "No providers reported.");
  paint(root, providers, (j && j.programme) || null);
  // The roster may land after the providers call answered:
  // repaint once when it does, so the Cards live line
  // settles on the roster definition in this same paint
  // cycle instead of waiting for the 30 second tick.
  if(rosterCardsLive() === null && ctx && ctx.getData)
    ctx.getData().then(() => { if(gen === viewGen) paint(root, providers, (j && j.programme) || null); }).catch(() => {});
  stopUsageRefresh = startUsageRefresh(
    (ps, pg) => { if(gen === viewGen && ps.length) paint(root, ps, pg); },
    () => {
      if(gen !== viewGen) return;
      const w = root.querySelector(".provwrap");
      if(w) w.classList.add("provstale");
      const el = root.querySelector("[data-prov-updated]");
      if(el) el.textContent = lastUpdatedText
        + " · refresh failed at " + clockNow() + ", retrying";
    });
}
export function destroy(){
  viewGen++;
  stopRefresh();
  viewCtx = null;
  prevMeterValues = {};
  paintedOnce = false;
}
