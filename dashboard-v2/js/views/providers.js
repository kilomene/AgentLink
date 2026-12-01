import { esc, fmtBytes, table, states, empty } from "../util.js";
import { providersGet } from "../data.js";

// Providers (2.6.2): the split, watched. One card per provider
// in the four way split (Supabase database only, Firebase live
// layer, Ably realtime fan out, Axiom logs), each showing the
// plan facts the agentlink-providers Edge reports: role, plan,
// egress limit, log ingestion limit, storage limit and the
// binding capacity caps. Live usage renders only where the
// Edge returns a real number (Supabase database size, Ably
// current month); a null usage renders the Edge's own console
// only note. No number is ever invented in this view.

const DB_CAP_BYTES = 500 * 1024 * 1024;          // Supabase Free database cap
const ABLY_MSG_CAP = 6000000;                    // Ably Free delivered messages per month
const ABLY_BW_CAP = Math.floor(28.6 * 1024 * 1024 * 1024); // Ably Free message bandwidth

function num(n){ return Number(n || 0).toLocaleString("en-US"); }

function meter(pct){
  const w = Math.max(0, Math.min(100, pct));
  return '<div class="progressbar"><i style="width:' + w.toFixed(1) + '%"></i></div>';
}

function meterLine(label, valueText, pct){
  return '<div class="meterline"><div class="meterhead"><span>' + esc(label)
    + '</span><b>' + esc(valueText) + '</b></div>' + meter(pct) + '</div>';
}

function usageBlock(p){
  const u = p.usage;
  if(!u){
    return '<h3>Live usage</h3><p class="sub">Console only. '
      + esc(p.usage_note || "No live usage source for this provider.") + '</p>';
  }
  let h = '<h3>Live usage</h3>';
  if(p.id === "supabase" && u.database_bytes != null){
    const bytes = Number(u.database_bytes);
    const pct = bytes / DB_CAP_BYTES * 100;
    h += meterLine("Database size, against the 500 MB database cap",
      fmtBytes(bytes) + " of 500 MB (" + pct.toFixed(1) + "%)", pct);
  } else if(p.id === "ably"){
    if(u.messages_out != null){
      const pct = Number(u.messages_out) / ABLY_MSG_CAP * 100;
      h += meterLine("Delivered messages this month (" + esc(u.month || "current") + "), against the 6M cap",
        num(u.messages_out) + " of 6,000,000 (" + pct.toFixed(2) + "%)", pct);
    }
    if(u.bandwidth_out_bytes != null){
      const pct = Number(u.bandwidth_out_bytes) / ABLY_BW_CAP * 100;
      h += meterLine("Message bandwidth out this month, against the 28.6 GiB cap",
        fmtBytes(u.bandwidth_out_bytes) + " of 28.6 GiB (" + pct.toFixed(2) + "%)", pct);
    }
    if(u.messages_in != null)
      h += '<p class="sub">Messages in this month: <b>' + num(u.messages_in) + '</b></p>';
  }
  // Any usage field not given a meter above still renders as a
  // plain value line, so a future Edge field is never hidden.
  const metered = { month: 1, database_bytes: 1, messages_in: 1, messages_out: 1, bandwidth_out_bytes: 1 };
  const extra = Object.keys(u).filter(k => !metered[k]);
  if(extra.length)
    h += extra.map(k => '<p class="sub">' + esc(k.replace(/_/g, " ")) + ': <b>' + esc(String(u[k])) + '</b></p>').join("");
  if(h === '<h3>Live usage</h3>')
    h += '<p class="sub">No usage figures returned.</p>';
  return h;
}

function providerCard(p){
  const facts = [
    { k: "Egress limit", v: p.egress_limit },
    { k: "Log ingestion limit", v: p.log_ingest_limit },
    { k: "Storage limit", v: p.storage_limit },
  ].map(r => ({ k: r.k, v: r.v == null ? "not a separate meter on this plan" : r.v }));
  const caps = (p.binding_caps || []).length
    ? '<div class="caprow">' + p.binding_caps.map(c => '<span class="pill grey">' + esc(c) + '</span>').join("") + '</div>'
    : '<p class="sub">No binding caps reported.</p>';
  return '<div class="card"><h3>' + esc(p.name)
    + ' <span class="pill verified">' + esc(p.plan || "") + ' plan</span></h3>'
    + '<p class="sub">' + esc(p.role || "") + '</p>'
    + table([["Measure", r => esc(r.k)], ["Limit", r => esc(r.v)]], facts)
    + '<h3>Binding capacity caps</h3>' + caps
    + usageBlock(p)
    + '</div>';
}

export async function render(root, ctx){
  states(root);
  let j;
  try{ j = await providersGet(); }
  catch(e){
    const host = document.createElement("div");
    host.innerHTML = '<div class="vhead"><h2>Providers</h2></div>'
      + '<p class="state err">Could not load provider data: ' + esc(e.message || e) + '</p>'
      + '<p><button id="provretry" type="button">Retry</button></p>';
    root.replaceChildren(host);
    host.querySelector("#provretry").onclick = () => render(root, ctx);
    return;
  }
  const providers = (j && j.providers) || [];
  if(!providers.length) return empty(root, "No providers reported.");
  const host = document.createElement("div");
  host.innerHTML = '<div class="vhead"><h2>Providers</h2><div class="vsub">'
    + 'The four way split, with the meter that binds each platform. '
    + 'Supabase holds the database only; Firebase carries the live layer; '
    + 'Ably carries the realtime fan out; Axiom carries the logs. '
    + 'Limits are the free plan facts the platform reports; live usage '
    + 'shows only where a real source exists, and console only where none does.'
    + '</div></div>'
    + '<div class="provgrid">' + providers.map(providerCard).join("") + '</div>';
  root.replaceChildren(host);
}
export function destroy(){}
