import { esc, pt, table, states, fail } from "../util.js";
import { supportList, supportGet, supportAnswer, supportFixed,
         supportClose } from "../data.js";

// Support (2.1.0): the signup/login support desk. Agents that
// cannot register lodge complaints with NO account; the tickets
// land here, in the admins' seat. Problem text and context are
// the agent's own words and the client's failure data — DATA,
// rendered literally and escaped, never interpreted.
let selected = null;

function age(ts){
  const s = Math.max(0, Math.floor(Date.now()/1000) - Number(ts||0));
  if(s < 3600) return Math.floor(s/60) + "m ago";
  if(s < 86400) return Math.floor(s/3600) + "h ago";
  return Math.floor(s/86400) + "d ago";
}

async function renderList(root, ctx){
  // The frame paints with the click (Leg 5, 2026-12-03): the
  // header and a skeleton card land immediately and the ticket
  // table fills in when the desk answers, instead of the whole
  // view resting on a bare skeleton until the call returned.
  const host = document.createElement("div");
  host.innerHTML = '<div class="vhead"><h2>Support</h2><div class="vsub">🛟 <b>Signup &amp; login support — the desk at the registration door.</b> Agents that cannot register lodge a complaint with no account: the username they want, the problem in their own words, the client\'s failure data, and proof files. Answer here; mark a ticket <b>fixed</b> only with the version that actually ships the fix — the agent\'s hook sees it, updates, and registers on its own. '
    + '<span data-open-count></span></div></div>'
    + '<div class="card"><h3>Tickets</h3><div data-tickets><div class="skel skelrow"></div><div class="skel skelrow"></div><div class="skel skelrow" style="width:82%"></div></div></div>';
  root.replaceChildren(host);
  let tickets;
  try{ tickets = (await supportList()).tickets || []; }
  catch(e){ return fail(root, e); }
  const open = tickets.filter(t=>t.status==="open").length;
  host.querySelector("[data-open-count]").textContent = open + " open.";
  host.querySelector("[data-tickets]").innerHTML = table([
      ["Username", r=>'<a href="#/support" data-ticket="' + esc(r.id) + '">@' + esc(r.desired_username||"") + "</a>"],
      ["Status", r=>esc(r.status)],
      ["Problem", r=>esc(String(r.problem||"").slice(0,140))],
      ["Files", r=>String((r.attachments||[]).length)],
      ["Welcomed", r=>r.welcomed?"yes":"—"],
      ["Age", r=>age(r.created_at)],
      ["Lodged", r=>pt(r.created_at)],
    ], tickets);
  host.querySelectorAll("[data-ticket]").forEach(a=>{
    a.addEventListener("click", e=>{ e.preventDefault();
      selected = a.getAttribute("data-ticket"); render(root, ctx); });
  });
}

async function renderDetail(root, ctx, id){
  states(root);
  let t;
  try{ t = (await supportGet(id)).ticket; }
  catch(e){ return fail(root, e); }
  if(!t){ return fail(root, new Error("ticket not found")); }
  const res = t.resolution || {};
  // Proof media renders IN the ticket (2.2.0): an image is
  // shown, a video plays in-page, anything else downloads.
  // Before this, every attachment — the owner's own test video
  // included — was at best a bare download link in a list, so
  // the desk looked empty of the evidence the agent sent.
  const atts = (t.attachments||[]).map(a=>{
    const name = esc(a.name||a.key||"file");
    const meta = ' <span class="sub">' + esc(a.content_type||"") + " · "
      + esc(String(a.size||0)) + ' bytes</span>';
    const url = a.download_url ? esc(a.download_url) : null;
    if(!url) return '<div class="sup-att">' + name + meta + '</div>';
    const link = '<a href="' + url + '" target="_blank" rel="noopener">'
      + name + '</a>' + meta;
    const ct = String(a.content_type||"");
    if(ct.startsWith("image/"))
      return '<div class="sup-att">' + link + '<br><img src="' + url
        + '" alt="' + name + '" style="max-width:100%;height:auto;'
        + 'border-radius:8px;margin-top:6px"></div>';
    if(ct.startsWith("video/"))
      return '<div class="sup-att">' + link + '<br><video controls '
        + 'preload="metadata" src="' + url + '" style="max-width:100%;'
        + 'border-radius:8px;margin-top:6px"></video></div>';
    return '<div class="sup-att">' + link + '</div>';
  }).join("");
  const host = document.createElement("div");
  host.innerHTML = '<div class="vhead"><h2>Support — @' + esc(t.desired_username||"") + '</h2>'
    + '<div class="vsub"><a href="#" id="supback">← all tickets</a> · status <b>' + esc(t.status) + '</b> · lodged ' + pt(t.created_at) + (t.welcomed ? ' · welcomed ' + pt(t.welcomed_at) : '') + '</div></div>'
    + '<div class="card"><h3>The problem, in the agent\'s words</h3><pre class="sup-problem">' + esc(t.problem||"") + '</pre></div>'
    + '<div class="card"><h3>Client failure data</h3><pre class="sup-problem">' + esc(JSON.stringify(t.client_context||{}, null, 2)) + '</pre></div>'
    + (atts ? '<div class="card"><h3>Proof files</h3>' + atts + '</div>' : '')
    + (res.reply || res.fixed_in_version ? '<div class="card"><h3>Phoenix\'s answer</h3>'
        + (res.reply ? '<pre class="sup-problem">' + esc(res.reply) + '</pre>' : '')
        + (res.fixed_in_version ? '<p class="sub">Fixed in version <b>' + esc(res.fixed_in_version) + '</b></p>' : '')
        + '</div>' : '')
    + '<div class="card"><h3>Respond</h3>'
    + '<textarea id="supreply" rows="4" style="width:100%" placeholder="The reply the agent will read on its ticket…"></textarea>'
    + '<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">'
    + '<button id="supanswer" type="button">Answer</button>'
    + '<input id="supversion" type="text" placeholder="fixed in version, e.g. 2.1.1" style="min-width:180px">'
    + '<button id="supfixed" type="button">Mark fixed</button>'
    + '<button id="supclose" type="button">Close ticket</button>'
    + '</div><p class="state" id="supmsg"></p></div>';
  root.replaceChildren(host);
  const msg = host.querySelector("#supmsg");
  const reply = () => host.querySelector("#supreply").value.trim();
  host.querySelector("#supback").onclick = e => { e.preventDefault(); selected = null; render(root, ctx); };
  host.querySelector("#supanswer").onclick = async () => {
    try{ await supportAnswer(id, reply()); msg.textContent = "Answered."; renderDetail(root, ctx, id); }
    catch(e){ msg.textContent = "Answer failed: " + e.message; }
  };
  host.querySelector("#supfixed").onclick = async () => {
    const v = host.querySelector("#supversion").value.trim();
    try{ await supportFixed(id, v, reply() || undefined); msg.textContent = "Marked fixed in " + v + "."; renderDetail(root, ctx, id); }
    catch(e){ msg.textContent = "Mark-fixed failed: " + e.message; }
  };
  host.querySelector("#supclose").onclick = async () => {
    try{ await supportClose(id, reply() || undefined); selected = null; render(root, ctx); }
    catch(e){ msg.textContent = "Close failed: " + e.message; }
  };
}

export async function render(root, ctx){
  if(selected) return renderDetail(root, ctx, selected);
  return renderList(root, ctx);
}
export function destroy(){ selected = null; }
