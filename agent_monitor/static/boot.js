// Starts the page again when one of its scripts was lost or never answered (the loopback drops a reply now and then).
// A separate file, as the policy allows no script inside the page.  After three starts the page's own text says to reload.
// app.js ends the count once the page is up, so that a reload by the user begins at one again.
const KEY = "am.starts", WAIT = 9000, MOST = 3;
let n = 1, going = false;
try { n = Math.max(1, Number(sessionStorage.getItem(KEY)) || 1); } catch (e) { n = MOST; }
const up = () => document.documentElement.dataset.started === "1";
const keep = (v) => { try { v ? sessionStorage.setItem(KEY, v) : sessionStorage.removeItem(KEY); return true; } catch (e) { return false; } };
function again() {
  if (going) return;
  if (up() || n >= MOST) { keep(0); return; }
  going = keep(n + 1);
  if (going) location.reload();
}
const soon = () => setTimeout(again, 400);
addEventListener("error", (e) => { if (e.target && e.target.tagName === "SCRIPT") soon(); }, true);
// a script of the page itself that failed before this file was there has left its trace; a view or a plugin's file has its own retry
if (performance.getEntriesByType("resource").some((e) => /\/static\/\w+\.js(\?|$)/.test(e.name) && (e.responseStatus < 200 || e.responseStatus >= 400))) soon();
setTimeout(() => { if (up()) keep(0); else again(); }, WAIT);
