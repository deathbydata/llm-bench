// Starts the page again when one of its scripts was lost or never answered (the loopback drops a reply now and then).
// A separate file, as the policy allows no script inside the page.  After three starts the page's own text says to reload.
const KEY = "am.starts", WAIT = 9000, MOST = 3;
let n = 1, going = false;
try { n = Number(sessionStorage.getItem(KEY) || 1); } catch (e) { n = MOST; }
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
// a script that failed before this file was there has left its trace
if (performance.getEntriesByType("resource").some((e) => /\.js(\?|$)/.test(e.name) && (e.responseStatus < 200 || e.responseStatus >= 400))) soon();
// started: the count is over at once, so that a reload by the user begins at one again
new MutationObserver(() => { if (up()) keep(0); }).observe(document.documentElement, { attributes: true, attributeFilter: ["data-started"] });
setTimeout(() => { if (up()) keep(0); else again(); }, WAIT);
