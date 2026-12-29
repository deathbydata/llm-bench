// Starts the page again when one of its scripts was lost or never answered (the loopback drops a reply now and then).
// A separate file, as the policy allows no script inside the page.  After three starts the page's own text says to reload.
const KEY = "am.starts", WAIT = 9000, MOST = 3;
let n = 1;
try { n = Number(sessionStorage.getItem(KEY) || 1); } catch (e) { n = MOST; }
const up = () => document.documentElement.dataset.started === "1";
const keep = (v) => { try { v ? sessionStorage.setItem(KEY, v) : sessionStorage.removeItem(KEY); return true; } catch (e) { return false; } };
function again() {
  if (up() || n >= MOST || !keep(n + 1)) return keep(0);
  location.reload();
}
addEventListener("error", (e) => { if (e.target && e.target.tagName === "SCRIPT") setTimeout(again, 400); }, true);
setTimeout(() => { if (up()) keep(0); else again(); }, WAIT);
