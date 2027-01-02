// What the target's access log says, for the parts of the Target view.  Pure: the model in, plain data out.
// Without a log the fields are absent and every answer here is empty.

// The server's rule for "discovered" (agent-monitor-access-log.md): a file with one of these endings is not.
const STATIC = new Set("css js map png jpg jpeg gif svg ico woff woff2 ttf".split(" "));
const isStatic = (path) => { const name = path.slice(path.lastIndexOf("/") + 1), dot = name.lastIndexOf("."); return dot >= 0 && STATIC.has(name.slice(dot + 1).toLowerCase()); };

export function answers(model) {
  const status = model.surface?.path_status;
  const byPath = new Map(Object.entries(status || {})), all = [...byPath];
  return { has: !!status, totals: (status && model.surface.run_requests) || null, byPath,
    discovered: all.filter(([p, a]) => a.ok > 0 && a.on_map === false && !isStatic(p)).map(([p]) => p),
    blocked: all.filter(([, a]) => a.login > 0 && !a.ok && !a.miss && !a.refused && !a.error).map(([p]) => p) };
}

export function callRequests(model, callId) {
  return (model.tool_lines || []).find(l => l.id === callId)?.requests || [];
}

const LIVE = 1500, AT_ONCE = 4, TOO_OLD = 30000, OVER = ["done", "failed", "stopped"];

// Which misses spark at `now` (ms).  `had` is what the last answer gave back (nothing at first); it is not changed.
// `at` is when the spark began (ms).  A request has no time of its own: its age is its tool line's.
export function sparks(model, now, had) {
  const before = new Map(Object.entries(had?.seen || {})), seen = new Map(), found = new Map();
  const over = new Set((model.agents || []).filter(a => OVER.includes(a.status)).map(a => a.id));
  for (const l of model.tool_lines || []) (l.requests || []).forEach((r, i) => {
    if (r.kind !== "miss") return;
    const id = l.id + ":" + i;
    let s = before.get(id);
    if (s === undefined) {
      // after the first look a line in flight is new, however long ago it started; an agent that is over has no line in flight
      const last = l.ended || (!had || over.has(l.agent) ? l.started || l.time : null);
      s = last && now - Date.parse(last) > TOO_OLD ? "done" : "wait";
    }
    seen.set(id, typeof s === "number" && s + LIVE <= now ? "done" : s);
    found.set(id, { id, agent: l.agent ?? l.conversation ?? null, path: r.path, status: r.status });
  });
  const queue = (had?.queue || []).filter(id => seen.get(id) === "wait");
  for (const [id, s] of seen) if (s === "wait" && !queue.includes(id)) queue.push(id);
  let free = AT_ONCE - [...seen.values()].filter(s => typeof s === "number").length;
  while (free-- > 0 && queue.length) seen.set(queue.shift(), now);
  const live = [...found.values()].filter(f => typeof seen.get(f.id) === "number").map(f => ({ ...f, at: seen.get(f.id) }));
  return { live, had: { seen: Object.fromEntries(seen), queue } };
}

export function missRate(agent) {
  return agent?.requests > 0 ? (agent.misses || 0) / agent.requests : null;
}
