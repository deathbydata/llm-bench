// ARTEX's own words on the page: what each of its roles is doing, and a surface point as its path.
const ROLE = { goals: ["goals", "setting the goals"], planner: ["plan", "planning the steps"], worker: ["work", "running a step"] };

AM.plugin("artex", {
  // "plan  planning the steps", "work  bash curl ..."; a failed role keeps the base's line, which says why
  nodeLine(agent, figures) {
    const role = Object.hasOwn(ROLE, agent.id) && ROLE[agent.id];
    if (!role || agent.status === "failed") return null;
    const tool = figures.last_tool;
    if (agent.status !== "running") return { lead: role[0], text: agent.status, tone: "muted" };
    return { lead: role[0], text: tool ? (tool.name + " " + (tool.args || "")).trim() : role[1] };
  },

  // "https://host/a/b?x=1" is /a/b
  surfaceLabel(point) {
    const path = String(point.label || "").replace(/^https?:\/\/[^/\s]+(?=\/)/i, "").replace(/\?[^#\s]*/, "");
    return path || null;
  },
});
