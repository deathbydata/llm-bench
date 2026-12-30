// ARTEX's own words on the page: what each of its roles is doing, and a surface point as its path.
const ROLE = { goals: ["goals", "setting the goals"], planner: ["plan", "planning the steps"], worker: ["work", "running a step"] };

AM.plugin("artex", {
  emblem: {
    stroke: ["M12 2L20.7 7V17L12 22L3.3 17V7Z", "M8.2 16.2L12 7.6L15.8 16.2", "M9.7 13H14.3"],
    fill: ["M10.7 7.6a1.3 1.3 0 1 0 2.6 0a1.3 1.3 0 1 0 -2.6 0"],
  },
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
