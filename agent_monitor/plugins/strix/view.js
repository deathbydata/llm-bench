// Strix's own words on the page: its owl, its tools' main argument, its surfaces without method and query.
const MAIN = { terminal_execute: "command", python_action: "code", browser_action: "action", agent_finish: "summary", finish_scan: "summary", create_agent: "name", think: "thought", web_search: "query" };

AM.plugin("strix", {
  emblem: {
    stroke: [
      "M2 3.6C6 4.4 9.6 6 12 9.2C14.4 6 18 4.4 22 3.6",
      "M3.4 12a4.1 4.1 0 1 0 8.2 0a4.1 4.1 0 1 0 -8.2 0",
      "M12.4 12a4.1 4.1 0 1 0 8.2 0a4.1 4.1 0 1 0 -8.2 0",
      "M4.6 17.6C6.4 20.6 9 22 12 22C15 22 17.6 20.6 19.4 17.6",
    ],
    fill: ["M6 12a1.5 1.5 0 1 0 3 0a1.5 1.5 0 1 0 -3 0", "M15 12a1.5 1.5 0 1 0 3 0a1.5 1.5 0 1 0 -3 0", "M12 14.4L10.7 16.4L12 19L13.3 16.4Z"],
  },

  // "terminal_execute curl -s ...", not "terminal_execute command: curl -s ..."
  nodeLine(agent, figures) {
    const tool = figures.last_tool;
    if (!tool) return null;
    const key = MAIN[tool.name], args = tool.args || "";
    let text = key && args.startsWith(key + ": ") ? args.slice(key.length + 2) : args;
    if (tool.name === "browser_action") text = text.replace(/, url: /, " ");
    return { lead: tool.name, text };
  },

  // "GET /shop/items?id=4" is /shop/items
  surfaceLabel(point) {
    const path = String(point.label || "").replace(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/i, "").replace(/^https?:\/\/[^/\s]+(?=\/)/i, "");
    return path.replace(/\?[^#\s]*/, "") || null;
  },
});
