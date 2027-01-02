// Every hook of the contract once, for the tests.
AM.plugin("breakwater", {
  emblem: { stroke: ["M12 2.5L15 9H9Z", "M10 9L8.6 17H15.4L14 9", "M2 20.5C4 18.6 6 18.6 8 20.5S12 22.4 14 20.5S18 18.6 20 20.5L22 21.4"], fill: ["M12 5.2a1.5 1.5 0 1 0 .01 0Z"] },
  sequence: [{ id: "chart", label: "Chart the harbour" }, { id: "sound", label: "Sound the walls" }, { id: "breach", label: "Breach" }, { id: "tide", label: "Wait for the tide" }, { id: "log", label: "Write the log" }],
  nodeChips: (agent, figures) => [{ label: "oars", value: figures.calls || 0, tone: figures.in_flight ? "accent" : "" }, agent.raw],
  nodeLine: (agent, figures) => ({ lead: agent.raw, text: figures.last_tool ? "with " + figures.last_tool.name : "no word yet", tone: agent.status === "failed" ? "error" : "" }),
  agentOrder: (a, b) => a.name.localeCompare(b.name),
  surfaceLabel: point => point.label.replace(/^\/harbour/, "~"),
  panels: () => [{ id: "tides", title: "tides", render: data => ({ rows: data.surface.points.map(p => ({ label: p.label, value: p.depth ? p.depth + " fathoms" : p.raw, tone: p.depth ? "error" : "muted" })) }) }],
});
