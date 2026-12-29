"""A made-up framework, for the tests only: a run is one folder with one file, voyage.json, in the framework's own words.
It has what Strix lacks: phases, and a depth it records itself."""
import json
import os

STATE = {"rowing": "running", "moored": "waiting", "ashore": "done", "sunk": "failed"}
WALL = {"holed": "vulnerable", "sound": "clean", "barred": "blocked"}
PHASE = {"past": "done", "now": "active"}


class Run(dict):
    folder = None           # kept off the dict, so it is never sent


def _voyage(run):
    try:
        with open(os.path.join(run.folder, "voyage.json"), encoding="utf-8") as f:
            return json.load(f)
    except (AttributeError, OSError, ValueError):
        return {}


def runs(root):
    out = []
    for name in sorted(os.listdir(root)) if os.path.isdir(root) else ():
        run = Run(id=name)
        run.folder = os.path.join(root, name)
        v = _voyage(run)
        if v:
            run.update(name=v["name"], target=v["shore"], status="running" if v["at_sea"] else "ended", started=v["left"], **({} if v["at_sea"] else {"ended": v["back"]}))
            out.append(run)
    return sorted(out, key=lambda r: r["started"], reverse=True)


def match(run, conversation):
    """The first message of every conversation begins with the boat's own id."""
    try:
        word = conversation["first_record"]["messages"][0]["parts"][0]["content"].split()[0]
    except (KeyError, IndexError, TypeError):
        return None
    return word if any(b["id"] == word for b in _voyage(run).get("boats", ())) else None


def tree(run):
    return {"agents": [{"id": b["id"], "parent": b.get("sent_by"), "name": b["name"], "status": STATE[b["state"]], "raw": b["state"], "task": b["orders"]}
                       for b in _voyage(run).get("boats", ())], "flags": []}


def findings(run):
    return [{"id": f"leak-{i}", "rule": k["kind"], "level": k["level"], "title": k["log"], "location": k["wall"], "agent": k["boat"]} for i, k in enumerate(_voyage(run).get("leaks", ()))]


def surface(run):
    walls = _voyage(run).get("walls", ())
    return {"points": [{"id": w["at"], "label": w["at"], "kind": w["side"], "state": WALL.get(w["state"], "untested"), "raw": w["state"], **({"depth": w["fathoms"]} if "fathoms" in w else {})} for w in walls],
            "links": [{"agent": b, "point": w["at"], "recorded": True, "time": w["when"]} for w in walls for b in w["boats"]]}


def sequence(run):
    legs = _voyage(run).get("legs", {})
    return {"steps": [{"id": k, "label": k, "state": PHASE.get(v, "todo")} for k, v in sorted(legs.items())], "current": next((k for k, v in legs.items() if v == "now"), None)}
