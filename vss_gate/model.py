"""Load and validate a simulated VSS (vulnerability scanning) export.

Shape mirrors an OCI Vulnerability Scanning list trimmed to gate fields:
{"today": "YYYY-MM-DD", "targets": [...]}. Each target: name, state,
scan_recipe (null when none), schedule_days, last_scan (YYYY-MM-DD or null),
open_critical_cves (int).
"""
import json
from datetime import date


class ModelError(ValueError):
    pass


def _date(raw, what, allow_null=False):
    if raw is None and allow_null:
        return None
    if not isinstance(raw, str):
        raise ModelError("%s must be a YYYY-MM-DD string" % what)
    try:
        return date.fromisoformat(raw)
    except ValueError:
        raise ModelError("%s is not a valid YYYY-MM-DD date: %r" % (what, raw))


def _target(raw, idx):
    if not isinstance(raw, dict):
        raise ModelError("target %d is not an object" % idx)
    for field in ("name", "state", "schedule_days"):
        if field not in raw:
            raise ModelError("target %d missing field %r" % (idx, field))
    if raw["state"] not in ("ACTIVE", "DISABLED"):
        raise ModelError("target '%s' has unknown state %r"
                         % (raw.get("name", idx), raw["state"]))
    sched = raw["schedule_days"]
    if not isinstance(sched, int) or sched <= 0:
        raise ModelError("target '%s' needs schedule_days > 0"
                         % raw.get("name", idx))
    cves = raw.get("open_critical_cves", 0)
    if not isinstance(cves, int) or cves < 0:
        raise ModelError("target '%s' open_critical_cves must be >= 0"
                         % raw.get("name", idx))
    recipe = raw.get("scan_recipe")
    if recipe is not None and not isinstance(recipe, str):
        raise ModelError("target '%s' scan_recipe must be a string or null"
                         % raw.get("name", idx))
    return {
        "name": str(raw["name"]),
        "state": raw["state"],
        "scan_recipe": recipe,
        "schedule_days": sched,
        "last_scan": _date(raw.get("last_scan"),
                           "target '%s' last_scan" % raw.get("name", idx),
                           allow_null=True),
        "open_critical_cves": cves,
    }


def load(path):
    try:
        with open(path) as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        raise ModelError("missing file: %s" % path)
    except json.JSONDecodeError as exc:
        raise ModelError("bad JSON in %s: %s" % (path, exc))
    if not isinstance(doc, dict) or not isinstance(doc.get("targets"), list):
        raise ModelError("export needs a 'targets' list")
    today = _date(doc.get("today"), "'today'")
    return {"today": today,
            "alarm_on_critical": bool(doc.get("alarm_on_critical", False)),
            "targets": [_target(t, i) for i, t in enumerate(doc["targets"])]}
