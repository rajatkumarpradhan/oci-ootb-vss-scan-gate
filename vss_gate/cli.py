"""Command line: python -m vss_gate run-all VSS_JSON"""
import sys

from .model import ModelError, load
from .rules import audit

USAGE = "usage: python -m vss_gate run-all VSS_JSON"


def run_all(path, out=None):
    out = out or sys.stdout
    doc = load(path)
    findings = audit(doc)
    out.write("VSS scan gate - %d target(s), as of %s\n"
              % (len(doc["targets"]), doc["today"].isoformat()))
    for f in findings:
        out.write(f.line() + "\n")
    hard = sum(1 for f in findings if f.severity in ("CRITICAL", "HIGH"))
    if hard:
        out.write("RESULT: gate failed - %d CRITICAL/HIGH / %d total "
                  "finding(s) (exit code 2)\n" % (hard, len(findings)))
        return 2
    out.write("RESULT: vulnerability scanning compliant (exit code 0)\n")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2 or argv[0] != "run-all":
        print(USAGE, file=sys.stderr)
        return 3
    try:
        return run_all(argv[1])
    except ModelError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 3
