# oci-ootb-vss-scan-gate

**Category: OOTB (built-in OCI services) project.** This is the built-in half
of the daily pair: it is wired from named OCI services rather than being a
novel standalone idea.

## Built-in OCI services wired

- **OCI Vulnerability Scanning Service (VSS)** - host scan recipes, targets
  and their scan results.
- **OCI Monitoring** - an alarm on critical scan-result counts.
- **OCI Notifications** - the topic the alarm publishes to.

## Custom code vs native configuration

- **Custom code** (`vss_gate/`): the compliance gate - loads a VSS export
  and applies the VSG rules below. Pure Python, no OCI SDK.
- **Native configuration** (`terraform/main.tf`): the service wiring - scan
  recipe, scan target, Monitoring alarm, Notifications topic via the Oracle
  Terraform provider. **Template only: NOT plan/apply validated, no live
  resources were created.**

## What the gate checks

- **VSG001 (CRITICAL)** - active target with no scan recipe: never scanned.
- **VSG002 (HIGH)** - scan overdue vs its schedule, or never scanned at all.
- **VSG003 (HIGH)** - open CRITICAL CVEs (7-day remediation SLA stated).
- **VSG004 (MEDIUM)** - critical CVEs open but no alarm on critical results.

DISABLED targets are skipped. A scan exactly `schedule_days` old is on time.

## Honest limits

- Inputs are **simulated exports** mirroring the VSS list shape, cut to the
  fields the gate reads. Nothing calls a live tenancy; CVE counts come from
  the export, not from parsing real scan reports.
- `terraform/main.tf` is a configuration sketch, not validated
  infrastructure.

## Layout

```
vss_gate/    model.py (loading/validation) rules.py (VSG001-004) cli.py
examples/    vss_messy.json (gate fails) / vss_clean.json (passes)
tests/       22 unit tests (model, rules, cli)
terraform/   main.tf - TEMPLATE ONLY
```

## Run

```
python -m vss_gate run-all examples/vss_messy.json
# 6 findings, exit 2
python -m vss_gate run-all examples/vss_clean.json
# clean, exit 0
```

Exit codes: 0 = compliant; 2 = CRITICAL/HIGH finding; 3 = usage/input error.

## Test

```
python -m unittest discover -s tests
# Ran 22 tests - OK
```

CI runs the same commands on Python 3.10-3.12 and replays both demo gates.
