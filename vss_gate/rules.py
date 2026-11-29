"""VSG rules over a simulated VSS export."""

CRITICAL_SLA_DAYS = 7
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


class Finding:
    def __init__(self, rule, severity, message):
        self.rule = rule
        self.severity = severity
        self.message = message

    def line(self):
        return "[%-8s] %s %s" % (self.severity, self.rule, self.message)


def audit(doc):
    today = doc["today"]
    findings = []
    active = [t for t in doc["targets"] if t["state"] == "ACTIVE"]

    for t in active:
        name = t["name"]
        if t["scan_recipe"] is None:
            findings.append(Finding("VSG001", "CRITICAL",
                "active target '%s' has no scan recipe; it is never "
                "scanned for vulnerabilities" % name))
            continue
        if t["last_scan"] is None:
            findings.append(Finding("VSG002", "HIGH",
                "target '%s' has a recipe but has never been scanned"
                % name))
        else:
            age = (today - t["last_scan"]).days
            if age > t["schedule_days"]:
                findings.append(Finding("VSG002", "HIGH",
                    "target '%s' last scanned %d day(s) ago; schedule is "
                    "every %d day(s), so the scan is overdue"
                    % (name, age, t["schedule_days"])))
        if t["open_critical_cves"] > 0:
            findings.append(Finding("VSG003", "HIGH",
                "target '%s' reports %d open CRITICAL CVE(s); SLA is %d "
                "day(s) to remediate after scan"
                % (name, t["open_critical_cves"], CRITICAL_SLA_DAYS)))

    if any(t["open_critical_cves"] > 0 for t in active) \
            and not doc["alarm_on_critical"]:
        findings.append(Finding("VSG004", "MEDIUM",
            "critical CVEs are open but no alarm fires on critical scan "
            "results; findings wait for someone to read a report"))

    order = lambda f: SEV_ORDER.get(f.severity, 9)
    return sorted(findings, key=order)
