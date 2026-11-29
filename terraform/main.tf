# TEMPLATE ONLY - NOT plan/apply validated. No live OCI resources were created.
# Shows the built-in OCI services this gate checks configurations of:
# OCI Vulnerability Scanning (recipe + target) with an OCI Monitoring alarm
# publishing critical findings to an OCI Notifications topic.

variable "compartment_ocid" { type = string }

resource "oci_vulnerability_scanning_host_scan_recipe" "weekly_agent" {
  compartment_id = var.compartment_ocid
  display_name   = "weekly-agent"
  port_settings {
    scan_level = "STANDARD"
  }
  agent_settings {
    scan_level = "STANDARD"
  }
  schedule {
    type = "WEEKLY"
  }
}

resource "oci_vulnerability_scanning_host_scan_target" "prod_fleet" {
  compartment_id        = var.compartment_ocid
  host_scan_recipe_id   = oci_vulnerability_scanning_host_scan_recipe.weekly_agent.id
  display_name          = "prod-web-fleet"
  target_compartment_id = var.compartment_ocid
}

resource "oci_ons_notification_topic" "vss_critical" {
  compartment_id = var.compartment_ocid
  name           = "vss-critical-findings"
}

resource "oci_monitoring_alarm" "critical_cve_open" {
  compartment_id        = var.compartment_ocid
  display_name          = "critical-cve-open"
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_vulnerability_scanning"
  query                 = "HostScanResultCriticalCount[1m].max() > 0"
  severity              = "CRITICAL"
  destinations          = [oci_ons_notification_topic.vss_critical.id]
}
