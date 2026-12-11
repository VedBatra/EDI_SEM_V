# SentinelBank Internal SOC Playbook (Fictional, Project-Authored)

This document is authored for this project as a synthetic internal standard
of the fictional SentinelBank. It is not a real bank policy.

## Response action classes
- BLOCK_IP: perimeter block of an attacking source IP. Pre-approved for
  external attacker IPs with anomaly evidence. Requires SOC lead approval
  when the IP belongs to a partner or customer range.
- DISABLE_ACCOUNT: temporary disable of an account implicated in an incident.
  Pre-approved for accounts with confirmed compromise evidence; requires
  HR/line-manager approval otherwise.
- ISOLATE_HOST: network quarantine of a compromised host. Requires SOC lead
  approval for CRITICAL business assets (payment gateway, core database,
  internet banking) due to customer impact.
- RATE_LIMIT: traffic rate limiting. Pre-approved for DoS containment.
- RESET_CREDENTIALS: force password reset + revoke sessions. Pre-approved
  with evidence.
- PRESERVE_EVIDENCE: forensic snapshot. Always allowed; no approval needed.
- ESCALATE: page the SOC lead. Always allowed; no approval needed.

## Severity handling
- CRITICAL incidents: SOC lead must be notified within 15 minutes (simulated
  clock); response actions on CRITICAL assets need recorded approval.
- HIGH: containment within 1 hour.
- MEDIUM/LOW: next business day.

## Audit
Every action, decision and approval must be recorded in the audit log with
actor, timestamp, outcome.
