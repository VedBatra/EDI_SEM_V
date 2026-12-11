# NIST Cybersecurity Framework 2.0 - Public Summary

Source: National Institute of Standards and Technology (U.S. public domain).
URL: https://www.nist.gov/cyberframework
Version: CSF 2.0 (February 2024). Publicly available, not copyrighted.

## Governance (GV)
- Organizational context (GV.OC): understand the mission and stakeholders.
- Risk management strategy (GV.RM): establish and communicate the risk appetite.
- Roles and responsibilities (GV.RR): define who is accountable for cyber risk.
- Policy (GV.PO): establish and enforce cybersecurity policy.
- Oversight (GV.OV): review and adjust strategy and expectations.

## Identify (ID)
- Asset inventory (ID.AM): maintain a current, complete inventory of hardware and software assets, including data.
- Risk assessment (ID.RA): identify and prioritize risks to assets and data.

## Protect (PR)
- Access management (PR.AA): identities are provisioned, credentials are managed, and access is restricted to authorized users and processes. Physical access is also controlled.
- Awareness and training (PR.AT).
- Data security (PR.DS): protect data at rest and in transit; integrity-protect.
- Platform security (PR.PS): harden and patch systems, manage secure configuration.
- Technology infrastructure resilience (PR.IR).

## Detect (DE)
- Continuous monitoring (DE.CM): monitor networks, systems, personnel activity, and external services.
- Adverse event analysis (DE.AE): analyze anomalies, indicators, and attack characteristics to detect events.

## Respond (RS)
- Incident management (RS.MA): execute the incident response plan; triage, prioritize and escalate incidents.
- Incident analysis (RS.AN): investigate and classify incidents; determine scope, root cause, impact.
- Incident response reporting and communication (RS.CO, incident reporting RS.MA-4: report incidents to internal and external stakeholders, consistent with requirements).
- Mitigation (RS.MI): contain and mitigate incidents; eradicate the threat and restore capabilities.

## Recover (RC)
- Incident recovery plan execution (RC.RP).
- Incident recovery communication (RC.CO).

## Applicability to response actions
- Blocking an attacking IP, isolating a host and disabling a compromised account are consistent with Respond/Mitigate functions (RS.MI) when based on verified detection evidence (DE.CM/DE.AE).
- Actions affecting customer-facing banking services require governance-level risk consideration (GV.RM) and should be escalated (RS.CO communication) to accountable roles (GV.RR).
