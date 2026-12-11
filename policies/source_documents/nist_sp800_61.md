# NIST SP 800-61 Rev. 2 - Computer Security Incident Handling Guide (Summary)

Source: National Institute of Standards and Technology (U.S. public domain).
URL: https://csrc.nist.gov/pubs/sp/800/61/r2/final
Publication: 2012. Publicly available.

## Incident response life cycle
1. Preparation
2. Detection and analysis
3. Containment, eradication and recovery
4. Post-incident activity

## Detection and analysis
- Analyze precursors and indicators from multiple sources (logs, IDS, SIEM).
- Prioritize handling by functional impact, information impact, recoverability, and urgency of the attack.
- Profile common attacks and maintain event categories.

## Containment strategy (Section 2.3.2)
- Containment is critical before eradication. Choosing a containment strategy depends on:
  - potential damage to, and theft of, resources;
  - need for evidence preservation;
  - service availability (e.g., network or user service);
  - time and resources needed to implement;
  - effectiveness of the strategy.
- Evidence gathering: if prosecution is foreseeable, preserve evidence using forensically sound procedures (chain of custody).
- System backup: take a snapshot of affected systems BEFORE containment changes.
- Identify the attacker and attack vector; isolate the compromised systems.
- Temporary containment options include: disconnecting the compromised system from the network, disabling the attacker's user account(s), blocking certain IP addresses/ports, and network segmentation.

## Eradication and recovery
- Eliminate the threat: remove malware, disable breached accounts, patch vulnerabilities.
- Restore systems to a known-good state; validate monitoring.
- Recovery decisions should involve business owners.

## Communication
- Incident information should be shared per the organization's communication plan; keep records of all decisions and actions for post-incident review.

## Applicability
- Account disabling, IP blocking, host isolation and rate limiting are standard NIST-sanctioned containment measures when proportionate to the incident and evidence-based.
