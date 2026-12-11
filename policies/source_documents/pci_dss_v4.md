# PCI DSS v4.0 - Requirements Summary (Educational)

Source: PCI Security Standards Council. Official documents are available free
after registration at https://www.pcisecuritystandards.org/standards/pci-dss/
Version summarized: v4.0 (March 2022). This is an educational summary, not the
full copyrighted standard text.

## Purpose
PCI DSS applies to entities that store, process or transmit cardholder data
(CHD) - directly relevant to banking environments with payment gateways.

## Selected requirements (summarized)
- Req 1: Install and maintain network security controls (firewalls, routers);
  deny-all / explicit allow; review rules at least every six months.
- Req 2: Secure configurations; change default credentials.
- Req 3: Protect stored account data; render CHD unreadable anywhere stored
  (encryption, truncation, hashing).
- Req 4: Protect CHD with strong cryptography during transmission over open,
  public networks.
- Req 5/6: Malware protection; develop and maintain secure systems and software
  (patching).
- Req 7: Restrict access by business need-to-know (least privilege).
- Req 8: Identify users and authenticate; lock out repeated failed access
  attempts (max 10), enforce MFA for access into the cardholder data
  environment.
- Req 9: Restrict physical access to CHD.
- Req 10: Log and monitor all access; retain audit logs at least 12 months;
  use file-integrity and change-detection tools.
- Req 11: Test security of systems and networks regularly (scans, pen tests);
  detect unauthorized wireless access points; deploy intrusion-detection /
  intrusion-prevention (IDS/IPS) techniques at the perimeter and critical
  points of the CDE.
- Req 12: Support security with organizational policies and programs;
  maintain an incident response plan (12.10): notify in case of cardholder
  data compromise, including payment brands.

## Applicability to response actions
- Blocking attacker IPs and quarantining compromised CDE hosts is consistent
  with Req 1 network security controls and Req 12.10 incident response.
- Disabling accounts showing anomalous authentication is consistent with
  Req 8 lockout and least-privilege (Req 7).
- Any action that risks downtime of payment processing should consider
  business continuity obligations and be escalated to accountable management.
