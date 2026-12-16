# Research and design decisions

| Reference | Evaluated scope | Design implication |
|---|---|---|
| DefectDojo, BSD 3-Clause | Vulnerability ingestion, deduplication, prioritization and remediation tracking | Scope Sentinel to one laboratory application and join tests, request IDs, incident review and commits around a verified control. [Repository](https://github.com/DefectDojo/django-DefectDojo) |
| OWASP Security Shepherd, GPL-3.0 | Web and mobile security training platform | Structure the Sentinel study material around role-scoped workflows and defensively verified controls. [Repository](https://github.com/OWASP/SecurityShepherd) |
| Wazuh | JSON decoding and centralized rule processing | Export JSON Lines suitable for future ingestion evaluation. The lab runs its own local detector. [Documentation](https://documentation.wazuh.com/current/user-manual/data-analysis/decoders.html) |
| Schneier and Kelsey, USENIX Security 1998 | Protection of audit logs on untrusted machines | Use SHA-256 for file comparison and document the custody assumptions for stronger integrity. [Paper](https://www.schneier.com/academic/archives/1998/01/cryptographic_suppor.html) |
| Pallets discussion and documentation | SameSite cookie behavior and defensive browser headers | Set Strict for the local application and verify cookie flags in the authentication flow. [Discussion](https://github.com/pallets/flask/issues/3469) · [Flask guide](https://flask.palletsprojects.com/en/stable/web-security/) |

The project code and templates were written for this deliverable. No code, layouts or exercise assets were imported from the comparison projects. The published feature comparison supports a project-level differentiator, the compact proof chain for the lab application.

- [OWASP WSTG](https://wstg.owasp.org/) for authentication, access control, sessions and request integrity.
- [OWASP ASVS](https://asvs.owasp.org/) for selected application control families.
- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) for test planning, examination, reporting and remediation.
- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) for detection and response context.
- [MITRE CWE-778](https://cwe.mitre.org/data/definitions/778.html), [CWE-352](https://cwe.mitre.org/data/definitions/352.html) and [CWE-862](https://cwe.mitre.org/data/definitions/862.html) for control context. The actual finding concerns detection coverage for an already logged event. CWE-352 and CWE-862 are risks addressed by tested controls.
- [FIRST CVSS](https://www.first.org/cvss/) for severity background. Internal detection findings use qualitative risk.
- [MITRE ATT&CK](https://attack.mitre.org/) for threat context. No technique coverage is asserted for the lab's control events.
