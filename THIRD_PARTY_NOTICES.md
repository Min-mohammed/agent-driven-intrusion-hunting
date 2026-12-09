# Third-Party Notices and Attributions

This workbook incorporates detection ideas, hunting patterns, schemas, and publicly reported TLP:CLEAR indicators from the following open-source repositories, community researchers, and public threat intelligence publications (August–November 2026). All credit for upstream research and rules belongs to their respective authors.

---

## 1. ThreatDefence — `agentic-attack-detections`

- **Repository:** https://github.com/ThreatDefence/agentic-attack-detections
- **License:** MIT License
- **Attribution:** Detection concepts across agentic offensive frameworks and public indicator sets (`iocs/indicators.csv`, synced through v2.12.0, December 1, 2026) informed versions 6.2 and 6.3.

```text
MIT License

Copyright (c) 2026 ThreatDefence Pty Ltd and contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. MalwareMustDie (`@unixfreaxjp`) — `MMD-072-2026` ARTEX Detection Signature Pack & Playbook

- **Source:** https://blog.malwaremustdie.org/ (MMD-072-2026, November 2026, TLP:CLEAR)
- **License:** Detection Rule License (DRL) 1.1
- **Attribution:** Behavioral detection patterns (B1–B9, including GCP Cloud Audit and supply-chain startup-hook heuristics), Sigma/KQL hunting ideas, indicator tiering guidance, and publicly reported TLP:CLEAR indicators (synced through v1.1.7, November 29, 2026) informed versions 4, 6, 6.1, and 6.3. Queries in this workbook were written independently for Microsoft Sentinel Log Analytics schemas and workbook parameter conventions while honoring upstream attribution under DRL 1.1.

---

## 3. Community Researchers & Public Playbooks

- **Jeffrey Appel (`jeffreyappel.nl`):** *"ARTEX: Old Attacks at Machine Speed, and how Microsoft Defender keeps up"* (November 2026) — Defender/Sentinel hunting ideas, alert watchlists, and high-privilege OAuth application permission review (version 5).
- **`pjcampbe11` detection playbook** and **`sudorem.dev`** — behavioral hunting patterns and thresholds referenced in version 6.1.

---

## 4. Version 6.5 coverage gap analysis

- **Author:** Renzon Cruz
- **Source:** `agenticir.si`, research report `AIR-DS-2026-001`, Part 1
- **Use:** The version 6.5 coverage gap analysis. It named the certificate-services, firewall detection-mode, virtual network flow, DNS query log, and user-risk gaps addressed in this release.
- **What was not copied:** The workbook queries were written for Microsoft Sentinel Log Analytics schemas. No query text from that report is included here.

## 5. Public Threat Intelligence & Schema References

- **Microsoft Threat Intelligence** & **Microsoft Defender XDR / Microsoft Sentinel** public hunting queries and Azure Monitor Logs table schema documentation (`learn.microsoft.com`, `github.com/Azure/Azure-Sentinel`).
- **Google Threat Intelligence Group & Mandiant**, **Elastic Security Labs**, **Datadog Security Labs**, **CrowdStrike**, **Wiz**, **Huntress**, **Phoenix Security**, **AhnLab ASEC**, **Arkose Labs**, **Harness**, **Cloud Security Alliance**, **CERT-EU**, **CERT-In**, and **FBI FLASH** public reporting (August–November 2026).


---

## 6. Transilience AI, `transilience-mdr-rainer`

- **Repository:** https://github.com/transilienceai/transilience-mdr-rainer
- **License:** MIT License
- **Attribution:** The canary and decoy touch concept, and the gap-analysis refinements in version 6.4 (unsigned-token prefilter, tool-marker precedence, AWS probe and IAM persistence coverage, and the ffuf user-agent string), are credited to Transilience AI. Queries in this workbook were written for Microsoft Sentinel Log Analytics schemas and were not copied from that repository.

```text
MIT License

Copyright (c) 2026 Transilience AI

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

If any attribution is incomplete or needs correction, please open a GitHub issue or pull request.
