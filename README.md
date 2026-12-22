# HAIDR-TIX — HAIDR Threat Intelligence Exchange

> **Status: early development (v1 in progress, branch `feature/haidr-tix-v1`).** Not ready for production use.

HAIDR-TIX is an open-source, defensive threat intelligence exchange for
AI-assisted offensive frameworks (AOFs) such as ARTEX, CyberStrikeAI, Cairn,
PentAGI, HexStrike and Strix. It collects intelligence from approved sources,
validates and governs it, and distributes it three separate ways:

1. **STIX 2.1 / TAXII 2.1** threat intelligence (primary consumer: Microsoft Sentinel's
   native *Threat Intelligence - TAXII* connector).
2. **Detection-as-code**: version-controlled detection rules.
3. **Reviewable platform packages** for Azure Firewall, Azure WAF, Google Cloud Armor,
   AWS WAF, Wazuh, Splunk, Elastic, MISP, OpenCTI, Suricata and others.

HAIDR-TIX is part of the wider **HAIDR (Harnessing AI for Defense & Red Teaming)
ecosystem**: <https://haidr.net>. It is released as an independent open-source component
for the security community: you can use it as a Python library or deploy it on its own,
on any cloud or on-premises.

This is a defensive product: it performs no scanning, exploitation or automatic
blocking. Presence of a framework is not treated as proof of malicious activity.

See [PLAN.md](PLAN.md) for the implementation plan. Further documentation lands as
each phase completes.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
