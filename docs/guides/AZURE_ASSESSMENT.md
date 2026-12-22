# Azure assessment checklist: AI-assisted offensive frameworks

A generic checklist for defenders who want to know whether their Azure environment can
**see** and **contain** activity from AI-assisted offensive frameworks such as ARTEX,
CyberStrikeAI, PentAGI, HexStrike or Strix. It belongs to [HAIDR-TIX](https://tix.haidr.net), part of the
[HAIDR ecosystem](https://haidr.net).

The checklist is defensive only. It asks you to review configuration and telemetry. It
never asks you to scan or attack anything, and it recommends no automatic blocking.
Change production security policy only through your own change control.

## Principles

1. **Behaviour over indicators.** These frameworks rotate infrastructure and user agents
   quickly. Indicators (IPs, domains, user-agent strings) are short-lived leads. The durable
   signals are behaviours: machine-speed request bursts, web servers spawning shells,
   secrets tested across many applications, credentials added and privileges granted
   minutes apart, and mass reads of secrets and storage.
2. **Telemetry before detection.** A rule over a table that receives no data never fires.
   Fix the telemetry gaps first.
3. **Log before block.** New WAF and firewall rules start in log/alert mode, are measured,
   and only then are considered for enforcement by a human.
4. **Use what Microsoft already provides.** Enable the built-in protections below, then add
   HAIDR-TIX content as a transparent extra layer.

## 1. Telemetry and diagnostic settings

Check that each source is enabled, sent to the Sentinel workspace and has data
(`<Table> | take 10`). Prefer **resource-specific** tables over the legacy `AzureDiagnostics`
where Azure offers them.

| Source | Setting | Table(s) | Why |
|---|---|---|---|
| Entra ID sign-ins (users) | Entra diagnostic settings | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | Password spray, token misuse |
| Entra ID sign-ins (**service principals and managed identities**) | Entra diagnostic settings | `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs` | Stolen app secrets tried across apps (errors 7000215/7000222) |
| Entra audit | Entra diagnostic settings | `AuditLogs` | Credential added to apps, role assignments, consent |
| Microsoft Graph activity | Entra diagnostic settings | `MicrosoftGraphActivityLogs` | Enumeration through Graph with stolen tokens |
| App Service HTTP logs | App Service diagnostic settings | `AppServiceHTTPLogs` | Request bursts, user agents, probing |
| IIS on VMs | Azure Monitor Agent with a DCR | `W3CIISLog` | Same, for IaaS web servers (user agent is `+`-encoded) |
| Application Gateway | Diagnostic settings, resource-specific | `AGWAccessLogs`, `AGWFirewallLogs` | Client IPs, paths, statuses, WAF matches |
| Front Door | Diagnostic settings | Front Door access and WAF logs | Same, at the edge |
| Key Vault | Diagnostic settings (AuditEvent) | `AzureDiagnostics` (Key Vault) | Secret enumeration and reads |
| Storage | Diagnostic settings (blob read/write/delete) | `StorageBlobLogs` | Mass reads and listings |
| Azure Firewall | Diagnostic settings, **resource-specific** | `AZFWNetworkRule`, `AZFWApplicationRule`, `AZFWThreatIntel`, `AZFWIdpsSignature`, `AZFWDnsQuery` | Egress to indicators, webhook and tunnel services |
| Defender for Endpoint on servers | Defender for Servers plus the Defender XDR connector | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents` | Web server to shell, web shells, secret file access |
| Subscription activity | Activity log export | `AzureActivity` | Control-plane changes |

Check the retention of each table too. Baseline rules (HAIDR-SEN-0011 and 0012) need at
least 14 days.

## 2. Azure Firewall

- **Threat-intelligence-based filtering** uses **Microsoft's** feed. Use *Alert* mode
  first, then *Alert and deny* after review. It does not take third-party feeds.
- **Premium IDPS does not import arbitrary third-party Suricata signatures.** You cannot
  load `detections/suricata/haidr-local.rules` into Azure Firewall. Use those rules on your
  own Suricata sensors. In the firewall, use IDPS in *Alert* mode with Microsoft's
  signatures, plus signature overrides where needed.
- For curated HAIDR-TIX lists, use **IP Groups** (network rules) and **FQDN** application
  rules. The HAIDR-TIX Azure Firewall adapter produces review-only packages for these. Start
  with rules that log; deny only after review.
- **User-agent matching belongs in the WAF or in KQL**, not the firewall, which does not
  inspect HTTP headers for inbound web traffic the way a WAF does.
- Send firewall logs to **resource-specific** tables (`AZFW*`). The HAIDR-TIX rules query those.

## 3. Web Application Firewall (Application Gateway / Front Door)

- Run the managed rule set (DRS/CRS) in **Prevention** mode only after a Detection-mode trial.
- Add HAIDR-TIX custom rules from `detections/azure_waf/` with action **Log** first. They
  log published framework user-agent prefixes and out-of-band interaction domains in
  requests. Review the WAF logs (`AGWFirewallLogs`) for a few weeks before any change of action.
- Rate-limit rules can slow machine-speed probing. Size thresholds against real traffic.
- Use bot protection where it is available.

## 4. Identity

- Inventory service principals with secrets. Prefer certificates or managed identities, set
  short secret lifetimes and remove unused credentials.
- Alert on credentials added to applications and on privileged role assignments
  (HAIDR-SEN-0010). Review who can add credentials (Application Administrator and owners).
- Use Conditional Access for workload identities where licensed, plus location and
  risk policies for users. Turn on Smart Lockout and enforce MFA.

## 5. Workloads

- Onboard internet-facing servers to Defender for Servers (Defender for Endpoint). Without
  it, `DeviceProcessEvents` is empty and web-shell behaviour is invisible.
- Keep web roots read-only for the web server account where possible. Scan upload and web
  directories with the HAIDR-TIX YARA rules and review every hit.
- Restrict server egress. Web servers rarely need webhook, paste, tunnel or file-sharing
  services (HAIDR-SEN-0009).
- Store secrets in Key Vault with RBAC and least privilege, not in `.env` or `web.config`
  files.

## 6. Microsoft Defender XDR: automatic attack disruption

Check that **automatic attack disruption** is available and not excluded for critical
assets without good reason. It can contain compromised users and devices during an attack.
Prerequisites (sensor coverage, device groups, automation levels) are in Microsoft's
documentation. HAIDR-TIX never disrupts or blocks anything itself.

## 7. Sentinel

- Connect the HAIDR-TIX TAXII feed ([SENTINEL.md](../integrations/SENTINEL.md)) and keep
  Microsoft's TI solution enabled.
- Deploy HAIDR-TIX analytics rules to a staging workspace first. They arrive disabled; enable
  them one at a time.
- Run the Defender XDR hunting queries in `detections/defender_xdr/` as a periodic hunt.

## 8. Verification checklist

| # | Check | How to verify | Done |
|---|---|---|---|
| 1 | Service principal sign-ins are collected | `AADServicePrincipalSignInLogs \| take 10` returns rows | [ ] |
| 2 | Audit logs are collected | `AuditLogs \| where OperationName has "credentials" \| take 10` | [ ] |
| 3 | Web logs carry client IP, path, status and user agent | Query the table your web tier uses | [ ] |
| 4 | WAF logs are resource-specific and populated | `AGWFirewallLogs \| take 10` | [ ] |
| 5 | Firewall logs use resource-specific tables | `AZFWApplicationRule \| take 10` | [ ] |
| 6 | Key Vault and Storage diagnostics are on | `AzureDiagnostics \| where ResourceProvider == "MICROSOFT.KEYVAULT" \| take 10`; `StorageBlobLogs \| take 10` | [ ] |
| 7 | Internet-facing servers are onboarded to Defender | `DeviceProcessEvents \| summarize dcount(DeviceId)` matches your inventory | [ ] |
| 8 | Table retention is at least 14 days for baseline tables | Workspace > Tables | [ ] |
| 9 | Firewall threat intelligence is in Alert (or Alert and deny) mode | Firewall policy > Threat intelligence | [ ] |
| 10 | IDPS runs in Alert mode (Premium) | Firewall policy > IDPS | [ ] |
| 11 | WAF custom rules from HAIDR-TIX are in Log mode | WAF policy > Custom rules | [ ] |
| 12 | Automatic attack disruption is available and reviewed | Defender portal settings | [ ] |
| 13 | HAIDR-TIX TAXII connector ingests indicators | KQL in SENTINEL.md, step 10 | [ ] |
| 14 | HAIDR-TIX rules deployed to staging, disabled, then enabled one by one | Sentinel > Analytics | [ ] |
| 15 | Every enabled rule has an owner, a tuning record and a validation entry | Pull request updating the rule's `validation` block | [ ] |

Record the gaps you find and fix the telemetry before you judge any detection.
