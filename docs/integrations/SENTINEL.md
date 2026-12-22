# Microsoft Sentinel integration

[HAIDR-TIX](https://tix.haidr.net), part of the [HAIDR ecosystem](https://haidr.net), integrates with Microsoft
Sentinel through three separate channels:

| Channel | What reaches Sentinel | How |
|---|---|---|
| **Indicators** (primary) | STIX 2.1 indicators in `ThreatIntelIndicators` | Sentinel's *Threat Intelligence - TAXII* data connector polls your HAIDR-TIX TAXII server |
| **Detection rules** | Scheduled analytics rules (created disabled) | ARM templates in `deployments/azure/sentinel-content/`, deployed by Sentinel Repositories, the `sentinel-deploy` workflow or by hand |
| **Upload API** (optional) | STIX objects | Review package from `haidr-tix detections sentinel-upload`; sending is disabled by default |

Nothing in HAIDR-TIX writes to a Sentinel workspace by itself. Every change is reviewed
and deployed by you. All analytics rules are `experimental` and have been **validated
statically only**. They have not been run against live telemetry (see [caveats](#caveats)).

## Part 1: indicators through the TAXII connector

In short, the same five steps as on [tix.haidr.net/sentinel](https://tix.haidr.net/sentinel/):

1. **Install the solution**: in Content hub, install *Threat Intelligence*.
2. **Open the TAXII connector**: open *Threat Intelligence - TAXII* and add a server.
3. **Enter the server details**: friendly name, API root URL, collection ID and a dedicated
   **read-only** username and password.
4. **Choose the polling frequency**: hourly is enough (HAIDR-TIX refreshes every four hours by default).
5. **Verify ingestion**: indicators appear on the *Threat intelligence* page and in `ThreatIntelIndicators`.

The numbered sections below give the details for each step.

### 1. Workspace prerequisites

- A Log Analytics workspace with Microsoft Sentinel enabled. Use a **staging** workspace first.
- Roles: *Microsoft Sentinel Contributor* on the workspace to install solutions and
  configure connectors, and *Log Analytics Reader* or higher to run the verification queries.
- A HAIDR-TIX TAXII 2.1 server that Sentinel can reach over **HTTPS** with a certificate from
  a public CA. Sentinel polls from Microsoft's cloud, so a server only reachable inside your
  network will not work. See [TAXII.md](TAXII.md) and
  [`deployments/docker/opentaxii`](../../deployments/docker/opentaxii/README.md).
- A **read-only** TAXII account for Sentinel (the bootstrap creates `haidr-reader`; the Docker
  Compose stack uses the `TAXII_READER_*` account from `.env`). Never give Sentinel the writer
  account.

### 2. Open Content hub

In the Defender portal (or Azure portal): **Microsoft Sentinel > Content management > Content hub**.

### 3. Install the Threat Intelligence solution

Search for **Threat Intelligence**, select the solution and choose **Install**. It contains
the *Threat Intelligence - TAXII* data connector and Microsoft's own TI analytics templates.

### 4. Open the TAXII connector

**Configuration > Data connectors > Threat Intelligence - TAXII > Open connector page**.

### 5. API root URL

Print every value the connector page asks for:

```bash
haidr-tix detections sentinel-connector --server-url https://<TAXII_HOST>
```

The API root URL has the form `https://<TAXII_HOST>/taxii2/b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b/`.
Set `HAIDR_TIX_TAXII_API_ROOT_URL` if your server uses a different API root.

### 6. Collection ID

Each connector entry polls one collection. Add one entry per collection you need:

| Collection | UUID on a bootstrapped server | Use in Sentinel |
|---|---|---|
| `haidr-curated-high-confidence` | `a9d91bfb-d0fa-5a50-af05-709e2a4fcef3` | Matching analytics that may raise incidents (HAIDR-SEN-0001 to 0003 use high-tier indicators) |
| `haidr-agentic-indicators` | `f10768be-4582-50d3-890f-94dc538be23a` | Broader context and enrichment |
| `haidr-emerging-hunting` | `9799d605-3001-528f-9bbb-e3b25c6f0df5` | Hunting queries only; never for blocking |
| `haidr-behavioral` | `cdab0674-c68d-557a-ab70-5147c0b08987` | ATT&CK and framework context (connector support for non-indicator objects is unconfirmed, OI-3) |

`haidr-tix detections sentinel-connector --collection <name>` prints the ID your
configuration uses. IDs can be overridden with `HAIDR_TIX_COLLECTION_<NAME>_ID`.

### 7. Reader authentication

Enter the username and password of a **dedicated read-only** account. Use a separate
reader per consumer, and never give Sentinel the TAXII writer credentials. Keep the
password in your secret store. The connector uses HTTP Basic authentication over TLS. Rotate the password on a schedule, and remove the
account when you remove the connector.

### 8. Polling

Use **Once an hour** and an initial import window of **One day** unless you need more.
HAIDR-TIX refreshes indicators every four hours by default, so hourly polling is more than
enough. The available values are taken from the connector page; see OI-2.

### 9. Verify the connection

After **Add**, the server appears in the connector's list of TAXII servers. On the TAXII
server, the access log should show `GET` requests from Sentinel to
`.../collections/<id>/objects/`. If you see `401`, check the credentials. If you see `403`,
check that the reader account has `read` on that collection. If you see nothing, check DNS,
TLS and firewall reachability from the internet.

### 10. Verify ingestion

Indicators should appear on the *Threat intelligence* page and in `ThreatIntelIndicators`
within minutes of the first poll. The friendly name becomes `SourceSystem`:

```kql
ThreatIntelIndicators
| where TimeGenerated > ago(1d)
| where SourceSystem startswith "HAIDR-TIX"
| summarize Indicators = dcount(Id), Latest = max(TimeGenerated) by SourceSystem
```

### 11. KQL: active HAIDR-TIX indicators

`ThreatIntelIndicators` keeps every version of an indicator. Always take the latest row per
`Id`, then filter on its state. Use this table, not the legacy `ThreatIntelligenceIndicator`.

```kql
let HaidrIdentity = "identity--eea46028-4a0c-5662-8b80-68cd56fecc09";
ThreatIntelIndicators
| where TimeGenerated > ago(30d)
| summarize arg_max(TimeGenerated, *) by Id
| where IsActive == true and IsDeleted == false and Revoked == false
| where isnull(ValidUntil) or ValidUntil > now()
| where tostring(Data.created_by_ref) == HaidrIdentity
| extend Tier = tostring(Data.x_haidr_tier), Frameworks = Data.x_haidr_frameworks
| summarize Indicators = count(), MinConfidence = min(Confidence) by ObservableKey, Tier
```

HAIDR-TIX indicators carry `created_by_ref` (the HAIDR-TIX identity above) and `x_haidr_*`
properties such as `x_haidr_tier`, `x_haidr_frameworks` and `x_haidr_flags`. The analytics
rules use these to select only HAIDR-TIX indicators of the intended tier.

### 12. Entity mapping and incident correlation

Every HAIDR-TIX analytics rule maps entities (IP, URL, DNS, Account, Host, Process,
CloudApplication or AzureResource). Incident grouping is enabled on all of them
(*all entities match*, 5-hour lookback). As a result:

- an indicator match (HAIDR-SEN-0001 to 0003) and a behaviour rule (HAIDR-SEN-0004 to 0013)
  on the same IP or host are grouped into one incident;
- HAIDR-SEN-0013 explicitly correlates WAF, identity and workload signals for one source;
- custom details (confidence, tier, counts) show in the incident, so analysts can see why it fired.

Tune grouping in the rule after deployment if your incident volume needs it.

## Part 2: analytics rules

The rules live in [`detections/sentinel/`](../../detections/sentinel/). Each has HAIDR-TIX
metadata (rule id, version, required telemetry, false positives, validation status). They
are built into ARM templates:

```bash
haidr-tix detections validate
haidr-tix detections build --platform sentinel --out deployments/azure/sentinel-content
```

| Rule | Detects | Telemetry |
|---|---|---|
| HAIDR-SEN-0001 | Traffic to/from high-tier HAIDR-TIX IP indicators | ThreatIntelIndicators + AZFWNetworkRule, AZFWApplicationRule, AGWAccessLogs, CommonSecurityLog |
| HAIDR-SEN-0002 | DNS/HTTP/TLS to HAIDR-TIX domain and URL indicators | ThreatIntelIndicators + AZFWApplicationRule, AZFWDnsQuery, DeviceNetworkEvents, CommonSecurityLog |
| HAIDR-SEN-0003 | HTTP user agents matching HAIDR-TIX user-agent indicators | ThreatIntelIndicators + W3CIISLog, AppServiceHTTPLogs, AGWAccessLogs |
| HAIDR-SEN-0004 | Machine-speed request bursts (many paths, many 4xx) | W3CIISLog, AppServiceHTTPLogs, AGWAccessLogs |
| HAIDR-SEN-0005 | Published framework user-agent prefixes and feed request markers | ThreatIntelIndicators + W3CIISLog, AppServiceHTTPLogs, AGWAccessLogs |
| HAIDR-SEN-0006 | Password spray | SigninLogs |
| HAIDR-SEN-0007 | One source testing secrets across several service principals (7000215/7000222) | AADServicePrincipalSignInLogs |
| HAIDR-SEN-0008 | Web/app server processes running bursts of shells and tools | DeviceProcessEvents |
| HAIDR-SEN-0009 | Web servers reaching webhook, tunnel and paste services | DeviceNetworkEvents |
| HAIDR-SEN-0010 | Credential added and privileges granted by one actor within an hour | AuditLogs |
| HAIDR-SEN-0011 | Key Vault enumeration far above the caller's baseline | AzureDiagnostics (Key Vault) |
| HAIDR-SEN-0012 | Blob reads far above the requester's baseline | StorageBlobLogs |
| HAIDR-SEN-0013 | One source across WAF and Entra sign-ins, with web-server shell context | AGWFirewallLogs, AGWAccessLogs, SigninLogs, AADServicePrincipalSignInLogs, DeviceProcessEvents |

The behaviour rules (0004 and up) follow the hunting guidance Microsoft published on
agentic frameworks. They are original queries, not copies of Microsoft's.

### Sentinel Repositories (CI/CD)

Sentinel **Repositories** deploys ARM templates from a connected repository whenever the
chosen branch changes.

**GitHub.** *Microsoft Sentinel > Content management > Repositories > Add new*. Choose
GitHub, authorise the Sentinel app for your fork, select the branch, and choose content
type *Analytics rule*. Sentinel creates a workflow in your repository. Limit deployment to
the generated templates with a `sentinel-deployment.config` file at the repository root
(for example, exclude everything except `deployments/azure/sentinel-content/AnalyticsRules`).
Check the current Microsoft documentation for the config file keys. The templates take the
`workspace` parameter that Repositories supplies.

**Azure DevOps.** Same flow with *Azure DevOps* as the source. Sentinel creates a pipeline
and a service connection. Protect the target branch with required reviewers.

**Without Repositories.** [`.github/workflows/sentinel-deploy.yml`](../../.github/workflows/sentinel-deploy.yml)
is a manual (`workflow_dispatch`), environment-gated workflow. It validates the rules,
checks that the templates are up to date, logs in with OpenID Connect (no stored secret)
and runs `what-if` by default; `deploy` must be chosen explicitly. It is not connected to
any tenant: create the `sentinel-staging`/`sentinel-production` environments with required
reviewers and the `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` and `AZURE_SUBSCRIPTION_ID` secrets.
For Azure DevOps, run the same `az deployment group what-if/create` commands in an
`AzureCLI@2` task behind an Environment with approvals.

### Staging before production

1. Deploy to a **staging workspace** that receives representative data. Rules arrive disabled.
2. Check the telemetry first: every rule lists `required_telemetry`. A rule over an empty
   table never fires, and that is not the same as "no attack".
3. Enable one rule at a time. Run it for one to two weeks. Record the alerts and false positives.
4. Tune thresholds, allow-lists (`LocalAllowList`, `ExcludedDevices`) and grouping.
5. Record the result in the rule's `validation` block (`method: staging-workspace`,
   `validated_at`, `environment`) through a pull request. Only then may a rule become
   `stable` (the schema enforces this).
6. Promote to production the same way. Keep the HAIDR-TIX version so you can roll back.

## Part 3: optional upload API

If Sentinel cannot reach a TAXII server, build upload payloads from a published bundle:

```bash
haidr-tix detections sentinel-upload --bundle <bundle.json> --out var/sentinel-upload
```

This writes `payload-NNNN.json` (at most 100 objects each), `REVIEW.md` and `SHA256SUMS`.
Sending is **disabled**: it needs `enabled: true` in a config file, `--approve`, and a
transport and token provider supplied by the operator. The CLI supplies neither, so sending
from the CLI is always refused. The upload API was in preview when this was written.
Verify the endpoint and `api_version` against current Microsoft documentation.

## What Microsoft already provides vs. what HAIDR-TIX adds

| Area | Microsoft provides | HAIDR-TIX adds |
|---|---|---|
| Threat intelligence | Defender Threat Intelligence, the Threat Intelligence solution, TAXII and upload connectors, `ThreatIntelIndicators` | A governed feed focused on AI-assisted offensive frameworks: provenance, confidence with rationale, tiers, expiry, revocation, licence-aware publication |
| Detections | Built-in Defender XDR detections, Content hub analytics templates, TI-map rules, published hunting queries | Behaviour-first rules mapped to the published research on agentic frameworks, with honest validation status, synthetic tests and the same behaviours for Defender XDR, Sigma, Suricata, Zeek, YARA, Azure WAF and Wazuh |
| Response | Automatic attack disruption, Azure Firewall threat-intelligence mode (Microsoft feed) | Nothing automatic. HAIDR-TIX never blocks; enforcement proposals are review-only packages |
| Content updates | Content hub solution updates | An upstream rule-update workflow with checksum verification, licence policy, change reports and optional review branches |

HAIDR-TIX does not replace Microsoft's detections. Keep them enabled and use HAIDR-TIX as
an additional, transparent layer.

## Caveats

- **OI-2.** The TAXII connector's polling values, lookback options and per-poll object
  limits are not fully documented by Microsoft. Verify them in your workspace.
- **OI-3.** It is unverified whether the TAXII connector ingests non-indicator objects
  (attack patterns, intrusion sets, relationships). Treat `haidr-behavioral` as optional
  for Sentinel.
- **OI-9.** The templates use `alertRules` API version `2025-09-01`. Confirm it in a staging
  deployment. `--api-version` on `detections build` overrides it.
- **OI-10.** No live Sentinel workspace was available to the project. All KQL is statically
  validated (schema, table allow-list, syntax and lint) only, and column names (for example in
  `AGWFirewallLogs` and Key Vault `AzureDiagnostics`) can differ between tenants and versions.
