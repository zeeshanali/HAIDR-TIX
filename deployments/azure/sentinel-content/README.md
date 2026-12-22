# Generated Microsoft Sentinel content

`AnalyticsRules/*.json` are ARM templates generated from `detections/sentinel/*.yaml`.
**Do not edit them by hand.** Regenerate with:

```bash
haidr-tix detections build --platform sentinel --out deployments/azure/sentinel-content
```

A unit test (and the `sentinel-deploy` workflow) fails when these files are out of date
(`haidr-tix detections build ... --check`).

- Every rule is generated with `enabled: false`. Enable rules in Sentinel only after
  testing them in a staging workspace and tuning thresholds and exclusions.
- Each template takes one parameter, `workspace` (the Log Analytics workspace name). No
  subscription, tenant or workspace identifiers are stored in this repository.
- Every rule is `experimental` and statically validated only; see `metadata.haidrTix`
  in each template and [docs/integrations/SENTINEL.md](../../../docs/integrations/SENTINEL.md).

Manual deployment of one rule (what-if first):

```bash
az deployment group what-if  --resource-group <RESOURCE_GROUP> \
  --template-file AnalyticsRules/HAIDR-SEN-0004.json --parameters workspace=<WORKSPACE_NAME>
az deployment group create   --resource-group <RESOURCE_GROUP> \
  --template-file AnalyticsRules/HAIDR-SEN-0004.json --parameters workspace=<WORKSPACE_NAME>
```

The templates also work with Sentinel Repositories (CI/CD), which deploys ARM templates
from a connected GitHub or Azure DevOps repository.
