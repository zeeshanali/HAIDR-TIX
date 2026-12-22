# Option F: Kubernetes

**Status:** the base renders with `kustomize build` and passes strict kubeconform schema
validation (Kubernetes 1.33) in CI, and the unit tests (`tests/unit/test_deploy_*.py`)
policy-check it. It has **not** been applied to a cluster (no cluster was available).
Treat it as a validated starting point.

```
deployments/kubernetes/base/
  kustomization.yaml   namespace (restricted Pod Security), images, resources
  configmap.yaml       non-secret settings
  secret.example.yaml  example only: create secrets out of band
  pvc.yaml             RWX data volume (artifacts/exports) + RWO OpenTAXII volume
  migrate-job.yaml     `haidr-tix db upgrade` (run before each rollout)
  api.yaml             API Deployment (2 replicas, probes, limits) + Service
  cronjobs.yaml        indicators (4 h), rules (daily), publish (hourly), expire (4 h),
                       rescore (daily), audit-verify (daily): `scheduler run-once --job <name>`
  opentaxii.yaml       TAXII 2.1 server Deployment + Service
  networkpolicies.yaml default deny + explicit allows
  pdb.yaml             PodDisruptionBudget for the API
```

## Deploy

```bash
# 1. Build and push images to your registry (never to a public registry without review)
docker build -t <registry>/haidr-tix:0.1.0 .
docker build -t <registry>/haidr-tix-opentaxii:0.1.0 deployments/docker/opentaxii
# 2. Secrets (or External Secrets / Sealed Secrets)
kubectl create namespace haidr-tix
kubectl -n haidr-tix create secret generic haidr-tix-secrets --from-env-file=haidr-tix.secrets.env
kubectl -n haidr-tix create secret generic haidr-tix-taxii-writer --from-env-file=taxii-writer.env
kubectl -n haidr-tix create secret generic opentaxii-secrets --from-env-file=opentaxii.secrets.env
# 3. Overlay with your registry, ingress namespace and database CIDR, then apply
kubectl apply -k deployments/kubernetes/base     # or your overlay
kubectl -n haidr-tix wait --for=condition=complete job/haidr-tix-migrate --timeout=5m
```

Expose `/taxii2/` (OpenTAXII) and the API through your ingress controller with TLS. Keep
`/admin`, the private `/api/v1/` API (everything except `/api/v1/public/`) and
OpenTAXII `/management/*` internal or behind an IP allow-list.

## The feed fills itself

Once the migration job has completed, nothing else is manual: `haidr-tix-indicators`
ingests the enabled sources every 4 hours and `haidr-tix-publish` approves eligible
intelligence and publishes the four `haidr-*` collections every hour, to
`HAIDR_TIX_TAXII_API_ROOT_URL` (set it in `configmap.yaml`, HTTPS through your ingress).
Only the publish CronJob reads the `haidr-tix-taxii-writer` secret. To fill the feed
straight away instead of waiting for the schedule:

```bash
kubectl -n haidr-tix create job --from=cronjob/haidr-tix-indicators first-ingest
kubectl -n haidr-tix wait --for=condition=complete job/first-ingest --timeout=30m
kubectl -n haidr-tix create job --from=cronjob/haidr-tix-publish first-publish
kubectl -n haidr-tix logs job/first-publish      # ends with "publish: success"
```

Check what a consumer sees with any TAXII 2.1 client and the reader account, for example
`taxii2-client`: list the API root's collections and count each one's objects.

## Single-writer guarantee

`concurrencyPolicy: Forbid` stops a CronJob from overlapping with itself. Different
CronJobs may still start together; the application takes a PostgreSQL advisory lock
before writing, and a job that cannot get it exits with code 75 ("skipped"). The
CronJob wrapper reports that as success so it is not retried.

## Database

Use a managed PostgreSQL service or an operator such as CloudNativePG. Restrict access
to the namespace's pods (see `networkpolicies.yaml`) and enable automated backups.
