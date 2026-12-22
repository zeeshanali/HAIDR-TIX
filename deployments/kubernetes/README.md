# Option F: Kubernetes

**Status:** manifests are YAML-validated by the unit tests (`tests/unit/test_deploy_*.py`).
They have **not** been applied to a cluster (no cluster or `kubectl` was available in the
test environment). Treat them as a reviewed starting point.

```
deployments/kubernetes/base/
  kustomization.yaml   namespace (restricted Pod Security), images, resources
  configmap.yaml       non-secret settings
  secret.example.yaml  example only: create secrets out of band
  pvc.yaml             RWX data volume (artifacts/exports) + RWO OpenTAXII volume
  migrate-job.yaml     `haidr-tix db upgrade` (run before each rollout)
  api.yaml             API Deployment (2 replicas, probes, limits) + Service
  cronjobs.yaml        indicators (4 h), rules (daily), expire (4 h), rescore (daily), audit-verify (daily)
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
kubectl -n haidr-tix create secret generic opentaxii-secrets --from-env-file=opentaxii.secrets.env
# 3. Overlay with your registry, ingress namespace and database CIDR, then apply
kubectl apply -k deployments/kubernetes/base     # or your overlay
kubectl -n haidr-tix wait --for=condition=complete job/haidr-tix-migrate --timeout=5m
```

Expose `/taxii2/` (OpenTAXII) and the API through your ingress controller with TLS. Keep
`/admin`, the private `/api/v1/` API (everything except `/api/v1/public/`) and
OpenTAXII `/management/*` internal or behind an IP allow-list.

## Single-writer guarantee

`concurrencyPolicy: Forbid` stops a CronJob from overlapping with itself. Different
CronJobs may still start together; the application takes a PostgreSQL advisory lock
before writing, and a job that cannot get it exits with code 75 ("skipped"). The
CronJob wrapper reports that as success so it is not retried.

## Database

Use a managed PostgreSQL service or an operator such as CloudNativePG. Restrict access
to the namespace's pods (see `networkpolicies.yaml`) and enable automated backups.
