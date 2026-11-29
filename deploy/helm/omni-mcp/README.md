# OmniMCP Cloud-Agnostic Kubernetes Helm Chart (`v7.0.0`)

Deploy OmniMCP on **AWS EKS**, **GCP GKE**, **Azure AKS**, **OpenShift**, **k3s**, or **bare-metal Kubernetes** with zero cloud lock-in.

## Supported Multi-Cloud File Blob Backends (`fileStorage.backend`)
- `s3` — Amazon S3, Cloudflare R2, MinIO, Ceph, DigitalOcean Spaces (`values-aws-eks.yaml`)
- `gcs` — Google Cloud Storage (`values-gcp-gke.yaml`)
- `azure` — Azure Blob Storage (`values-azure-aks.yaml`)
- `postgres` — PostgreSQL `BYTEA` zero-object-store HA (`values-self-hosted.yaml`)
- `http` — Generic authenticated HTTP blob endpoint
- `local` — Ephemeral/PVC local disk

## Quick Install
```bash
# Pre-create Secrets (never commit plaintext secrets to values files)
kubectl create secret generic omni-mcp-secrets \
  --from-literal=OMNI_AUTH_SECRET="admin:<strong-secret>" \
  --from-literal=OMNI_DATABASE_URL="postgres://omni_user:<password>@postgres:5432/omni_mcp"

helm upgrade --install omni-mcp ./deploy/helm/omni-mcp \
  -f ./deploy/helm/omni-mcp/values-aws-eks.yaml \
  --set auth.existingSecret=omni-mcp-secrets \
  --set storage.existingSecret=omni-mcp-secrets
```
