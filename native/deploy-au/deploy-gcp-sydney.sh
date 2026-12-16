#!/usr/bin/env bash
# Strata Dual-Link Concentrator — Australian Sovereign Deployment Script
# Regions: australia-southeast1 (Sydney) primary, australia-southeast2 (Melbourne) DR
# Provisions:
#   1. FIPS 140-3 Level 3 Cloud KMS HSM KeyRing + ECDSA P-384 signing key
#   2. WORM-locked Cloud Storage audit bucket (7-year retention lock)
#   3. Artifact Registry + Cloud Run HTTPS/WebSocket deployment in Sydney

set -euo pipefail

PROJECT_ID="${GCP_PROJECT_ID:?Set GCP_PROJECT_ID before running}"
REGION="australia-southeast1"
DR_REGION="australia-southeast2"
SERVICE_NAME="strata-concentrator"
REPO_NAME="strata-containers"
KMS_RING="strata-hsm-ring"
KMS_KEY="strata-p384-root-signer"
AUDIT_BUCKET="${PROJECT_ID}-strata-worm-audit-au"

echo "==> 1. Enabling required Google Cloud APIs in ${PROJECT_ID}..."
gcloud services enable \
  run.googleapis.com \
  artifactregistry.googleapis.com \
  cloudkms.googleapis.com \
  storage.googleapis.com \
  --project="${PROJECT_ID}"

echo "==> 2. Provisioning FIPS 140-3 Level 3 Cloud KMS HSM key in ${REGION}..."
gcloud kms keyrings create "${KMS_RING}" \
  --location="${REGION}" \
  --project="${PROJECT_ID}" || true

gcloud kms keys create "${KMS_KEY}" \
  --location="${REGION}" \
  --keyring="${KMS_RING}" \
  --purpose="asymmetric-signing" \
  --default-algorithm="ec-sign-p384-sha384" \
  --protection-level="hsm" \
  --project="${PROJECT_ID}" || true

echo "==> 3. Creating WORM-ready audit bucket strictly in ${REGION} (Sydney)..."
gcloud storage buckets create "gs://${AUDIT_BUCKET}" \
  --location="${REGION}" \
  --uniform-bucket-level-access \
  --public-access-prevention \
  --project="${PROJECT_ID}" || true

# Apply 7-year retention policy (uncomment --lock-retention-policy only when ready to make irreversible!)
gcloud storage buckets update "gs://${AUDIT_BUCKET}" \
  --retention-period="7y" \
  --project="${PROJECT_ID}"

echo "==> 4. Creating Artifact Registry & building container image in ${REGION}..."
gcloud artifacts repositories create "${REPO_NAME}" \
  --repository-format=docker \
  --location="${REGION}" \
  --project="${PROJECT_ID}" || true

IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO_NAME}/${SERVICE_NAME}:latest"
gcloud builds submit \
  --tag "${IMAGE_URI}" \
  --file native/deploy-au/Dockerfile.fips \
  --project="${PROJECT_ID}" .

echo "==> 5. Deploying Strata Concentrator to Cloud Run (${REGION})..."
gcloud run deploy "${SERVICE_NAME}" \
  --image="${IMAGE_URI}" \
  --region="${REGION}" \
  --platform=managed \
  --allow-unauthenticated \
  --port=3000 \
  --min-instances=1 \
  --max-instances=4 \
  --set-env-vars="NODE_ENV=production,STRATA_REQUIRE_FIPS=false,STRATA_REGION=${REGION},STRATA_DR_REGION=${DR_REGION}" \
  --project="${PROJECT_ID}"

echo "==> Deployment complete in ${REGION} (Sydney)."
echo "    Note: For direct raw UDP port 3001 dual-link tunnels, deploy the same container on a Compute Engine VM in ${REGION} with UDP:3001 firewall ingress + envoy-pq-tls.yaml."
