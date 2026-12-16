# Strata Australian Sovereign Cloud Deployment Pack (`australia-southeast1`)

This folder contains ready-to-deploy production infrastructure artifacts for hosting Strata in **Sydney (`australia-southeast1`)** and **Melbourne (`australia-southeast2`)**.

## Included Files
- `Dockerfile.fips` — Hardened non-root production container with `STRATA_REQUIRE_FIPS` fail-closed support.
- `envoy-pq-tls.yaml` — Envoy reverse proxy terminating **Hybrid Post-Quantum TLS 1.3 (`X25519MLKEM768`)** with WebSocket upgrade support.
- `deploy-gcp-sydney.sh` — Automated Google Cloud CLI script that provisions:
  1. **Cloud KMS FIPS 140-3 Level 3 HSM** P-384 signing key in `australia-southeast1`.
  2. **WORM-ready Cloud Storage audit bucket** (7-year retention policy, uniform bucket-level access, public access prevented) in `australia-southeast1`.
  3. **Cloud Run** HTTPS + WebSocket deployment in Sydney.

## Quick Start (Google Cloud Sydney)
```bash
export GCP_PROJECT_ID="your-australian-gcp-project"
chmod +x native/deploy-au/deploy-gcp-sydney.sh
./native/deploy-au/deploy-gcp-sydney.sh
```

## Notes for Commercial vs. Government / IRAP Deployments
1. **Commercial Sales (Wi-Fi + 5G HTTPS Bonding):** Cloud Run handles HTTPS + WebSockets automatically; point your signed Android APK at your `https://<service>.australia-southeast1.run.app` domain.
2. **Direct Raw UDP Dual-Link (`:3001`) + FIPS 140-3 OS Kernel:** Deploy `Dockerfile.fips` on a Compute Engine VM in `australia-southeast1` running Ubuntu Pro FIPS or RHEL 9 FIPS with `STRATA_REQUIRE_FIPS=true`, UDP port `3001` opened, and `envoy-pq-tls.yaml` on TCP `443`.
3. **IRAP Accreditation:** Lock the WORM audit bucket retention policy (`--lock-retention-policy`), require FIDO2 Passkey MFA for all operators, and hand `native/docs/IRAP_ISM_SSP_BLUEPRINT.md` to your accredited IRAP assessor.
