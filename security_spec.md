# Strata SaaS Fleet & Metering — Firestore Security Specification (Phase 0)

## 1. Data Invariants
1. **Strict Tenant Isolation**: A user can only read or write `accounts/{accountId}` and its subcollections (`deviceKeys`, `usageRecords`) when `request.auth != null`, `request.auth.token.email_verified == true`, and `request.auth.uid == accountId`.
2. **Master Gate**: Every read/write on `deviceKeys` and `usageRecords` verifies the parent `accounts/{accountId}` exists and belongs to `request.auth.uid`.
3. **Zero Raw Secrets / Zero PII**: `deviceKeys` stores only `keyPrefix` and 64-hex `keyHashSha256`; `accounts` stores zero email/phone/address fields.
4. **Terminal State Locking**: Once a `deviceKeys/{keyId}` document reaches `status == 'revoked'`, no further updates are permitted (a revoked key can never be reactivated).
5. **Append-Only Metering Ledger**: `usageRecords/{recordId}` documents are immutable (`allow update, delete: if false`), must reference an existing `deviceKeys/{deviceKeyId}` belonging to the same account, and must be written atomically with an `accounts/{accountId}` usage update (`getAfter`).
6. **Temporal Integrity**: `createdAt`, `updatedAt`, and `recordedAt` must strictly equal `request.time`.

## 2. The "Dirty Dozen" Adversarial Payloads (Must All Return PERMISSION_DENIED)
1. **Cross-Tenant Account Read**: User `uid_attacker` attempts `get` on `accounts/uid_victim`.
2. **Unverified Email Write**: User with `email_verified: false` attempts `create` on `accounts/{uid}`.
3. **Identity Spoofing on Create**: User `uid_a` creates `accounts/uid_a` with `ownerId: "uid_b"`.
4. **Shadow Field Injection**: User creates `accounts/{uid}` with extra ghost field `isAdmin: true`.
5. **Oversized String / Resource Poisoning**: User updates `accounts/{uid}` with `companyName` of 500 characters (`> 80`).
6. **ID Poisoning**: User attempts `create` on `accounts/{uid}/deviceKeys/bad..id/../../root`.
7. **Forged Client Timestamp**: User creates `deviceKeys/{keyId}` with `createdAt` set to a past timestamp instead of `request.time`.
8. **Invalid Key Hash Format**: User creates `deviceKeys/{keyId}` with plaintext secret instead of 64-hex `keyHashSha256`.
9. **Terminal State Bypass (Un-Revoke)**: User updates a `deviceKeys/{keyId}` with existing `status: "revoked"` back to `status: "active"`.
10. **Immutable Field Tampering**: User updates `deviceKeys/{keyId}` attempting to alter `keyHashSha256` or `createdAt`.
11. **Orphaned Usage Record**: User creates `usageRecords/{recordId}` referencing a non-existent `deviceKeyId: "ghost_key"`.
12. **Billing History Tampering**: User attempts `update` or `delete` on `accounts/{uid}/usageRecords/{recordId}` to erase metered bytes.


## 3. Concentrator Fleet-Administration API Gate
1. **Separate Authority**: `/api/strata/fleet/status`, `/api/strata/fleet/keys/sync`, and `/api/strata/fleet/verify-key` require the separate `X-Strata-Fleet-Admin-Token` header; ordinary session tokens are not accepted as fleet-admin authority.
2. **Fail-Closed Configuration**: If `STRATA_FLEET_ADMIN_TOKEN` is unset or shorter than 32 characters, fleet administration returns HTTP 503 and performs no registry operation.
3. **Constant-Time Comparison**: A configured admin token is compared using `crypto.timingSafeEqual`; a missing or incorrect token returns HTTP 403.
4. **Bootstrap Without Session Dependency**: Fleet administration does not require an ordinary Strata session, so an administrator can restore the in-memory registry after restart even when `STRATA_REQUIRE_DEVICE_KEY=true` and the registry is initially empty. A valid ordinary session token alone must never register, reactivate, revoke, enumerate, or verify fleet device keys.
5. **Audit Without Secret Leakage**: Rejected admin operations record only the operation and rejection reason; neither presented nor configured tokens are written to logs or audit metadata.
