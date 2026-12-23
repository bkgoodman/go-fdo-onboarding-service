# SPDX-FileCopyrightText: (C) 2026 Dell Technologies
# SPDX-License-Identifier: Apache 2.0
# Author: Brad Goodman

# TODO: Voucher Management Enhancements

## High Priority

### 1. ✅ COMPLETED: Implement Serial Number Session State Storage

**Status:** ✅ COMPLETED - Real device serial numbers now work!

**Implementation:**
- ✅ Added `DeviceSelfInfo(context.Context) (*custom.DeviceMfgInfo, error)` to SQLite DB
- ✅ Used existing `SetDeviceSelfInfo(context.Context, *custom.DeviceMfgInfo) error` in SQLite DB  
- ✅ Store device info in session table (not persistent vouchers table)
- ✅ Updated DeviceInfo callback to store serial number
- ✅ Updated voucher callback to retrieve real serial number

**Files Modified:**
- ✅ `go-fdo/sqlite/sqlite.go` - Added DeviceSelfInfo method
- ✅ `main.go` - Enabled device info storage in DeviceInfo callback
- ✅ `voucher_callback.go` - Real serial number retrieval with GUID fallback

### 2. ✅ COMPLETED: Implement Certificate Parsing for Owner Keys

**Status:** ✅ COMPLETED - Certificate parsing now works!

**Implementation:**
- ✅ Completed `parseCertificatePublicKey()` function in `owner_key_service.go`
- ✅ Use `x509.ParseCertificate()` to extract public key from certificates
- Ready to test with certificate chains from external services

**Files Modified:**
- ✅ `owner_key_service.go` - Complete certificate parsing implementation

### 8. ✅ COMPLETED: Delegate Certificate Management CLI

**Status:** ✅ COMPLETED - Full delegate cert lifecycle via CLI

**Implementation:**
- ✅ `--create-delegate <name>` — Parent issues delegate cert signed by owner key, stores in sqlite, outputs PEM
- ✅ `--sign-delegate-csr <csr.pem>` — Parent signs external CSR, outputs signed cert chain
- ✅ `--generate-delegate-csr <name>` — Child generates key + CSR for parent signing
- ✅ `--import-delegate-chain <name>` — Import signed chain for existing delegate key
- ✅ `--list-delegates` — List all delegate keys with permissions, expiry, fingerprint
- ✅ Shared flags: `--delegate-permissions`, `--delegate-key-type`, `--delegate-validity`, `--delegate-subject`, `--delegate-output`, `--delegate-chain`
- ✅ Unit tests (11 tests): positive + negative (wrong owner key, missing permission)
- ✅ Uses library's `fdo.VerifyDelegateChain`, `fdo.OIDPermitVoucherClaim`, `sqlite.AddDelegateKey`

**Files:**
- ✅ `delegate_command.go` — All delegate CLI commands
- ✅ `delegate_command_test.go` — Unit tests
- ✅ `main.go` — Flag registration + dispatch wiring

### 9. ✅ COMPLETED: PullAuth + DID Integration

**Status:** ✅ COMPLETED - Pull voucher service + DID document serving

**Implementation:**
- ✅ DID document serving (did:web) from owner key
- ✅ PullAuth server (challenge-response) with delegate chain validation
- ✅ Pull CLI client (`--pull-url`) for cron-based voucher pulling
- ✅ Config: `DIDConfig`, `PullServiceConfig` structs with defaults

**Files:**
- ✅ `did_setup.go`, `pull_service_setup.go`, `pull_voucher_store.go`, `pull_command.go`
- ✅ `config.go` — DID + PullService config additions

### 10. ✅ COMPLETED: BMO FSIM Delivery Modes (URL + Meta-URL)

**Status:** ✅ COMPLETED - URL and meta-URL delivery modes for fdo.bmo

**Implementation:**
- ✅ Config format extended: `bmo_files` entries support `type:file` (inline), `type:url:URL` (URL mode), `meta:URL` (meta-URL mode)
- ✅ New config fields: `bmo_tls_ca`, `bmo_expected_hash`, `bmo_meta_signer` for URL/meta options
- ✅ `parseBMOSpec()` helper parses all three formats
- ✅ `ownerModules()` dispatches to `AddImageURL()` / `AddImageMetaURL()` for non-inline entries
- ✅ `validateFiles()` skips `os.Stat` for URL/meta entries
- ✅ Config plumbing through `device_config.go`, `device_storage.go` (reflection + merge)
- ✅ Unit tests: 29 tests (parseBMOSpec, loaders, hash pipeline, COSE Sign1 verification)
- ✅ Integration tests: `bmo-url`, `bmo-delivery-nak`, `bmo-url-hash-positive`, `bmo-url-hash-negative`, `bmo-meta-sign-positive`, `bmo-meta-sign-negative`
- ✅ Positive tests: correct hash accepted, valid COSE Sign1 signature accepted
- ✅ Negative tests: wrong hash rejected, wrong signing key rejected, tampered signature rejected, garbage/empty keys rejected

**Files:**
- ✅ `bmo_delivery.go` — Spec parser + config loaders (NEW)
- ✅ `bmo_delivery_test.go` — Unit tests with positive + negative verification (NEW)
- ✅ `tests/bmo_test_helper/main.go` — COSE key + signed meta-payload generator for testing (NEW)
- ✅ `device_config.go`, `config.go`, `device_storage.go` — Config field additions
- ✅ `main.go` — ownerModules() + validateFiles() updates
- ✅ `tests/test_examples.sh` — Integration tests (6 BMO delivery/verification tests)

**Scope:** BMO only — `fdo.payload` does not define delivery modes per spec.

### 11. ✅ COMPLETED: FDOKeyAuth Push Receiver Migration

**Status:** ✅ COMPLETED - Voucher receiver now supports FDOKeyAuth (primary) + Bearer token (secondary)

**Implementation:**
- ✅ Replaced custom `VoucherReceiverHandler` (344 lines) with library `transfer.HTTPPushReceiver`
- ✅ Added `transfer.FDOKeyAuthServer` for push endpoint auth (`{endpoint}/auth/hello`, `{endpoint}/auth/prove`)
- ✅ Hybrid authenticator: FDOKeyAuth session tokens (primary), Bearer tokens (secondary fallback)
- ✅ New config fields: `auth_method` ("fdokeyauth"/"bearer"/"both"), `session_ttl`, `max_sessions`
- ✅ DID setup moved before voucher receiver + pull service (both need owner signing key)
- ✅ Fixed library renames: `PullAuthClient` → `FDOKeyAuthClient`, `PullAuthServer` → `FDOKeyAuthServer`
- ✅ Unit tests: 13 tests (pushTokenStore + buildPushAuthenticator — positive + negative)

**Files Modified:**
- ✅ `voucher_receiver_handler.go` — Rewritten: `setupVoucherReceiver()`, `buildPushAuthenticator()`, `pushTokenStore`
- ✅ `voucher_receiver_config.go` — Added `AuthMethod`, `SessionTTL`, `MaxSessions` fields
- ✅ `config.go` — Updated defaults for new VoucherReceiverConfig fields
- ✅ `main.go` — DID setup first, then `setupVoucherReceiver()`, then pull service
- ✅ `pull_command.go` — `PullAuthClient` → `FDOKeyAuthClient` field renames
- ✅ `pull_service_setup.go` — `PullAuthServer` → `FDOKeyAuthServer` field renames

**Files Added:**
- ✅ `voucher_receiver_handler_test.go` — 13 unit tests

### 12. ✅ COMPLETED (2026-12-18): Voucher receiver -> orchestrator voucher store, trusted manufacturers, DID base URL

**Status:** ✅ code + unit + integration tests (tests/test_voucher_forward.sh); not yet deployed

- ✅ `voucher_receiver.forward`: accepted vouchers POSTed as PEM text to an upstream store (Java FDO owner), Digest/Basic auth, status passed to the sender (400/409/413 as is, 401/403 -> 502, else 503); no local copy, no TO0 for forwarded vouchers; `fdo11_only`
- ✅ `validate_ownership` is now enforced (was only logged): last owner key must be one of our owner keys (403)
- ✅ Entry chain verified for every pushed voucher (400)
- ✅ Trusted manufacturer keys: sqlite `voucher_trusted_keys`, CLI `-add/-list/-delete-trusted-key` (PEM or did:key), `require_trusted_manufacturer` (voucher ManufacturerKey) and `require_trusted_supplier` (FDOKeyAuth caller key; Hello 404)
- ✅ `did.base_url`: did:web host without default port + https service URLs behind a TLS proxy (was `did:web:host%3A443` + `http://host:443/...`)
- ✅ go-fdo transfer (library, 22f7f75): receiver accepts PEM (spec) and CBOR, `*PushError` from Save sets the status; sender sends PEM
- [x] Trusted keys from a DID (did:web resolved, did:key) with stored `did` and `pull_url` (did:web FDOVoucherHolder); `did.resolver_insecure_tls` for lab did:web
- [ ] Pull vouchers from a trusted manufacturer's `pull_url` (FDOKeyAuth with our owner key, transfer.HTTPPullInitiator; feed through the receiver checks + forward). URL is stored, pulling not implemented yet
- [x] Admin API (`admin_api.token`; identity incl. did:key via go-fdo `did.FormatDIDKey`, trusted key CRUD) for gencompute-rp Administration -> FDO Voucher Exchange
- [x] Submodule -> go-fdo 22f7f75 (transfer PEM change; includes d644cb8 payload-status)

### 13. ✅ COMPLETED (2026-12-18): Owner-side status ("signs of life")

`device_config_provider.owner_status`: the service reports what it sees itself to
`<provider>/<guid>/status` (`source: owner`): firmware connected, nothing to install
(waiting), boot image / payload transfer progress, delivered / rejected. `owner_status.go`
(wraps the fdo.bmo / fdo.payload owner modules per session; ordered, non-blocking queue),
tests `owner_status_test.go` (real PayloadOwner driven through accept / refuse / fail,
small payloads silent, firmware session connected+waiting, disabled). Docs: CONFIGURATION.md
"Owner status". Open: TO1-seen and TO2-failed reports (need library events on the server
side); `voucher_receiver_e2e_test` is flaky (sqlite "database is locked" on trusted key
lookup, HTTP 500 instead of 403).

### 14. Secure onboarding: fdo.tpm-quote (2026-12-23; deployed eo2 p2-509a0b9-tq4, verified with an Acme VM)

- [x] `tpm_quote` device config (YAML `fsim.tpm_quote`, provider JSON `tpm_quote`): PCRs + enforce|audit (tpm_quote.go)
- [x] Module runs first; enforce fails TO2 before BMO/payload/credentials; refusals decided up front (device lacks the module, no voucher EK / baseline, bad config)
- [x] Result reported to the provider (phase `attestation`, ref `owner:attestation`)
- [x] Admin API `GET /api/v1/admin/vouchers/{guid}/tpm` (EK present, baseline PCRs/values)
- [x] Unit tests (decisions, report, provider JSON); go-fdo `tpm/tpmquote` has the simulator tests
- [x] go-fdo submodule -> ad8bff6 (fdo20-merge3: tpm-quote-demo merged + `tpm/tpmquote`)
- [x] Firmware session (offers fdo.bmo) is the gate; installer / in-OS sessions without fdo.tpm-quote are let through with a status line
- [ ] go-fdo-endpoint: tpmquote.Device so installer and in-OS sessions attest too; then refuse sessions that cannot attest
- [ ] Integration test (QEMU fdo-uefi + swtpm against this service with a provider config)
- [ ] TPM vendor CA anchor (config) for vouchers without PT_TPM_EK_CERT

## Medium Priority

### 3. Add Error Handling and Logging

**Enhancements Needed:**
- Add structured logging for voucher operations
- Better error messages for external command failures
- Timeout handling improvements
- Retry logic for external service calls
- Make sure all tests are executed in "run_all_tests.sh"
- Positive and negative tests (voucher rejected because bad token, bad owner, etc)

### 4. Add Configuration Validation

**Validations Needed:**
- Validate external command templates have required variables
- Check timeout values are reasonable
- Verify file paths exist for signing keys
- Validate PEM key formats

### 5. Add Unit Tests

**Test Coverage Needed:**
- External command executor tests
- Owner key service tests (mock external commands)
- Voucher upload service tests
- Configuration loading tests
- Integration tests with mock SQLite storage

## Low Priority

### 6. Performance Optimizations

**Potential Improvements:**
- Cache external command results
- Pool temporary files for voucher uploads
- Optimize voucher serialization
- Batch multiple voucher operations

### 7. Security Enhancements

**Security Considerations:**
- Validate external command paths to prevent injection
- Sanitize variable substitutions
- Add timeouts for all external operations
- Consider signing voucher uploads

## Notes

- Current implementation works for basic scenarios with GUID fallback
- External handlers can be tested with mock scripts
- Configuration system is ready for production use
- Privacy design (serial numbers not in vouchers) is implemented correctly

## go-fdo update (branch go-fdo-update, 2026-12-03)

- [x] go-fdo submodule moved from fb490d6 to fdo20-merge3 (de37ca0); submodule URL now https://github.com/bkgoodman/go-fdo.git (was a local path)
- [x] `RegisterBlob` → `RegisterBlobWithDelegate` (library API change)
- [x] `TestCoseSign1Verification_AppLevel`: sign via `fsim.SignMetaPayload` (library now requires the meta-payload COSE domain AAD)
- [x] Verified: quick-di (FDO 2.0, ec384) → voucher → this service → go-fdo-endpoint TO2 2.0: sysconfig, password credential, `pubkey_requests` (`device_info`) all OK; negative: unknown GUID refused
- [ ] Password credential (`password:admin:...`) arrives on the device with an empty `credential_id`
- [ ] Server log for a registered public key shows `credential_id=5 credential_type=0` (fields swapped)
- [ ] go-fdo-quick-di writes PEM label `FDO OWNERSHIP VOUCHER`; go-fdo's parser only accepts `OWNERSHIP VOUCHER` (fix one side) -> fixing quick-di (spec: `OWNERSHIP VOUCHER`), voucher-exchange step 3
- [ ] tests/run_all_tests.sh and tests/test_*.sh hard-code `/home/windsurf/...`; test_e2e_integration.sh paths are now overridable (defaults: sibling repos) but go-fdo-manufacturing-station's go-fdo is too old for current clients (DI DeviceMfgInfo field count)
- [ ] Repo tracks built binaries and DBs (fdo-onboarding-service, fdo-manufacturing-station*, fdo.db, manufacturing.db); untrack
- [ ] shellcheck not installed on devvm
- [x] Event webhook (`event_webhook`, event_webhook.go): TO2 Completed/Failed with GUID, serial, registered credentials; unit tests + local integration (hook receiver got the TO2 Completed body with device_info)
- [ ] go-fdo emits TO2 events client-side only; server-side TO2Completed comes from the app (NextModule end). Consider emitting server-side events in the library
- [ ] Webhook delivery: no retry/queue
- [x] Device config provider (`device_config_provider`, device_config_provider.go): per-device sysconfig/credentials/pubkey_requests/inline payloads fetched at TO2; unit tests
- [ ] go-fdo fsim `ProvisionedCredential` has only an int `CredentialID`; owner sends it as both credential id (-1, should be a string) and type (-2) (credentials_owner.go). Needs a library fix (string ID + Type)
- [ ] `credentials:` entries of type `ssh-key` are documented but the code `log.Fatalf`s on unknown types (crashes the server during TO2); bad payload/credential specs in ownerModules generally use log.Fatalf
- [x] (2026-12-16) Payload/BMO hash in-request: go-fdo hashed each inline artifact when sending payload-begin inside the TO2 request (3.9 GB ISO > 60 s, gateway 504). Now the SHA-256 is recorded at download (`<file>.sha256`, existing cache entries hashed in the background, prefetch waits for it) and pinned with `PayloadOwner`/`BMOOwner.SetLastExpectedHash` (go-fdo ff3c546). Unit tests: TestArtifacts_DownloadRecordsSHA256, TestArtifacts_HashForExistingCacheEntry
