# Configuration Guide

This guide covers all configuration options for the FDO Onboarding Service.

The configuration has two main concerns:

1. **Server settings** — How the service itself runs (network, database, keys, voucher transfer, etc.)
2. **Device onboarding settings** — What gets configured on each device during onboarding (hostnames, credentials, firmware, WiFi, etc.)

Device onboarding settings use a three-level hierarchy: **Global defaults** → **Group templates** → **Per-device overrides**. This is covered in detail in [Device Onboarding Settings](#device-onboarding-settings).

## Table of Contents

- [Server Configuration](#server-configuration)
- [Device Onboarding Settings](#device-onboarding-settings)
- [Device Storage & Templates](#device-storage--templates)
- [Voucher Source](#voucher-source)
- [Device Config Provider](#device-config-provider)
- [Event Webhook](#event-webhook)
- [Voucher Receiver (Push)](#voucher-receiver-push)
- [Pull Service](#pull-service)
- [DID Configuration](#did-configuration)
- [TO0 Configuration](#to0-configuration)
- [Quick Examples](#quick-examples)
- [Troubleshooting](#troubleshooting)

---

## Server Configuration

The main configuration file is `config.yaml`. This section covers everything
**except** device onboarding settings, which are documented separately below.

```yaml
# Basic server settings
debug: false
fdo_version: 101                  # 101 for FDO 1.01, 200 for FDO 2.0

# Server network settings
server:
  addr: "localhost:8080"           # Server bind address
  ext_addr: "localhost:8080"       # External address (for DID discovery, etc.)
  use_tls: false                   # Enable TLS
  insecure_tls: false              # Skip TLS verification (testing only)

# Database settings
database:
  path: "fdo.db"                   # SQLite database file
  password: ""                     # Optional database encryption password

# Manufacturing / owner key settings
manufacturing:
  init_keys_if_missing: true       # Auto-generate owner keys on first run
  device_ca_key_type: "ec384"      # Device CA key type (ec256, ec384, ec521)
  owner_key_type: "ec384"          # Owner key type (ec256, ec384, ec521)
  generate_certificates: true      # Generate device certificates during DI
  first_time_init: false           # Force first-time initialization

# Rendezvous servers (devices contact these to find us)
rendezvous:
  entries:
    - host: "127.0.0.1"
      port: 8080
      scheme: "http"

# Device storage — where vouchers and device configs live on disk
device_storage:
  voucher_dir: "vouchers"          # Directory for .fdoov voucher files
  config_dir: "configs"            # Directory for group/device config files
  delete_after_onboard: false      # Remove voucher file after successful onboard
  cache_configs: false             # Cache parsed configs in database

# Voucher management
voucher_management:
  persist_to_db: true              # Store vouchers in database
  reuse_credential: true           # Allow device to re-onboard with same credential
  voucher_signing:
    mode: ""                       # Voucher signing mode (advanced)

# TO0 (rendezvous registration)
to0:
  delay: 0                         # Delay before TO0 registration (seconds)
  bypass: false                    # Bypass TO0 entirely (testing only)
  replacement_policy: "allow-any"  # Device replacement policy
  rv_filter:                       # See "TO0 Configuration" section below
    mode: "allow_all"
    max_attempts: 3
    retry_interval: "30s"
    allow: []
    deny: []

# Delegate certificates
delegate:
  onboard: false                   # Accept delegate certs for onboarding
  rv: false                        # Accept delegate certs for rendezvous

# Voucher receiver (accept pushed vouchers via HTTP)
voucher_receiver:
  enabled: false                   # See "Voucher Receiver (Push)" section below
  endpoint: "/api/v1/vouchers"
  auth_method: "both"
  global_token: ""
  validate_ownership: true
  require_auth: true
  session_ttl: "5m"
  max_sessions: 100

# DID document serving
did:
  host: ""                         # See "DID Configuration" section below
  path: ""
  serve_document: true
  key_type: "ec384"

# Pull service (allow others to pull vouchers from us)
pull_service:
  enabled: false                   # See "Pull Service" section below
  session_ttl: "60s"
  max_sessions: 1000
  token_ttl: "1h"
  reveal_voucher_existence: false

# Global device onboarding defaults (see next section)
# fsim:
#   sysconfig: [...]
#   credentials: [...]
#   ... etc.
```

> **Note:** The `fsim:` block at the bottom of `config.yaml` defines **global
> default** device onboarding settings. Every device inherits these unless
> overridden by a group template or per-device config. See the next section for
> a full explanation.

---

## Device Onboarding Settings

When a device connects and completes the FDO protocol (TO2), the onboarding
service delivers a set of configuration instructions to the device over an
encrypted channel. These instructions tell the device things like:

- What hostname and timezone to use
- What user accounts and credentials to create
- What files or firmware to download and install
- How to configure WiFi

In the YAML config files, all of these settings live under a key called
**`fsim`** (short for "FDO Service Info Modules" — the protocol's name for
these configuration packages). You don't need to know the protocol details;
just think of `fsim` as **"the stuff we send to the device."**

### Where `fsim` Can Appear

The `fsim` block can appear in **three places**, forming a hierarchy:

| Level | File | Purpose |
|-------|------|---------|
| **Global** | `config.yaml` | Default settings for **all** devices |
| **Group** | `configs/groups/{name}.yaml` | Shared settings for a class of devices |
| **Device** | `configs/devices/{GUID}.yaml` | Settings for one specific device |

Settings merge from top to bottom. A device gets the union of all three
levels, with more-specific levels overriding less-specific ones. See
[Configuration Merging Rules](#configuration-merging-rules) for details.

### Field Reference

Below is every field that can appear inside an `fsim:` block, with a
description of what it does.

#### System Configuration

```yaml
fsim:
  sysconfig:
    - "hostname=my-device"
    - "timezone=America/New_York"
    - "ssh_enabled=true"
    - "selinux=enforcing"
```

Sets key=value system parameters on the device. Each entry is a string in
`key=value` format. The device's FDO client interprets these and applies them
(e.g., setting the hostname, enabling SSH, etc.).

#### Credentials

```yaml
fsim:
  credentials:
    - "password:admin:secret123"
    - "password:root:rootpass"
    - "ssh-key:admin:ssh-rsa AAAAB3NzaC1yc2E..."
    - "x509:device:-----BEGIN CERTIFICATE-----..."
```

Creates user accounts, passwords, SSH keys, or X.509 certificates on the
device. Format: `type:identity:value`.

- **`password:user:pass`** — Set password for a user account
- **`ssh-key:user:key`** — Install an SSH public key for a user
- **`x509:name:cert`** — Install an X.509 certificate

#### Public Key Requests

```yaml
fsim:
  pubkey_requests:
    - "ssh-rsa:admin-ssh-key"
    - "ssh-rsa:backup-key:https://backup.example.com"
```

Asks the device to **generate** a key pair and send the public key back.
Format: `type:credential_id[:endpoint_url]`. Useful for bootstrapping SSH
access — the device creates the key and reports it back so you can trust it.

#### File Downloads (Server → Device)

```yaml
fsim:
  downloads:
    - src: "configs/files/agent.tar.gz"
      dst: "/tmp/agent.tar.gz"
```

Sends files from the onboarding server to the device. Each entry specifies a
local source path and a destination path on the device.

#### File Uploads (Device → Server)

```yaml
fsim:
  uploads:
    - "/etc/machine-id"
    - "/var/log/install.log"
  upload_dir: "/var/fdo/uploads"
```

Requests files **from** the device. The server saves them to `upload_dir`.

#### HTTP Downloads

```yaml
fsim:
  wgets:
    - url: "https://example.com/bootstrap.sh"
      dst: "/tmp/bootstrap.sh"
```

Tells the device to download files from URLs (the device fetches them
directly, not via the onboarding server).

#### Payload Files

```yaml
fsim:
  # Single payload (simple case)
  payload_file: "configs/payloads/setup.sh"
  payload_mime: "application/x-sh"

  # Multiple payloads
  payload_files:
    - type: "file"
      path: "configs/payloads/setup.sh"
      mime: "application/x-sh"
    - type: "file"
      path: "configs/payloads/config.json"
      mime: "application/json"
```

Sends payload files to the device with MIME type metadata. The device's FDO
client decides how to handle each payload based on its MIME type (e.g., run a
shell script, apply a JSON config, etc.).

#### BMO (Bare Metal Onboarding)

```yaml
fsim:
  # Single BMO image (simple case)
  bmo_file: "configs/bmo/firmware.bin"
  bmo_image_type: "application/x-bmo"

  # Multiple BMO images with delivery options
  bmo_files:
    # Inline: send the file directly over the FDO channel
    - type: "file"
      path: "configs/bmo/firmware.bin"
      image_type: "application/x-bmo"

    # URL: device downloads from a URL; server provides expected hash
    - type: "url:https://updates.example.com/firmware.bin"
      bmo_tls_ca: "configs/certs/update-ca.pem"
      bmo_expected_hash: "sha256:a1b2c3d4e5f6..."

    # Meta-URL: device downloads a signed manifest, then fetches the image
    - type: "meta:https://updates.example.com/firmware-meta.json"
      bmo_tls_ca: "configs/certs/update-ca.pem"
      bmo_meta_signer: "configs/keys/update-signer.pem"
```

Delivers firmware or disk images for bare-metal provisioning. Three delivery
modes:

- **Inline (`file`)** — Image sent directly through the encrypted FDO channel
- **URL (`url:...`)** — Device downloads from a URL; `bmo_expected_hash` lets the device verify integrity
- **Meta-URL (`meta:...`)** — Device downloads a COSE-signed manifest; `bmo_meta_signer` is the public key to verify the signature

#### WiFi Configuration

```yaml
fsim:
  wifi_config_file: "configs/wifi/office.conf"
  single_sided_wifi: false
```

- **`wifi_config_file`** — Path to a WiFi configuration file to apply on the device
- **`single_sided_wifi`** — If `true`, configure WiFi without waiting for device confirmation

#### Secure Onboarding (TPM attestation, `fdo.tpm-quote`)

```yaml
fsim:
  tpm_quote:
    pcrs: [0, 2, 7]     # SHA-256 PCRs to quote and compare with the voucher baseline
    mode: enforce       # enforce (default) or audit
```

When `tpm_quote` is set, `fdo.tpm-quote` runs before every other module.
The device proves with a fresh TPM quote that it holds the voucher's Device
Key in the TPM whose EK the manufacturer recorded in the voucher
(`PT_TPM_EK_CERT`, OVEExtraInfo key 14). The selected PCRs are then compared
with the manufacturer's baseline (`PT_TPM_QUOTE`, key 16), for example from
go-fdo-quick-di `-tpm-record-pcrs`. The checks are in the go-fdo package
`tpm/tpmquote`.

- **`enforce`**: TO2 fails before any boot image, payload or credential is
  sent if any of the following holds:
  - the device does not support the module;
  - the voucher has no EK or no baseline;
  - a check fails;
  - a selected PCR differs from the baseline or isn't recorded in it.

  The device retries later.
- **`audit`**: the result is reported and onboarding continues. Without a
  baseline, the evidence is only verified, not compared.

The result goes to the device config provider as a status report: phase
`attestation`, source `owner`, ref `owner:attestation`. State is `failed`
when an enforced check refuses the device. The report carries an
`attestation` object with `passed`, `verified`, `mode`, `pcrs`, `values`,
`mismatched`, `unrecorded` and `error`. The provider sets this per device as
`"tpm_quote": {"pcrs": [...], "mode": "..."}`. The admin API's
`GET /api/v1/admin/vouchers/{guid}/tpm` shows what the voucher records.

#### Miscellaneous

```yaml
fsim:
  command_date: false
```

- **`command_date`** — If `true`, sync the device's clock during onboarding

### Global Defaults Example

In your main `config.yaml`, the `fsim` section sets the **defaults that every
device inherits** unless overridden:

```yaml
# config.yaml
fsim:
  sysconfig:
    - "timezone=UTC"
    - "ssh_enabled=true"
  credentials:
    - "password:admin:default-admin-pass"
  command_date: true
```

With this configuration, every device that onboards will get UTC timezone,
SSH enabled, the default admin password, and a clock sync — unless a group
template or device-specific config overrides those values.

---

## Device Storage & Templates

### Directory Structure

```text
vouchers/                          # Voucher files (by GUID)
  └── {GUID}.fdoov

configs/
├── groups/                        # Group templates
│   ├── fedora.yaml
│   ├── raspberry-pi.yaml
│   └── industrial.yaml
└── devices/                       # Per-device configs
    ├── example-device-template.yaml
    ├── abc123def456.yaml
    └── def456abc123.yaml
```

### Configuration Hierarchy

When a device onboards, its configuration is assembled by merging three levels:

```text
┌─────────────────────────────────────────────┐
│  config.yaml  →  fsim: { ... }              │  Level 1: Global defaults
├─────────────────────────────────────────────┤
│  configs/groups/fedora.yaml → fsim: { ... } │  Level 2: Group template
├─────────────────────────────────────────────┤
│  configs/devices/{GUID}.yaml → fsim: { ... }│  Level 3: Device overrides
└─────────────────────────────────────────────┘
         ↓ merge ↓
   Final configuration delivered to device
```

More-specific levels take priority. A device config overrides a group
template, which overrides the global defaults.

### Configuration Merging Rules

**Arrays** (downloads, uploads, credentials, payload_files, etc.):
Concatenated from all levels. The device receives entries from global + group
+ device configs combined.

**Scalars** (upload_dir, wifi_config_file, command_date, etc.):
Overridden. Device value wins over group, group wins over global.

**Key-value pairs** (sysconfig entries):
Overridden by key. If global sets `timezone=UTC` and the device sets
`timezone=America/New_York`, the device gets `America/New_York`.

### Group Template Example

`configs/groups/fedora.yaml`:

```yaml
group_name: "fedora"
description: "Fedora Workstation systems"

fsim:
  sysconfig:
    - "selinux=enforcing"
    - "firewalld=enabled"
    - "package_manager=dnf"
    - "timezone=UTC"

  credentials:
    - "password:admin:fedora-admin-pass"
    - "password:root:fedora-root-pass"

  payload_files:
    - type: "file"
      path: "configs/payloads/fedora-setup.sh"
      mime: "application/x-sh"

  wifi_config_file: "configs/wifi/fedora-wifi.conf"
```

### Device Config Example

`configs/devices/abc123def456.yaml`:

```yaml
group: "fedora"                    # Inherit from the fedora group template

fsim:
  sysconfig:
    - "hostname=fedora-device-001"
    - "ip_address=192.168.1.100"
    - "timezone=America/New_York"  # Overrides group's UTC

  credentials:
    - "password:operator:device-pass-123"

  bmo_files:
    - type: "url:https://updates.example.com/firmware.bin"
      bmo_expected_hash: "sha256:a1b2c3d4..."
```

**What this device actually receives** (merged result):

| Setting | Value | Source |
|---------|-------|--------|
| `timezone` | `America/New_York` | Device (overrides group) |
| `hostname` | `fedora-device-001` | Device |
| `ip_address` | `192.168.1.100` | Device |
| `selinux` | `enforcing` | Group |
| `firewalld` | `enabled` | Group |
| `package_manager` | `dnf` | Group |
| `ssh_enabled` | `true` | Global (if set) |
| credentials | All three combined | Device + Group + Global |
| firmware | URL delivery | Device |
| payload | fedora-setup.sh | Group |

### Creating a New Device Config

1. Copy the template:
   ```bash
   cp configs/devices/example-device-template.yaml configs/devices/{GUID}.yaml
   ```
2. Set the `group:` field to reference a group template (optional)
3. Add or override any `fsim:` settings for this specific device

---

## Voucher Source

Optional shared voucher store, consulted when a device's voucher is neither in the local
database nor in `voucher_dir`. The fetched voucher is cached locally.

```yaml
voucher_source:
  url: "http://fido-owner.example/api/v1/owner/vouchers"  # GET <url>/<guid>
  guid_form: uuid          # hex (default) or uuid (8-4-4-4-12)
  username: apiUser        # HTTP Digest or Basic (optional)
  password: "..."
  timeout: 15s
```

The response may be the voucher (PEM/CBOR) or JSON with a `voucher` or `voucherData` text field (the DAP Java FDO owner returns `voucherData`). HTTP 404 = no voucher.

## Device Config Provider

Optional. At TO2 the service asks an external management service for per-device
settings and appends them to the file-based configuration (device → group → global).

```yaml
device_config_provider:
  url: "http://inventory.example/fdo-config"   # GET <url>/<guid hex>; empty = disabled
  token: "shared-secret"                        # Authorization: Bearer <token>
  timeout: 10s
  owner_status: false                           # also send this service's own status reports (below)
```

Response (all fields optional; HTTP 404 = nothing for this device):

```json
{"sysconfig":["hostname=edge-01"],
 "credentials":["password:admin:admin:s3cret"],
 "pubkey_requests":["ssh-ed25519:device_info"],
 "payloads":[{"mime":"application/vnd.fdo.ssh-authorized-keys","name":"authorized_keys","data":"<base64>"}],
 "bmo_files":["meta:https://images.example/ubuntu.meta"],
 "bmo_expected_hash":"<hex sha256, url mode>",
 "bmo_meta_signer_pem":"-----BEGIN PUBLIC KEY-----...",
 "bmo_tls_ca_pem":"-----BEGIN CERTIFICATE-----..."}
```

`artifacts` are files the service downloads (with the provider token, verified by `sha256`; `cache_key` marks immutable content without a hash), cached in
`device_config_provider.cache_dir`, default `<database dir>/artifacts`) and delivers inline:
`{"fsim":"bmo","mime":"application/x-uefi-image","name":"ubuntu.efi","url":"...","sha256":"..."}` or
`"fsim":"payload"` (e.g. the installer ISO). Artifacts are never downloaded inside a TO2 request: an artifact that is not cached yet is
downloaded in the background and the device onboards without the artifacts that time. The
provider can warm the cache ahead of time with `POST /api/v1/device-config/<guid>/prefetch`
(same bearer token), which returns `{"pending": [...]}`. Each cached file's SHA-256 is recorded next to it
(`<file>.sha256`) and sent as the `payload-begin` / `image-begin` hash, so a TO2 request never reads and hashes a
whole multi-GB file; files cached without a record get it computed in the background (prefetch lists them as
`<name> (sha256)` until done; a TO2 request in the meantime falls back to hashing in-request). Device diagnostic logs (`fdo.payload` `*-log`) are POSTed to
`<url>/<guid>/log` as JSON (`payload_name`, `source`, `outcome`, `data` base64, ...).

`bmo_*` replace the file-based BMO settings for that device; only URL (`type:url:URL`) and
meta (`meta:URL`) delivery are accepted from the provider (no inline files).

`payloads` are sent with `fdo.payload` (RequireAck). On provider errors the service logs a
warning and falls back to the global configuration.

Device status reports (`fdo.payload` `payload-status`) are POSTed to `<url>/<guid>/status`
as JSON (`phase`, `state`, `message`, `ref`, `progress: {done, total, unit}`).

### Owner status (signs of life)

With `owner_status: true` the service also POSTs its **own** status reports to
`<url>/<guid>/status`, marked `"source": "owner"`, for what it sees before (or without) any
report from the device:

| `phase` | When | `ref` |
| --- | --- | --- |
| `connected` | A firmware FDO client connected (the session offers `fdo.bmo`) | `owner:session` |
| `nothing-to-install` | That firmware session ended without a boot image (no OS assigned, or the provider no longer offers it because it is installed) | `owner:session` |
| `delivering` | A boot image or payload of at least 1 MiB is being sent; `progress` in bytes, every 10% or 15 s, from the first data chunk (a payload the device refuses, e.g. in a report-only session, produces nothing) | `owner:bmo:<name>` / `owner:payload:<name>` |
| `delivered` | The device's `image-result` / `payload-result` (`state: failed` if it failed) | same as `delivering` |

A receiver can replace the newest report with a newer one of the same `ref` (progress) instead
of keeping each. Reports are queued and sent in order by a background goroutine, so a slow
provider never delays the TO2 session (a full queue drops reports).

## Event Webhook

Optional. POSTs selected FDO events as JSON to an external management service
(inventory, RP, monitoring), so it can track devices without reading logs.

```yaml
event_webhook:
  url: "http://inventory.example/fdo-events"   # empty/absent = disabled
  token: "shared-secret"                         # sent as Authorization: Bearer <token>
  timeout: 10s                                   # per request (default 10s)
  events: ["TO2 Completed", "TO2 Failed"]        # event names (default shown)
```

Body:

```json
{"event":"TO2 Completed","timestamp":"...","guid":"40cb7d72...","protocol_version":200,
 "serial":"SVCTAG-1","model":"",
 "credentials":[{"id":"device_info","type":5,"data":"<base64>"}]}
```

- `serial` / `model` come from the voucher upload (`voucher_receiver`, form fields `serial`, `model`), if known.
- `credentials` lists what the device registered through `fdo.credentials` (public keys, `device_info`) during that TO2.
- `device` (TO2 Completed) is the devmod the device reported: os, arch, version, device, serial, bin, modules.
- "TO2 Completed" is sent by the server when the last owner ServiceInfo module finishes (go-fdo itself emits TO2 events only on the client side).
- Delivery is asynchronous and best-effort (one attempt, errors logged).

## Voucher Receiver (Push)

Accept vouchers pushed from manufacturing systems via HTTP, using FDOKeyAuth
(cryptographic challenge-response) or Bearer token authentication.

```yaml
voucher_receiver:
  enabled: true                    # Enable the receiver
  endpoint: "/api/v1/vouchers"     # HTTP endpoint path

  # Authentication method
  auth_method: "both"              # Options:
                                   #   "fdokeyauth" — Cryptographic auth only
                                   #   "bearer"     — Static bearer tokens only
                                   #   "both"       — FDOKeyAuth primary, bearer fallback

  # Bearer token settings
  global_token: "secret-token"     # Optional static bearer token
  require_auth: true               # Require authentication (disable for testing)

  # Voucher checks (each failure is 403 to the sender; a broken entry chain is 400)
  validate_ownership: true         # Last owner key must be one of this service's owner keys
  require_trusted_previous_owner: false  # Recommended: the key that signed the voucher over to us
                                   # (our supplier) must be a trusted key (see below)
  require_trusted_manufacturer: false  # Voucher ManufacturerKey must be a trusted key (not
                                   # recommended: trust the supplier, not the factory)
  require_trusted_supplier: false  # FDOKeyAuth only for trusted keys (Hello answers 404 otherwise);
                                   # static bearer tokens are not affected

  # FDOKeyAuth settings
  session_ttl: "5m"                # Session token lifetime after handshake
  max_sessions: 100                # Max concurrent FDOKeyAuth sessions

  # Forward accepted vouchers to another voucher store instead of voucher_dir
  forward:
    url: ""                        # e.g. http://fido-owner.dell-orchestrator.svc.cluster.local/api/v1/owner/vouchers
    username: ""                   # HTTP Digest or Basic credentials
    password: ""
    uploading_user: "voucher-receiver"  # Uploading-User header (FDO owner audit)
    fdo11_only: false              # Refuse non-1.1-format vouchers before forwarding (the Java FDO owner reads 1.1 only)
    timeout: "30s"
```

### Voucher format

The `voucher` form file is PEM (`-----BEGIN OWNERSHIP VOUCHER-----`, required by
the Voucher Transfer spec) or raw CBOR. Other PEM block types (e.g. `FDO OWNERSHIP
VOUCHER`) are rejected with 400. Every voucher's entry chain is verified (each
entry signed by the previous owner, starting with the ManufacturerKey).

### Forwarding

With `forward.url` set, an accepted voucher is POSTed as PEM text
(`Content-Type: text/plain`) to the upstream store, which then owns it (this
service does not keep a copy or run TO0 for it; it fetches it on demand through
`voucher_source`). The upstream answer is passed to the sender: 2xx = 200,
400/409/413 as is, 401/403 (our credentials) = 502, other errors or no
connection = 503. On the orchestrator the upstream is the Java FDO owner, so a
pushed voucher goes through the normal import flow (ResourceConfig match, RP
pre-accept callback, inventory, TO0).

### Trusted Supplier (Manufacturer) Keys

**Trust who the voucher came from, not who made the device.** With
`require_trusted_previous_owner`, a voucher is accepted only if the key that
signed it over to this service (the previous owner: the signer of the last
entry, or the ManufacturerKey of a single-entry voucher) is in the trusted
list. How the supplier built the device (its factories, factory keys that may
be ephemeral per device, an HSM it replaced, a contract manufacturer) is the
supplier's business: it signs a device over only when it trusts where the
device came from. `require_trusted_manufacturer` instead checks the voucher's
ManufacturerKey and breaks as soon as the supplier changes or rotates its
factory keys; keep it off for owners that receive from suppliers.

Keys are matched by their FDO fingerprint (SHA-256), so the same key matches
whatever encoding the voucher uses (X509, X5Chain, COSE). The list is read on
every request; changes apply without a restart.

```bash
# Add (PEM public key or certificate file, a did:key, or a did:web: resolved; its
# FDOVoucherHolder service is stored as the manufacturer's pull URL)
./fdo-onboarding-service -add-trusted-key "Acme=acme-mfg-pub.pem"
./fdo-onboarding-service -add-trusted-key "Acme=did:key:z82Lk..."
./fdo-onboarding-service -add-trusted-key "Acme=did:web:mfg.acme.example"

# List / delete (by fingerprint)
./fdo-onboarding-service -list-trusted-keys
./fdo-onboarding-service -delete-trusted-key <fingerprint>
```

### FDOKeyAuth Endpoints

When `auth_method` includes "fdokeyauth", these endpoints are registered:

- `{endpoint}/auth/hello` — FDOKeyAuth hello (start handshake)
- `{endpoint}/auth/prove` — FDOKeyAuth prove (complete handshake)

After a successful handshake, the caller receives a session token to use as
a Bearer token for the actual voucher push.

### Bearer Token Management

```bash
# Add a token (expires in 24 hours)
./fdo-onboarding-service -add-receiver-token "mfg-system-1 Manufacturing System A 24"

# Add a permanent token (never expires)
./fdo-onboarding-service -add-receiver-token "permanent-token Test system 0"

# List all tokens
./fdo-onboarding-service -list-receiver-tokens

# Delete a token
./fdo-onboarding-service -delete-receiver-token "mfg-system-1"
```

### Admin API (management UI)

```yaml
admin_api:
  token: ""                        # Bearer token; empty = disabled. Keep /api/v1/admin/ cluster-internal.
```

- `GET /api/v1/admin/voucher-exchange` — what manufacturers need: `push_url`, `auth_hello_url`,
  `did_key`, `did_web`, `did_web_document_url`, `owner_key_pem`, `owner_key_fingerprint` (FDO),
  `owner_key_spki_sha256` (SHA-256 of the DER SubjectPublicKeyInfo, as openssl), plus the
  receiver policy (`require_trusted_manufacturer`, `forwarding`, ...) and `trusted_key_count`
- `GET /api/v1/admin/trusted-keys` — `{"keys": [{fingerprint, name, public_key, did, pull_url, spki_sha256, created_at}]}`
- `POST /api/v1/admin/trusted-keys` — `{"name", "did" (did:web or did:key), "public_key" (PEM or did:key),
  "pull_url"}` → 201. A DID and a key must name the same key; a did:web's FDOVoucherHolder becomes `pull_url`;
  without `name` the DID document's name (`fido-device-onboarding.name`) is used (400 if it has none)
- `GET /api/v1/admin/vouchers/{guid}` — `{guid, serial, model, order, reference}` recorded when the voucher was received (`order` / `reference`: the supplier's push form fields, its order number and the purchaser's reference)
  (push form fields / voucher_source); 404 if none
- `GET /api/v1/admin/resolve-did?did=...` — `{did, name, spki_sha256, push_url, pull_url}` of a did:web or
  did:key (`name` empty if the document has none), to pre-fill an add form
- `DELETE /api/v1/admin/trusted-keys/{fingerprint}` → 204 (404 if unknown)
- `POST /api/v1/admin/trusted-keys/{fingerprint}/pull` — pull vouchers from the manufacturer's `pull_url`:
  not implemented yet (501; 400 without a pull URL)

---

## Pull Service

Allow other FDO services to pull vouchers from this server using FDOKeyAuth.

```yaml
pull_service:
  enabled: true                    # Enable pull service
  session_ttl: "60s"               # FDOKeyAuth session TTL
  max_sessions: 1000               # Max concurrent sessions
  token_ttl: "1h"                  # Pull token lifetime
  reveal_voucher_existence: false  # If true, disclose voucher count in handshake
```

### Pull Client Usage

```bash
# Pull vouchers using a key file
./fdo-onboarding-service -pull-url https://holder.example.com -pull-key owner.pem

# Pull using DID discovery
./fdo-onboarding-service -pull-did did:web:holder.example.com -pull-key owner.pem

# Pull with delegate certificates
./fdo-onboarding-service -pull-url https://holder.example.com \
  -pull-owner-pub owner-pub.pem \
  -pull-delegate-key site1.pem \
  -pull-delegate-chain site1-chain.pem
```

---

## DID Configuration

Serve a DID document so other services can discover this server's public key
and service endpoints.

```yaml
did:
  host: ""                         # Override the did:web host (default: from base_url, else server.ext_addr)
  resolver_insecure_tls: false     # Resolve manufacturers' did:web without TLS certificate checks (lab only)
  base_url: ""                     # Public base URL clients use, e.g. "https://192.168.200.29" behind a TLS
                                   # proxy: did:web host (default port dropped) and the service URLs in the document
  path: ""                         # DID document path (default: /.well-known/did.json)
  serve_document: true             # Enable DID document serving
  key_type: "ec384"                # Key type (ec256, ec384, ec521)
  name: ""                         # Optional display name, e.g. "Acme Machines" (fido-device-onboarding.name)
```

The DID document advertises:

- **FDOVoucherRecipient** endpoint — where to push vouchers
- **FDOVoucherHolder** endpoint — where to pull vouchers
- **Public key** — for FDOKeyAuth signature verification
- **Name** (`did.name`, optional) — `"fido-device-onboarding": {"name": ...}`; services that enroll
  this DID (e.g. as a trusted manufacturer) pre-fill the name from it

---

## TO0 Configuration

Control how this service registers itself with rendezvous servers so devices
can find it.

```yaml
to0:
  delay: 0                         # Delay before registration (seconds)
  bypass: false                    # Skip registration entirely (testing only)
  replacement_policy: "allow-any"  # Device replacement policy

  # Rendezvous filtering — control which RV servers to register with
  rv_filter:
    mode: "allow_all"              # Filter mode:
                                   #   "allow_all"      — All except deny list
                                   #   "allow_list"     — Only allow list
                                   #   "allow_list_warn"— Only allow list, log skipped
    max_attempts: 3                # Max retry attempts (0 = infinite)
    retry_interval: "30s"          # Time between retries

    allow:                         # Servers to register with
      - host: "rv.local"
        port: 8080
        scheme: "http"

    deny:                          # Servers to skip
      - host: "rv-cloud.vendor.com"
```

---

## Quick Examples

### Minimal Development Setup

```yaml
debug: true
server:
  addr: "localhost:8080"
  ext_addr: "localhost:8080"
database:
  path: "test.db"
manufacturing:
  init_keys_if_missing: true
device_storage:
  voucher_dir: "vouchers"
  config_dir: "configs"
fsim:
  sysconfig:
    - "timezone=UTC"
  command_date: true
```

### Production Setup with FDOKeyAuth

```yaml
debug: false
server:
  addr: "0.0.0.0:8443"
  ext_addr: "onboarding.example.com:8443"
  use_tls: true
database:
  path: "/var/lib/fdo/fdo.db"
  password: "${FDO_DB_PASSWORD}"
manufacturing:
  init_keys_if_missing: false
device_storage:
  voucher_dir: "/var/lib/fdo/vouchers"
  config_dir: "/etc/fdo/configs"
  delete_after_onboard: true
voucher_receiver:
  enabled: true
  endpoint: "/api/v1/vouchers"
  auth_method: "fdokeyauth"
  validate_ownership: true
  require_auth: true
did:
  serve_document: true
pull_service:
  enabled: true
fsim:
  sysconfig:
    - "timezone=UTC"
    - "ssh_enabled=true"
  credentials:
    - "password:admin:production-default-pass"
  command_date: true
```

---

## Environment Variables

Some configuration values support environment variable substitution:

```yaml
database:
  password: "${FDO_DB_PASSWORD}"
server:
  addr: "${FDO_SERVER_ADDR:0.0.0.0:8080}"
```

---

## Configuration Validation

The service validates configuration on startup:

- Required files and directories must exist
- TLS certificates are validated if TLS is enabled
- PEM key formats are verified
- Network addresses are checked

---

## Troubleshooting

### Common Issues

1. **Config not found** — Ensure `config.yaml` exists and is readable
2. **Permission errors** — Check file permissions for voucher/config directories
3. **TLS errors** — Verify certificate paths and formats
4. **Database errors** — Ensure database directory is writable

### Debug Mode

```bash
./fdo-onboarding-service -config config.yaml -debug
```

### Test Configuration Without Starting

```bash
./fdo-onboarding-service -config config.yaml -init-only
```
