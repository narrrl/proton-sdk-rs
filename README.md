# proton-sdk-rs

[![CI](https://github.com/narrrl/proton-sdk-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/narrrl/proton-sdk-rs/actions/workflows/ci.yml)
[![Crates.io (proton-sdk)](https://img.shields.io/crates/v/proton-sdk.svg?label=proton-sdk)](https://crates.io/crates/proton-sdk)
[![Crates.io (proton-drive-rs)](https://img.shields.io/crates/v/proton-drive-rs.svg?label=proton-drive-rs)](https://crates.io/crates/proton-drive-rs)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Rust: 1.96+](https://img.shields.io/badge/rust-1.96%2B-orange.svg)](https://github.com/narrrl/proton-sdk-rs)
[![Dependency Status](https://deps.rs/repo/github/narrrl/proton-sdk-rs/status.svg)](https://deps.rs/repo/github/narrrl/proton-sdk-rs)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](https://github.com/narrrl/proton-sdk-rs)

A pure-Rust reimplementation of the [Proton Drive SDK](https://github.com/ProtonDriveApps/sdk).

This repository contains a set of crates that replicate the functionality of the official Proton SDKs. Rather than relying on FFI bindings to the official C# NativeAOT core, `proton-sdk-rs` is a **pure-Rust** implementation. It communicates directly with the Proton Drive API over HTTPS, performs all OpenPGP cryptographic operations natively using the [`pgp` (rPGP)](https://crates.io/crates/pgp) crate, and provides an async, developer-friendly interface.

> [!NOTE]
> This is an unofficial, third-party project and is not affiliated with or endorsed by Proton.
> Applications building on top of this SDK must adhere to the operational guidelines of the upstream SDK (such as setting an honest `x-pm-appversion` header, using event-based sync, and avoiding Proton branding). Detailed requirements are documented in the [upstream README](https://github.com/ProtonDriveApps/sdk/blob/main/README.md).

---

## Proven in Action

This SDK is the core engine of several applications:
* **[proton-drive-linux](https://github.com/narrrl/proton-drive-linux)**: A well-working native client and daemon for mounting (via FUSE) and syncing Proton Drive on Linux systems, utilizing both crates provided by this repository.
* **[Proton Gallery](https://github.com/narrrl/proton-gallery)**: A photo gallery for Android and the desktop.
* **[Proton Stream](https://github.com/narrrl/proton-stream)**: A video client for Drive public links and folders.
* **[Proton Read](https://github.com/narrrl/proton-read)**: A reader for comics, manga and books in Drive.
* **[Proton Sift](https://github.com/narrrl/proton-sift)**: Shows what fills a Drive, and helps to clean it up.

What these apps share on top of the SDK is in [proton-rs](https://github.com/narrrl/proton-rs).

---

## Workspace Structure

The workspace is divided into two crates, mirroring the separation of concerns in the upstream C# codebase:

| Crate | Version | Docs | Analogue | Description | Key Modules / Entrypoint |
| --- | --- | --- | --- | --- | --- |
| [**`crates/proton-sdk`**](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-sdk) | [![crates.io](https://img.shields.io/crates/v/proton-sdk.svg)](https://crates.io/crates/proton-sdk) | [![docs.rs](https://img.shields.io/docsrs/proton-sdk)](https://docs.rs/proton-sdk) | `Proton.Sdk` | Foundational account, session, HTTP client, and OpenPGP cryptography. | [`ProtonApiSession`](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-sdk/src/session.rs) |
| [**`crates/proton-drive-rs`**](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-drive-rs) | [![crates.io](https://img.shields.io/crates/v/proton-drive-rs.svg)](https://crates.io/crates/proton-drive-rs) | [![docs.rs](https://img.shields.io/docsrs/proton-drive-rs)](https://docs.rs/proton-drive-rs) | `Proton.Drive.Sdk` | High-level Drive & Photos client operations, folders/links management, uploads/downloads, events, caching. | [`ProtonDriveClient`](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-drive-rs/src/client.rs), [`ProtonPhotosClient`](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-drive-rs/src/photos.rs) |

OpenPGP features are powered by rPGP (version `0.23`), and HTTP requests are built on `reqwest`.

---

## System Architecture

The following diagram illustrates how the crates interact with third-party libraries and the Proton API backend:

```mermaid
graph TD
    APP["Applications, directly or through proton-rs"]

    subgraph drive ["proton-drive-rs"]
        PPC["ProtonPhotosClient"]
        PDC["ProtonDriveClient: nodes, transfers, sharing, devices"]
        PLC["ProtonDrivePublicLinkClient"]
        EVM["EventManager"]
        TRA["RevisionReader and block pipeline"]
        ENT["Entity cache"]
    end

    subgraph sdk ["proton-sdk"]
        PAS["ProtonApiSession: SRP sign-in, TOTP, resume"]
        ACC["AccountClient: addresses, keys, account"]
        PHC["ApiHttpClient: token refresh, retries, rate limits, telemetry"]
        CRY["crypto: OpenPGP, key derivation"]
    end

    RPG["pgp (rPGP)"]
    REQ["reqwest"]
    API["Proton API"]
    STR["Proton block storage"]

    APP --> PPC & PDC & PLC & EVM
    PPC --> PDC
    EVM --> PDC
    PDC --> TRA & ENT & ACC
    PLC --> TRA
    APP --> PAS --> PHC
    ACC --> PHC
    ACC --> CRY
    TRA --> PHC
    TRA --> CRY
    CRY --> RPG
    PHC --> REQ
    REQ --> API & STR
```

---

## Deep Dive: Cryptographic Implementation

Proton Drive relies on client-side zero-knowledge encryption. The security architecture is built on a layered key model.

### 1. Layered Key Hierarchy

To perform any read or write operation, you must supply the user's **mailbox (data) password** in addition to the API session tokens. Decryption cascades as follows:

```mermaid
graph TD
    PW["Mailbox Password"]
    SALT["Key Salt"]
    KDF["bcrypt Key Derivation"]
    KPW["Key Passphrase"]
    UPK["User Private Keys"]
    AKT["Address Key Token"]
    APK["Address Private Key"]
    SPW["Share Passphrase"]
    NPK["Node/Share Private Key"]
    CP["Content Key Packet (PKESK)"]
    CK["Content Key (Symmetric AES-256)"]
    CT["File Ciphertext Blocks"]
    PT["Decrypted File / Metadata"]

    PW --> KDF
    SALT --> KDF
    KDF --> KPW
    KPW --> UPK
    UPK --> AKT
    AKT --> APK
    APK --> SPW
    SPW --> NPK
    NPK --> CK
    CP --> CK
    CK --> PT
    CT --> PT
```

1. **Passphrase Derivation**: The user's mailbox password is derived into a key passphrase via `bcrypt` using salts fetched from the API. See [derive.rs](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-sdk/src/crypto/derive.rs).
2. **User & Address Keys**: The key passphrase unlocks the primary user keys. These keys are used to decrypt the tokens representing the user's address keys. Once unlocked, the address keys allow verification of signatures and unlocking of share keys. See [keys.rs](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-sdk/src/crypto/keys.rs).
3. **Share & Node Keys**: Nodes (files and folders) belong to shares. A share's passphrase is decrypted by the address key. The decrypted share passphrase is used to unlock the node's private key (usually X25519/Ed25519 or legacy RSA).
4. **File Content Keys**: Files contain metadata and data blocks. The file's name and passphrase are encrypted. The symmetric **Content Key** (AES-256) is encapsulated in a PGP Public-Key Encrypted Session-Key (PKESK) packet addressed to the node key. See [content.rs](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-sdk/src/crypto/content.rs).

#### Resuming without the password

A client that persists a session does not have to keep the mailbox password (on a single-password account, the login password). Capture `AccountClient::key_passphrases()` right after login and resume with `ProtonDriveClient::with_key_passphrases()`. A `KeyPassphrases` is wiped when dropped and prints as `KeyPassphrases(n redacted)`, but each passphrase unlocks its key, so store it as carefully as the password. `KeyPassphrases::derive_secret(purpose)` gives a 32-byte secret only an unlocked account can reproduce, for encrypting local state.

`AccountClient::unlock()` checks a password or a set of passphrases with one request. A secret that does not fit fails with `ProtonError::KeysLocked`, which a login prompt should answer by asking again, never by retrying.

### 2. Upload Pipeline

When uploading a file:

```mermaid
sequenceDiagram
    autonumber
    participant App as Application
    participant SDK as proton-drive-rs
    participant API as Proton API
    participant Store as Block storage

    App->>SDK: upload_file_from(parent, name, size, reader)
    SDK->>SDK: Generate node key and content key, encrypt passphrase and name, hash name
    SDK->>API: POST v2/volumes/{vid}/files
    API-->>SDK: Link id and draft revision id
    SDK->>API: GET v2/volumes/{vid}/links/{id}/revisions/{rev}/verification
    API-->>SDK: Verification code
    loop Blocks of 4 MiB, several at once
        SDK->>SDK: Encrypt block, sign it, make its verification token
        SDK->>API: POST blocks (size, hash, signature, token)
        API-->>SDK: Upload URL and pm-storage-token
        SDK->>Store: POST ciphertext
        Store-->>SDK: Stored
    end
    SDK->>SDK: Sign the manifest of all block hashes
    SDK->>API: PUT v2/volumes/{vid}/files/{id}/revisions/{rev}
    API-->>SDK: Revision is active
    SDK-->>App: Node uid
```

1. **Generate Node & Content Keys**: The client generates a fresh node keypair (Ed25519/X25519) and a random AES-256 content key.
2. **Prepare Draft**:
   - The node passphrase is encrypted under the parent folder's key.
   - The file name is encrypted and hashed (HMAC-SHA256) under the parent's keys.
   - The content key packet is generated by encrypting the content key to the file's node key.
   - A draft revision is registered via `POST v2/volumes/{vid}/files`.
3. **Upload Blocks**:
   - Files are split into blocks (typically 4 MiB).
   - Each block is encrypted into a PGP SEIPD packet (either SEIPDv1 or SEIPDv2/AEAD).
   - A detached plaintext signature is generated for the block and encrypted to the file's node key.
   - The encrypted block is POSTed to the storage endpoint.
4. **Seal Revision**:
   - Once all blocks are uploaded, the client compiles the Content Manifest (concatenated SHA-256 block hashes + encrypted XAttr metadata block).
   - The manifest is signed using the address key (`ManifestSignature`).
   - The revision is closed and finalized using a `PUT` request. See [upload.rs](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-drive-rs/src/client/upload.rs) for the upload orchestration logic.

### 3. Download Pipeline

When streaming a file download via `download_file` or `download_file_to`:

```mermaid
sequenceDiagram
    autonumber
    participant App as Application
    participant SDK as proton-drive-rs
    participant API as Proton API
    participant Store as Block storage

    App->>SDK: download_file(node_uid)
    SDK->>API: POST v2/volumes/{vid}/links (link, keys, active revision)
    API-->>SDK: Node key and content key packet
    SDK->>SDK: Unlock node key, decrypt content key
    SDK->>API: GET v2/volumes/{vid}/files/{id}/revisions/{rev}
    API-->>SDK: Block URLs with tokens, hashes, manifest signature
    loop Each block, several at once
        SDK->>Store: GET ciphertext (pm-storage-token)
        Store-->>SDK: Ciphertext
        SDK->>SDK: Check SHA-256, decrypt
        SDK-->>App: Plaintext, in order
    end
    SDK->>API: GET core/v4/keys/all (the author's public keys, unless cached)
    API-->>SDK: Public keys
    SDK->>SDK: Verify the manifest signature
    SDK-->>App: Done, with the signature status
```

1. **Resolve and Decrypt Content Key**: The PKESK packet `ContentKeyPacket` is retrieved from the node metadata and decrypted using the unlocked node private key, yielding the `ContentKey` (the symmetric session key).
2. **Retrieve Block List**: The client requests the active revision block list. Each block is represented by an absolute URL (`BareURL`) and requires a one-time `pm-storage-token` header (bearer auth is not sent to block storage hosts).
3. **Stream & Decrypt Blocks**:
   - The block's ciphertext is downloaded.
   - For **legacy files** (SEIPDv1): The ciphertext is decrypted using the content key in AES-256-CFB mode with MDC verification.
   - For **AEAD files** (SEIPDv2): The ciphertext is decrypted using the content key in AES-256-GCM mode with 128 KiB chunk sizes.
4. **Integrity & Signature Verification**:
   - The client computes the SHA-256 hash of each ciphertext block and compares it against the digests specified in the file's **Content Manifest**.
   - The manifest's signature (`ManifestSignature`) is verified. The public keys for verification are resolved dynamically from the author's address (via `core/v4/keys/all`).
   - Signature verification is non-fatal: a verification failure yields a [`VerificationStatus`](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-sdk/src/crypto/verify.rs) but does not block read access. See [verify.rs](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-sdk/src/crypto/verify.rs).

### 4. Same-Volume Move Cryptography

Moving a file or folder within the same volume is an offline cryptographic operation that avoids re-uploading file data.
- **Passphrase Rewrapping**: The node's passphrase must be re-encrypted from the source parent's key to the destination parent's key. `proton-sdk-rs` performs this by decrypting the passphrase session key and re-encrypting it ([`rewrap_message_to`](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-sdk/src/crypto/content.rs)), creating a new detached `NodePassphraseSignature`. See [content.rs](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-sdk/src/crypto/content.rs).
- **Metadata Update**: The file name is re-encrypted under the destination's name key, and the name's search hash is recalculated under the destination's hash key. These are submitted via the batch move endpoint.

---

## Current Feature & Parity Status

`proton-sdk-rs` implements **Milestone 2 (Authenticated Read/Write)** and advanced desktop features. Parity with the official C# SDK (pinned at the upstream commit documented in [UPSTREAM_SYNC.md](https://github.com/narrrl/proton-sdk-rs/blob/main/UPSTREAM_SYNC.md)) is actively maintained.

The C# SDK is the parity *reference*, not the ceiling. Several subsystems have no C# public API and were
ported from the official TypeScript SDK instead, and a few surfaces exist in neither upstream — they were
built here because a real files-on-demand client (`proton-drive-linux`) needs them. Divergences are logged
per-sync in [UPSTREAM_SYNC.md](https://github.com/narrrl/proton-sdk-rs/blob/main/UPSTREAM_SYNC.md).

**Legend** — ✅ ported from the C# SDK · 🟦 no C# public API, ported from the TypeScript SDK · ⭐ exists in
neither upstream SDK, original to `proton-sdk-rs` · ❌ not implemented.

### Feature Matrix

| Module | Feature | Status | Notes / Upstream Parity |
| :--- | :--- | :---: | :--- |
| **Session** | SRP-6a Login | ✅ | Password-based authentication via `begin` / SRP-6a proofs. |
| | TOTP 2FA | ✅ | Support for applying second-factor TOTP codes. |
| | Token Refresh | ✅ | Scope refresh and transparent 401 token refresh. |
| | Resume Session | ✅ | Restore clients instantly via serialized tokens. |
| **Account** | Addresses & Keys | ✅ | Address enumeration, address-key unlocking, public-key lookup by email (`AccountClient`). |
| | Key-salt Injection | ⭐ | `with_key_salts` lets a client hand in cached salts and chain an entity repository onto it, so a warm start skips the salt round-trip. |
| | Quota | ✅ | `quota()` — used/total space with `available()` / `used_fraction()` helpers. |
| **HTTP Client** | Retries & Jitter | ✅ | Exponential backoff for 408, 429, and 5xx, respecting `Retry-After`. |
| | Shared Rate Limit | 🟦 | A 429 with `Retry-After` holds every request of that route, not only the one it answered. Routes are held apart, because Proton limits them apart. |
| | Read Replay | ⭐ | A read (GET, block download, `post_query`) whose connection drops mid-request or mid-body is sent again; a write is not, because it may have been applied. |
| | Telemetry | ✅ | Pluggable request tracking (`ITelemetry` analogue). |
| **Drive / Volume** | Volume Resolution | ✅ | Auto-resolves volume lists; auto-creates the `my-files` root volume on first login. |
| | Node Listing | ✅ | `get_node`, `enumerate_folder_children`, `enumerate_trash` with key resolution. |
| | Metadata-only Listing | ⭐ | `enumerate_nodes_light` skips content-key resolution for listings that only need names and sizes. |
| | Path Helpers | ⭐ | `get_node_by_path`, `get_node_path`, `get_node_hierarchy`, `create_folder_path`, `get_available_name` — a filesystem front-end wants paths, not UID walks. |
| | File Operations | ✅ | Rename, trash, restore, delete, empty trash — batch calls report one outcome per node (`trash_nodes`), or stream them as each batch lands (`trash_nodes_streaming`). |
| | Move Operations | ✅ | Same-volume move. Batch moves are chunked automatically, one outcome per node. |
| | Server-side Copy | 🟦 | `copy_node` copies a file or a whole folder on the server, optionally under a new name and onto another volume; no bytes pass through the client. |
| | Folder Size | 🟦 | `get_folder_size` asks the server for a folder's total size (encrypted bytes) and descendant count, trashed nodes included. |
| | Cross-volume Move | ❌ | A move stays within one volume, as in both upstream SDKs. `copy_node` can put a copy on another volume without re-uploading it; the copy is a new node with a new UID, and the original stays. |
| **Events / Sync** | Event Enumeration | ✅ | `enumerate_events` + `latest_event_id` per volume scope; `invalidate_caches_for_event` keeps the entity cache coherent. |
| | Lost Access | ✅ | A volume closed to the account reports `DriveEvent::ScopeAccessLost`, and the poll loop ends. |
| | Account Events | 🟦 | `enumerate_account_events` says when something was shared with the account or taken back (`SharedWithMeUpdated`). |
| | Event Manager | 🟦 | Background poll loop (`EventManager`) with a broadcast channel and a foreground/background interval switch, modelled on the TS `eventScheduler`. |
| **Uploads** | Block Uploading | ✅ | Encrypts and uploads chunks (4 MiB default) to block storage. |
| | Streaming Upload | ✅ | Streams uploads from any type implementing `std::io::Read`. |
| | Revision Control | ✅ | Create drafts, upload blocks, and seal new file revisions; `upload_file_replacing_draft_from` reclaims an abandoned draft. |
| | Atomic Small Uploads | ✅ | Single-request upload for small buffered files, opt-in via `with_small_file_upload` (no remote feature-flag provider in this crate). |
| | Upload Concurrency | ⭐ | `with_max_inflight_blocks` bounds in-flight block uploads/downloads per client. |
| | AEAD Block Support | ✅ | SEIPDv2 / AES-256-GCM AEAD encryption alongside legacy SEIPDv1 (AES-256-CFB). |
| | Inline Thumbnails | ✅ | Generates and encrypts inline-signed thumbnails. |
| **Downloads** | Block Downloading | ✅ | Streams block retrieval, decryption, and signature checks. |
| | Seekable Range Reads | ⭐ | `open_revision` → `RevisionReader::read_at` and `download_range` serve arbitrary byte ranges by fetching only the covering blocks — what makes FUSE files-on-demand possible. Neither upstream SDK has it. |
| | Thumbnail Retrieval | ✅ | `download_thumbnail`, plus the plural `enumerate_thumbnails` batch API. |
| | Content Integrity | ✅ | Verification of file manifests and block-level SHA-256 digests. |
| | Signature Verification | ✅ | Detached signature verification (non-fatal, reports status). |
| **Revisions** | Revision History | 🟦 | `enumerate_revisions` / `get_revision`, plus `download_revision` and `download_revision_to` for any past revision. |
| | Restore & Delete | 🟦 | `restore_revision`, `delete_revision`. |
| **Devices** | Device Registration | ✅ | Create and register desktop/sync clients (`create_device`). |
| | Device Listing | ✅ | List registered devices and their sync root folders (`enumerate_devices`). |
| | Device Operations | ✅ | Rename and delete registered devices. |
| **Sharing & Links** | Share Creation | 🟦 | `share_node` bootstraps a share on a node (no C# public API for it). |
| | Member Management | ✅ | Invite users (`invite_users`), list members, update roles, and remove members. |
| | Public Share Links | 🟦 | Create public shareable links (`create_public_link`) with password protection and expiry; `get_public_link`, `update_public_link` (role, custom password, expiry; the URL is kept), `remove_public_link`. |
| | External Invites | ✅ | Invite non-Proton users (`invite_external_users`), change their role, and track registration status. |
| | External Invite Conversion | 🟦 | Once an invitee has a Proton account, `convert_external_invitations` checks the invitation's signature and invites the account. `EventManager` does it on its own; other pollers act on `ExternalInvitationsConvertible`. |
| | Resend Invitation Email | 🟦 | `resend_invitation_email`, `resend_external_invitation_email`. |
| | Report Abuse | 🟦 | `report_abuse` for something shared with the account. |
| | Bookmarks | ✅ | Save, list, and delete public link bookmarks (`create_bookmark`, `list_bookmarks`, `delete_bookmark`). A listed bookmark carries its URL, its custom password and the bookmarked item's name. |
| | Incoming Invites | ✅ | List, accept, or reject invitations shared *with* the current user; `leave_shared_node`. |
| | Shared Listings | ✅ | `enumerate_shared_by_me_node_uids`, `enumerate_shared_with_me` (drive and photos volumes). |
| | Public Link (consume) | 🟦 | Open someone else's link with no Proton account (`ProtonDrivePublicLinkClient`): SRP handshake, custom passwords, browse and download the shared subtree, or walk all of it at once (`enumerate_subtree`). |
| | Public Link malware check | 🟦 | `check_hashes` asks Proton about the SHA-1 digests of a link's files. |
| | Public Link streaming | ⭐ | Seekable range reads over a shared file (`open_revision` → `RevisionReader::read_at`), plus thumbnails, batch enumeration and in-place session renewal — a visitor streams a large file without downloading it. No TS or C# counterpart. |
| **Photos** | Photos Timeline | ✅ | `ProtonPhotosClient` maps photostream, timeline enumeration, and photo downloads. |
| | Photo Uploads | ✅ | Uploading photos with `PhotoUploadMetadata` (capture time, tags, grouping, location, size and duration). |
| | Photo Size & Duration | 🟦 | `PhotoProperties::media`, with `display_size` turned by the camera's orientation: enough to lay out a gallery before a picture is loaded. |
| | Albums (read) | ✅ | List albums (`enumerate_album_node_uids`) and their photos (`enumerate_album`); album nodes carry `Node::album`. |
| | Photo Tags | ✅ | Add/remove classification tags (`update_photos`, or `update_photos_streaming` for per-photo outcomes as they finish). |
| | Shared Photos | ✅ | Photos/albums shared *with* us (`enumerate_shared_with_me_node_uids`, `enumerate_shared_with_me_album_uids`) and by us (`enumerate_shared_node_uids`). |
| | Duplicate Detection | ✅ | `find_duplicates` matches candidates on name/content HMAC before re-uploading. |
| | Favorite Shared Photos | ✅ | `update_photos` with `Favorite` on a photo shared with us, or only in an album, sends it along re-encrypted for our timeline, with its related photos. Proton refuses it for a photo that is shared by itself, outside of an album. |
| | Save to Timeline | ✅ | `save_photos_to_timeline` moves photos already on our photos volume into the timeline root and copies cross-volume ones (from albums shared with us). |
| | Album Writes | ✅ | `create_album`, `rename_album`, `set_album_cover`, `add_photos_to_album` (photos from another volume are copied in), `remove_photos_from_album`, `delete_album`, and `delete_album_saving_photos`, which first saves photos that are only in the album to the timeline. |
| | Photos Volume Create | ✅ | `get_or_create_photos_root` creates the photos volume on first use. |
| **Caching** | Pluggable Cache | ✅ | Pluggable entity cache (`with_entity_cache`, or `with_entity_repository` to chain one onto a `with_key_salts` client); keys/secrets remain strictly in memory. Retained deliberately — upstream C# removed its entity cache. |
| **Validation** | Node Names | ✅ | Empty or >255-char names are rejected client-side before create/rename (counted in `char`s; C# counts UTF-16 units). |

---

## Usage Example

The following code illustrates:
1. Resuming a saved session (`ProtonApiSession::resume`).
2. Initializing the [`ProtonDriveClient`](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-drive-rs/src/client.rs).
3. Querying the `My Files` root and listing immediate folder children.
4. Uploading a small file stream.

```rust,no_run
use std::io::Cursor;
use proton_sdk::config::ProtonClientConfiguration;
use proton_sdk::session::{PasswordMode, ProtonApiSession, ResumeParameters};
use proton_drive_rs::ProtonDriveClient;

#[tokio::main]
async fn main() -> proton_sdk::error::Result<()> {
    // 1. Configure client with honest identification
    let config = ProtonClientConfiguration::new("external-drive-myapp@0.1.0-alpha");

    // 2. Resume a previously stored session
    // (In production, save these credentials securely after SRP login)
    let session = ProtonApiSession::resume(config, ResumeParameters {
        session_id: "session-uid-from-login".into(),
        username: "user@proton.me".into(),
        user_id: "user-id-from-login".into(),
        access_token: "current-access-token".into(),
        refresh_token: "current-refresh-token".into(),
        scopes: vec![],
        is_waiting_for_second_factor_code: false,
        password_mode: PasswordMode::Single,
    })?;

    // 3. Initialize Drive Client with user's mailbox password
    let mailbox_password = b"my-mailbox-password".to_vec();
    let drive = ProtonDriveClient::new(&session, mailbox_password);

    // 4. Resolve the My Files root folder
    let root = drive.get_my_files_folder().await?;
    println!("Root folder resolved. UID: {}", root.uid);

    // 5. Enumerate and print immediate children
    let child_uids = drive.enumerate_folder_children_node_uids(&root.uid).await?;
    let children = drive.enumerate_nodes(&child_uids).await?;
    for child in children {
        println!("Node: {} | Type: {:?}", child.name, child.kind);
    }

    // 6. Upload a new file from a memory stream
    let file_content = b"Hello, Proton Drive from pure Rust!";
    let file_size = file_content.len() as u64;
    let mut reader = Cursor::new(file_content);

    let new_node = drive.upload_file_from(
        &root.uid,
        "hello_rust.txt",
        file_size,
        &mut reader,
    ).await?;
    println!("Successfully uploaded: {} (UID: {})", new_node.name, new_node.uid);

    Ok(())
}
```

### Live Smoke Test & SRP Login

If you need to perform an SRP password login and TOTP authentication, check out the live smoke test example at [live_login.rs](https://github.com/narrrl/proton-sdk-rs/blob/main/crates/proton-drive-rs/examples/live_login.rs):

```bash
PROTON_TOTP_SECRET=your_base32_secret cargo run -p proton-drive-rs --example live_login
```

---

## Development & Testing

### Building

Ensure you have a modern Rust toolchain installed (edition 2024, tested on Rust 1.96+).

```bash
cargo build
```

### Running Tests

Unit tests verify the offline SRP math, key derivation, and block cryptosystems:

```bash
cargo test
```

### Live Integration Tests

The live test suite runs read, write, upload, download, and event sync flows against a real Proton account. These tests are ignored by default. To run them, create a `.env` file at the root containing:

```env
username=your_test_user@proton.me
password=your_mailbox_password
```

Then run:

```bash
# Run tests sequentially using a single thread (to prevent TOTP overlap and anti-abuse limits)
PROTON_TOTP_SECRET=your_base32_totp_secret cargo test -p proton-drive-rs --test 'live_*' -- --ignored --nocapture --test-threads=1
```

`live_two_accounts` also needs a second account, which shares things with the first. Set `PROTON_SECOND_ACCOUNT` to the path of its `.env` file; without it these tests are skipped. In a debug build, set `RUST_MIN_STACK=33554432` as well.

---

## Upstream Synchronization

We maintain active parity with the official C# SDK codebase. Commit triage and history synchronization records are documented in [UPSTREAM_SYNC.md](https://github.com/narrrl/proton-sdk-rs/blob/main/UPSTREAM_SYNC.md).

---

## License

This project is licensed under the MIT License, matching the license of the upstream SDK. See [LICENSE](https://github.com/narrrl/proton-sdk-rs/blob/main/LICENSE) for details. Use of Proton's hosted services remains subject to Proton's terms of service.
