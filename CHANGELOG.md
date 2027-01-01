# Changelog

Notable changes to `proton-sdk` and `proton-drive-rs`. The format follows
[Keep a Changelog](https://keepachangelog.com/1.1.0/); versions follow semver,
and both crates are released together under the workspace version. Upstream
commits a change ports are recorded in [UPSTREAM_SYNC.md](UPSTREAM_SYNC.md).

This file starts after 0.9.2; earlier changes are in the git history.

## [Unreleased]

## [0.20.1] — 2027-01-01

### Changed

- **Blocks are encrypted where they are built.** A block of 4 MiB took 16 MiB of fresh memory and
  now takes 4. Uploads need about 12 % less processor time. What is sent is the same, and AEAD
  blocks still go through rPGP.

## [0.20.0] — 2026-12-27

### Security

- **Content its author did not sign is refused.** The signature over a file's content was
  checked only after a whole download, and a failure was only logged. `open_revision` and
  `download_range` did not check it. Now every download and every reader checks it before any
  content is handed out, and each block against its signed digest. A failure is the new
  `ProtonError::Integrity`. Reading through a public link is unchanged: a visitor cannot look
  up the author's keys.

### Added

- `AccountClient::author_keys`, as `public_keys`, but a lookup that failed is an error.

### Changed

- **Breaking:** `ProtonError` has the new variant `Integrity`, which an exhaustive `match` has to name.
- A file that is not signed, or whose author has no usable key any more, is an error to read.
- A reader of a file over 200 MB lists all its blocks when it is opened, as the signature
  covers them all. A reader on a public link still starts with the first and the last page.

## [0.19.2] — 2026-12-26

### Added

- `ContentKey::decrypt_block_owned` takes the ciphertext and decrypts it in its own buffer.

### Changed

- **Blocks are decrypted where they are.** A block of 4 MiB went through 28 MiB of fresh
  memory, which cost more time than the cryptography. Downloads and range reads now need
  none of it. The integrity check comes first as before, and a block of an unusual shape,
  or an AEAD one, still goes through rPGP.
- **Full listings use all cores.** `enumerate_nodes` opened the content key and the
  attributes of every file on the one thread that polls the listing.
- A light listing of a public link no longer decrypts a whole batch of names on the
  runtime. It uses several threads of the blocking pool, as a full one does.

## [0.19.1] — 2026-12-26

### Added

- **Photos shared with us can be favorited.** `update_photos` used to refuse
  `PhotoTag::Favorite` for a photo on another volume. It now sends the photo along,
  re-encrypted for our timeline, with its related photos. An account without a photos
  volume gets one.

### Changed

- `update_photos` looks for the photos volume only when an update adds `Favorite`.

### Fixed

- **Albums shared with us, and the photos in them, open.** Reading, downloading, saving or
  favoriting them failed with `missing key`. The server names no parent for such a photo, so
  its key now comes from the album, and the album's from the share that its own details name.
  The listing used before leaves shared albums out.
- A photo in an album can be brought into the timeline or another album by whoever sees it
  through the album. Its passphrase is encrypted for several keys, and only the first was
  tried.
- A photo of our own that is only in an album is favorited with the data the server needs
  to put it in the timeline. It was sent as if it were there already.
- A photo that nobody signed, such as an upload through a public link, gets our passphrase
  signature when it is copied from another volume into an album or the timeline.
- A photo saved to the timeline, or added to an album, keeps the session key of its name, so
  that people it is shared with can still read the name.

## [0.19.0] — 2026-12-25

### Added

- **External invitations are converted once the invitee joins Proton.**
  `convert_external_invitations(node)` checks who signed each invitation, then invites
  the new account, or revokes an invitation that nobody allowed to share had made.
  `EventManager` does this on its own. Anyone else who polls gets
  `DriveEvent::ExternalInvitationsConvertible` and has to call it.
- **Account events.** `enumerate_account_events` reports `SharedWithMeUpdated` when
  something was shared with the account or taken back.
- **Size, length and orientation of photos and videos**: `PhotoProperties::media`, and
  `PhotoUploadMetadata::media` for uploads.
- `resend_invitation_email`, `resend_external_invitation_email` and
  `update_external_invitation_role`.
- `report_abuse` for shared items, and `check_hashes` on a public link, which asks Proton
  whether files are known malware.
- `AccountClient::fetch_public_keys` asks the server past the cache, and tells an address
  without a Proton account from a request that failed.
- **`enumerate_thumbnails_with`** hands over each thumbnail of a batch as it arrives, for
  Drive and Photos. `FileThumbnail::missing` tells a file without a thumbnail from a
  request that failed. A server without the batch endpoint is asked file by file.

### Changed

- **Opening a large file lists its first and its last page of blocks**, not all of them. The
  other pages, 50 blocks (200 MB) each, are listed when they are read, and an expired
  address lists its own page again. A 40 GB file took about 200 requests before the first
  byte. Files whose attributes do not fit the block table are still listed whole.
- **Thumbnails, revision attributes and the content key of a file cost one page** of the
  block table, not the whole table.
- **Nodes from many folders cost requests by depth, not by folder.** Missing parent folders
  are fetched together, one level at a time.
- **Node keys for AEAD files open about 1,000 times faster.** They were locked with Argon2
  over 64 MiB, about 160 ms for every reader; now the lock is the web client's. Their
  passphrase is 32 random bytes, so a slow lock protects nothing.
- **Uploads keep their upload window full.** A block starts as soon as an earlier
  one is stored, and the next upload targets are requested before they are needed.
  Until now one slow block held up the whole next batch.
- **`download_revision_to` fetches blocks concurrently**, as `download_file_to` does,
  instead of one after the other. It now checks the content manifest too.
- **Whole-file downloads start one round trip sooner** when the file's active
  revision is already known: the block table is requested together with the link.
- **Listings and thumbnail batches unlock keys side by side**, up to 8 at once: the
  parent keys of nodes from different folders, and the content keys of the files in
  a thumbnail batch.
- **One request per author.** Keys unlocked side by side share the lookup of an
  author's public keys.
- **A rate limit holds every request of its route.** A 429 with `Retry-After` used to stop
  only the request it answered; the others ran into the same limit one by one.

### Fixed

- **Lost access to a volume is reported as `ScopeAccessLost`.** It was an ordinary error, so
  a poller tried again forever. `EventManager::run` now ends.
- **A failed key lookup is no longer remembered as "no keys".** Inviting a Proton user after
  one could send an invitation for people without an account. Checking signatures waits a
  minute before it asks again, so a listing does not ask once per file.
- **Only a registered invitee counts as registered.** `ExternalInvitationState` took deleted
  and unknown states for it, too.

### Breaking

- `DriveEvent` has the new variant `ExternalInvitationsConvertible`.
- `PhotoProperties` and `PhotoUploadMetadata` have the new field `media`, and
  `FileThumbnail` has `missing`.
- `EventManager::run` returns once access to its volume is lost.

## [0.18.1] — 2026-12-24

### Added

- **`upload_file_sealed`** uploads a new file as `upload_file_from` does, and also
  returns the id of the revision it sealed. Until now only
  `upload_file_replacing_draft_sealed` did, which also deletes other clients'
  unfinished uploads of the same name.

### Fixed

- **`upload_new_revision_over` no longer replaces another client's revision when a
  small upload falls back to blocks.** The fallback read the file's link again and
  took whatever revision it found for the one to replace. It now checks the expected
  revision again, and returns `Moved` or `Trashed`.

## [0.18.0] — 2026-12-23

### Fixed

- A node or key load that several callers wait on now fails with the same kind of
  error for each of them. Everything except an API error used to arrive as
  `InvalidOperation`, so `ProtonError::is_retriable` said no to a dropped connection
  and a wrong mailbox password was not recognised as `KeysLocked`.

### Security

- `Cargo.lock` moves to releases without known advisories: rustls 0.23.46, rustls-webpki
  0.103.16, webpki-roots 1.0.10, serde_json 1.0.157, tokio 1.53.3 and url 2.5.9, or
  later. An application takes these through its own lockfile.

### Changed

- `client.rs` is split into one module per area. The public API is not affected.
- CI checks advisories, licenses, documentation links and semver.

### Breaking

- `ProtonError::Transport` holds a `TransportError` instead of a `reqwest::Error`. It
  dereferences to `reqwest::Error`, so matching and calls like `is_timeout` keep
  working. `CryptoError` and `TransportError` are `Clone`.
- `http::post_unauthenticated_verified` and
  `crypto::SHARING_EXTERNAL_INVITATION_CONTEXT` are no longer public. Nothing outside
  the crate had a use for them.

## [0.17.0] — 2026-12-20

### Security

- rPGP 0.23 (was 0.21). It brings ml-dsa 0.1, which fixes three advisories in the
  ML-DSA signature code: GHSA-hcp2-x6j4-29j7 (a timing side channel in the
  decomposition), GHSA-5x2r-hc65-25f9 (signatures with repeated hint indices were
  accepted) and GHSA-h37v-hp6w-2pp8 (UseHint was off by two when r0 is zero). rPGP
  0.22 and 0.23 also verify Ed25519 signatures strictly and harden armor parsing.

### Changed

- The crypto code takes its random numbers from rand 0.10, as rPGP 0.23 does; the
  rand 0.8 dependency is gone.

### Breaking

- rPGP types in the public API are now those of pgp 0.23.

## [0.16.0] — 2026-12-20

### Added

- **Duplicate lookup that knows trashed photos and unfinished uploads.**
  `ProtonPhotosClient::find_duplicate_matches` takes queries with the caller's
  own id, a set of `PhotoDuplicateMatchType`s (`Timeline`, `Removed`) and a
  callback that hashes a photo's content. The callback runs only for a photo
  whose name an existing photo carries. A match says whether it is an active
  photo, an unfinished upload (with the client that started it) or a trashed
  or deleted photo. `find_duplicates_many` stays as it was.
- **`existing_node`** names the node that holds a taken name, from the
  `AlreadyExists` error of creating a folder or a file.
- **`NodeMoveItem::new_media_type`** gives a file a new media type with the
  move, for a rename that changes its extension.
- **Timeline and album entries name their active revision**
  (`active_revision_id`), and timeline entries carry the photo's `tags` when
  the server sends them. Saved entries without these fields still load.

### Changed

- **Batch thumbnails take two requests per 150 files.**
  `enumerate_thumbnails` read each file's link details on its own, and
  sometimes its revision too. It now reads the link details of up to 150 files
  in one request and resolves their thumbnails by revision through
  `volumes/{vid}/revisions/thumbnails`, then downloads 8 at a time. A uid
  listed twice is reported once.
- **A slow block upload slows down instead of failing.** When the storage cuts
  a block upload with 408, 499 or 504, the HTTP client no longer sends it again
  at once; the uploader retries it with one block at a time. A 499 used to
  end the upload, because it is a 4xx.

### Fixed

- **A node reads back as it is after this client changes it.** After a
  rename, a move, a trash, a restore or a delete, the client kept the node's
  old cached entry, so `get_node` returned the old name, parent or trash state
  until the event feed echoed the change. The entry is now dropped when the
  change lands.

### Breaking

- `NodeMoveItem`, `PhotosTimelineItem` and `AlbumItem` have new public fields,
  so code that builds them with a struct literal must set them.

## [0.15.7] — 2026-12-20

### Changed

- **A revision upload refuses a Proton Docs document.** Its content lives
  outside the file's revisions, so a revision of file bytes over a document or
  sheet destroyed it. Each revision upload already reads the file's link, so
  the check costs no request. `is_proton_document` tells such a media type
  apart.

## [0.15.6] — 2026-12-19

### Changed

- **Node keys that open at once.** New v4 node keys are locked with the S2K
  count that go-crypto uses, 65,536 bytes, and no longer with rPGP's default of
  16,777,216. The passphrase of a node key is 32 random bytes, so the count
  never protected it, but every client that read the node paid for it, twice.
  Keys that exist keep their lock.
- **Reading a node unlocks one half of its key, not both.** `PrivateKey` leaves
  the primary key locked until the first signature, which halves the cost of
  opening files that were uploaded with the larger count.
- **A file opens in one round trip when its revision is known.**
  `open_revision` asks for the block table of the revision in the entity cache
  while it asks for the link details, and `open_revision_at` does so for the
  revision it is given. If the server names another active revision, the early
  table is dropped and the right one is fetched, as before.

## [0.15.5] — 2026-12-19

### Fixed

- **Accounts with post-quantum encryption turned on open again.** Turning it
  on gives the account v6 address keys with an ML-DSA-65+Ed25519 primary and
  an ML-KEM-768+X25519 encryption subkey. rPGP was built without its `pqc`
  feature, so it could not read those keys: they were skipped when the
  address was unlocked, and every share or token sealed to them failed with
  "failed to decrypt: missing key". rPGP is now built with `pqc`.

## [0.15.4] — 2026-12-15

### Changed

- **Node keys unlock off the async runtime everywhere.** Resolving a parent
  key, opening a revision, a thumbnail or a public link's node, and every
  other path that unlocked a node key inline now runs the unlock on the
  blocking pool, as building a node already did. The unlock runs Proton's
  S2K, which is pure CPU; inline, a tree walk whose folder listings share one
  task unlocked its folders one at a time on one core. On a 4-core TV box a
  crawl spent about one core of four on it.

## [0.15.3] — 2026-12-14

### Added

- **A public link listed without unlocking every node key.**
  `ProtonDrivePublicLinkClient::enumerate_nodes_light` and
  `enumerate_folder_children_light` decrypt each node's name only. A file
  comes back with its revision id, media type and size on storage, but
  without `claimed_size`, `claimed_modification_time` or `content_sha1`.
  Unlocking a node key costs tens of milliseconds, so a crawl of a large
  shared folder that only needs names and revisions finishes much sooner.

## [0.15.2] — 2026-12-12

### Added

- `ProtonPhotosClient::enumerate_trash`: the photos volume's trash, with
  trash times. `ProtonDriveClient::enumerate_volume_trash_node_uids` lists
  any volume's trash; `enumerate_trash_node_uids` still lists My files.

## [0.15.1] — 2026-12-08

### Added

- **A public key's fingerprint.** `crypto::PublicKey::fingerprint` gives the
  primary key's OpenPGP fingerprint as uppercase hex, as `gpg` prints it, to
  pin a key or compare it with one read out of band.

## [0.15.0] — 2026-12-08

### Added

- **Human verification stays with its server.**
  `HumanVerification::verification_url_for(&config)` gives the verification
  page for the server the configuration talks to, and `None` when that is not
  Proton and no `ProtonClientConfiguration::with_verification_base` is set, so
  another server's challenge token is never handed to `verify.proton.me`.
  `verification_url()` stays and is Proton's page. New
  `ProtonClientConfiguration::is_proton_server`, `config::is_proton_url` and
  `with_refresh_redirect_uri`.
- **Invitations for one item.** `ProtonDriveClient::list_incoming_invitations_for(uid)`
  lists the pending invitations that grant the current user access to a
  node, to it or to one of its ancestor folders (`GET v2/user-link-access`),
  as the TS SDK's `iterateInvitations(nodeUid)` does. Each invitation's
  `node_uid` is the shared node, which can be an ancestor of `uid`.
- **Photos invitations.** `ProtonPhotosClient` gains
  `list_incoming_invitations`, `list_incoming_invitations_for`,
  `accept_invitation` and `reject_invitation` for album and photo shares
  (TS `ProtonDrivePhotosClient.iterateInvitations` and friends).

### Changed

- **Sign-in messages name the server, not Proton.** `LoginError`'s human
  verification and security-key texts no longer say "Proton", since they also
  come from other servers speaking the Proton Drive API. `Blocked` keeps its
  Proton wording: only Proton sends that code.
- **`ProtonDriveClient::list_incoming_invitations` lists Drive items only.**
  It now sends `ShareTargetTypes[]` for folders, files and vendor items and
  drops any other type it gets back, as the TS SDK does; album and photo
  invitations moved to `ProtonPhotosClient::list_incoming_invitations`.

## [0.14.0] — 2026-12-01

### Added

- **Unsharing a node.** `ProtonDriveClient::unshare_node` deletes the
  node's standard share with its members, invitations and public link
  (`DELETE shares/{sid}?Force=1`), as the TS SDK's `unshareNode` without
  settings does.
- **Editors who may share.** `ProtonDriveClient::editors_can_share` reads
  and `set_editors_can_share` changes whether editors of a node's share may
  invite others and manage its public link
  (`PUT shares/{sid}/editors-can-share`), the TS SDK's `editorsCanShare`
  setting.
- **Visitors write to editable public links.** `ProtonDrivePublicLinkClient`
  gains `create_folder`, `rename_node`, `upload_file`, `upload_file_from`,
  `upload_new_revision` and `delete_nodes` (`remove-mine`, nodes this
  session made in the last hour). Each refuses a viewer link before any
  request. Visitors sign as the TS SDK's anonymous users do: names and
  passphrases with the parent's node key, content, manifest and extended
  attributes with the file's own, and every signer email or address null.

### Fixed

- **A node reads as shared right after it is shared.** `share_node`,
  `unshare_node` and `create_public_link` drop the node from the entity
  cache, as the TS SDK's `notifyNodeChanged` does; a node read before it was
  shared kept `is_shared: false` until the cache let it go.

## [0.13.0] — 2026-11-30

### Added

- **The SDK creates the photos volume.** `upload_photo` and the new
  `ProtonPhotosClient::get_or_create_photos_root` create the account's
  photos volume (`POST photos/volumes`) when it has none, as C#
  `GetOrCreatePhotosFolderAsync` does, so an account used only through the
  SDK gets one. `get_photos_root` stays read-only.
- **A server can sign its own SRP modulus.**
  `ProtonClientConfiguration::with_trusted_modulus_key` trusts a modulus
  signed by another key besides Proton's, for sign-in, opening public links
  and creating them. `crypto::generate_proofs_trusting` and
  `generate_verifier_trusting` take the extra keys; the existing functions
  trust Proton's key alone, as before.
- **Extra root certificates.**
  `ProtonClientConfiguration::with_extra_root_certificate` trusts the PEM
  certificates it is given on top of the bundled web PKI roots, for a server
  behind a private certificate authority. A document with no certificate in
  it fails the client build.
- `ApiHttpClient::config` returns the configuration a client was built from.
- **Public link URLs can point at another host.**
  `ProtonDriveClient::with_public_link_base` sets the origin the client builds
  public link URLs on; it defaults to `DEFAULT_PUBLIC_LINK_BASE`
  (`https://drive.proton.me`). Only URLs the client rebuilds itself use it,
  which today means `list_bookmarks`: the API answers bookmarks with a token
  only. Links answered with a `PublicUrl` keep the server's URL.

### Fixed

- **Members can open photos in an album another user shares.** A shared album
  is parentless on its owner's photos volume and wrapped to the member's
  share, but the photos path opened every parentless node with the caller's
  own Photos share key and failed with `failed to decrypt: missing key`. The
  `v2/sharedwithme` share index now records albums and photos too, and the
  photos path looks a parentless node up there before falling back to the
  Photos share. Downloading, copying and saving such photos now works.
- **Renaming or moving a shared node no longer breaks its name for
  members.** `rename_node` and moves encrypted the new name under a fresh
  session key, while the share's `NameKeyPacket` still held the old one, so a
  member's `get_node` failed with "Modification Detection Code error". The
  name is now encrypted under its current session key, as the TypeScript SDK
  does.
- **A write that timed out is no longer sent again.** A timeout, or a `504`
  from a gateway, can come after the server acted on the request. Repeating
  it then met the first attempt's result: creating a folder whose answer was
  slow failed with `AlreadyExists` for the folder the first attempt made.
  Writes are now retried only when they were not acted on (a failed
  connection, `408`, `429`, `502`, `503`); the caller sees the timeout
  instead. Reads keep retrying, and block uploads, which can be repeated
  safely, keep retrying on a timeout.

## [0.12.11] — 2026-11-29

### Changed

- **A block download no longer waits on HTTP/2 flow control.** Every client
  now lets a server send 8 MiB of one response, and 32 MiB across a
  connection, before it has been read. hyper's defaults of 2 MiB and 5 MiB made
  a single 4 MiB block stop twice for a round trip, which capped one download
  near 9 MiB/s at 150 ms whatever the link could do. This is what limits a
  video player that reads one block at a time.

## [0.12.10] — 2026-11-28

### Added

- **An API call's `http_request` event says how many times it was sent.**
  Its new `attempts` attribute counts the first send, each retry the
  `RetryPolicy` made, and the replay after a token refresh. The refresh
  request itself is not counted. There is still one event per logical call,
  so a counter can report calls and sends separately. This covers
  session API calls, multipart posts and the `*_observed` session-less
  helpers. Block storage transfers do not carry the attribute yet.

## [0.12.9] — 2026-11-28

### Added

- **A public link can report its requests from the first one.**
  `ProtonDrivePublicLinkClient::open_with_telemetry` and `info_with_telemetry`
  take a `Telemetry` sink before the handshake starts. The sink receives an
  `http_request` event for the link's `info` and `auth` requests, every API
  call of the anonymous session, the session's block downloads, and the
  handshake again when an expired session is replaced. The handshake routes
  are reported as `drive/urls/{token}/info` and `drive/urls/{token}/auth`, and
  the token itself is never reported. `open` and `info` are unchanged and
  report nothing.
- `proton_sdk::http::get_unauthenticated_observed` and
  `post_unauthenticated_observed` report one `http_request` event per call,
  under a route label the caller gives, to the sink in `Observed`. Retries
  inside the call are not counted separately.

## [0.12.8] — 2026-11-28

### Added

- **A new revision can be uploaded only over the revision the caller expects.**
  `upload_new_revision_over` takes the id of the revision the caller last saw.
  It returns `RevisionUpload::Moved` when another client has committed one
  since, and `RevisionUpload::Trashed` when the file is in the trash. In both
  cases nothing is sent. The check uses the read of the file's link that the
  upload needs for its keys anyway, so it costs no request. A caller that read
  the file itself to make the same check can drop that read.

### Changed

- **A folder's hash key is read once.** Every new file, folder, rename and move
  into a folder read the folder's link again to get the key that hashes its
  children's names. The key is now cached next to the folder's node key, and
  dropped with it on the folder's events. A second upload into a folder sends
  no read of the folder.

## [0.12.7] — 2026-11-28

### Added

- **Uploads can return the revision they sealed.** `upload_file_replacing_draft_sealed`
  and `upload_new_revision_sealed` work like `upload_file_replacing_draft_from`
  and `upload_new_revision_from`, and return a `SealedUpload` with the file's
  uid and the id of the revision they sealed. Drive often does not list a node
  made a moment ago, so a client that read the file back to learn that id
  often got nothing. The existing functions are unchanged.
- **Streaming uploads use the one-request small upload.** With
  `with_small_file_upload(true)`, the streaming calls now send a small file in
  one request instead of three or more. These are `upload_file_from`,
  `upload_file_replacing_draft_from`/`_sealed`, `upload_new_revision_from` and
  `upload_new_revision_sealed`, plus the buffered `upload_file` and
  `upload_new_revision` built on them. Before, only the buffered calls did.
  The request is `files/small` or `revisions/small`.
  - To decide, the call reads up to the small-upload budget plus one byte
    into memory: at most about 116 KiB, less the thumbnails. A reader with more
    than that sends what was read ahead, then the rest, through the block path,
    so a file that grew since its `intended_size` was taken still goes up whole.
  - It falls back to the block path in three cases: the API reports a name or
    draft conflict (`AlreadyExists`), the file's keys cannot be read before a
    small revision, or the thumbnails alone exceed the budget. As before, it
    never resends a small request after any other failure, since one request
    creates and seals together.
- **The small upload carries what the block path does.** Thumbnails go in the
  same request, one `ThumbnailBlockType_{type}` part each, and count against
  the 128 KiB budget. A new file keeps its modification time and its AEAD
  choice. Both endpoints return the revision they sealed. A small revision
  drops the cached node, as a seal does. This matches the C# SDK.
- **Telemetry names the upload path and the endpoint.** `upload_file` and
  `upload_new_revision` events carry `backend=small` or `backend=blocks`. Each
  `http_request` event carries `endpoint`: the path without its query, with ids
  replaced by `{id}`.

### Fixed

- **A file read right after a new revision of it is uploaded shows that
  revision.** Sealing a revision left the file's node in the entity cache, so
  `get_node` kept reporting the replaced revision as active until a Drive event
  invalidated it. Sealing now drops the node from the cache, as
  `restore_revision` already did.

## [0.12.6] — 2026-11-22

### Fixed

- **Emptying the trash no longer reports an error when it works.** The server
  answers `DELETE volumes/{vid}/trash` with HTTP 202 and empties the trash in
  the background. `empty_trash` treated that answer as a failure. It now treats
  it as success, as `restore_revision` already does.

## [0.12.5] — 2026-11-22

### Fixed

- **Listing a large trash no longer runs forever.** `enumerate_trash_node_uids`
  sent its paging parameters in lower case, unlike every other paged request,
  and asked for another page as long as pages came back full. On a large trash
  it never finished. It now sends `Page` and `PageSize`, and it stops when a
  page brings no link it has not seen, after at most 10 000 pages.

### Added

- `ProtonDriveClient::enumerate_trashed_nodes_light` returns trashed nodes
  with the time each was trashed (`TrashedNode`), which `Node` does not carry.

## [0.12.4] — 2026-11-21

### Added

- `ProtonPhotosClient::find_missing_thumbnails` lists which photos have no
  thumbnail, from link details read in batches, without downloading any.

## [0.12.3] — 2026-11-21

### Changed

- **Thumbnails need fewer round trips.** `download_thumbnail` used to make
  four requests in a row for each thumbnail: link details, the revision's
  full block list (only to find the thumbnail ids), the thumbnail URL, and
  the blob.
  - The thumbnail ids now come from the link details when the API lists them
    there (`ActiveRevisionDto::thumbnails`). The revision is read only when
    it doesn't.
  - The client remembers each file's content key and thumbnail ids, for up to
    4096 files. A repeat request, a retry, or a fall back from the small
    thumbnail to the preview then needs only the URL and the blob.
  - A node's events drop its entry, and so does a failed fetch from a
    remembered entry, which then looks the file up again.

## [0.12.2] — 2026-11-20

### Added

- **`proton_sdk::login`: the whole sign-in as a small state machine.**
  `login::begin` runs the password step and returns a `Step`:
  `SecondFactor`, `MailboxPassword`, or `Unlock` for a one-password account.
  `Pending::second_factor` takes a code. `Pending::mailbox_password` and
  `Pending::unlock` derive the key passphrases and hand back `Unlocked`
  (session, key passphrases, key salts). Both work by reference, so a mistyped
  mailbox password or a dropped connection can be retried on the same
  session. `LoginError` sorts failures into what a frontend acts on:
  a CAPTCHA gate, an account whose only second factor is a security key, a
  blocked client, a refused password, a wrong code, a wrong mailbox password.
  This sequence previously lived in each app; it moves here from
  `proton-auth-rs`.
- `ProtonApiSession::resume_parameters` and `resume_parameters_with(tokens)`,
  which build the `ResumeParameters` for storing a session, with the current
  tokens or the pair a refresh handed over.
- `PasswordMode::from_wire` is public, with its inverse `PasswordMode::to_wire`,
  for callers that store Proton's number.
- `HumanVerification::token_from_message`, which takes the solved token out of
  a message the verification page posts, and ignores the page's other
  messages.
- `proton_drive_rs::parse_public_link_url` is public, so apps can check a
  pasted share link, or key their records by its token, without opening it.

### Changed

- `parse_public_link_url` ignores surrounding whitespace and a query string
  before the fragment (`…/urls/TOKEN?ref=x#password`).
- `ResumeParameters`' `Debug` output leaves the access and refresh tokens out.

## [0.12.1] — 2026-11-17

### Fixed

- **Uploads from a device whose clock runs ahead of Proton's.** A new node key
  and its self-signatures were dated with the device clock. Proton's servers
  ignore self-signatures dated after their own clock, so a phone only a few
  seconds fast created keys without a usable encryption subkey, and every new
  file or photo failed with 422 "Could not verify the nodeKey was used for
  encrypting contentKeyPacket" (code 200501). New keys and their
  self-signatures are now dated with the server's time, taken from the `Date`
  header of its latest response, as the C# SDK's
  `CryptographyTimeProvisionHandler` does. Before the first response the
  device clock is used.

### Added

- `proton_sdk::crypto::note_server_date`, which records a server `Date`
  header. `ApiHttpClient` calls it for every response; only a client that
  talks to the API through its own HTTP stack needs it.

## [0.12.0] — 2026-11-15

### Fixed

- **Photo duplicate checks no longer fail on drafts.** The duplicates endpoint
  sends `Hash` and `ContentHash` as `null` for a draft left by an interrupted
  upload. Both fields were `String`, so one such draft failed the whole
  `find_duplicates`, `find_duplicates_many` or `name_collisions` call with
  "invalid type: null, expected a string". Drafts, trashed and deleted links
  and candidates without hashes are now skipped, like the TypeScript SDK does.
- **`null` for a defaulted field.** `#[serde(default)]` only covers a missing
  field. The DTO fields with a default (lists, strings, numbers, flags) now
  also read an explicit `null` as that default.
- **Failed uploads remove their draft.** A new file or photo whose block upload
  failed left its draft on the server, and the draft then blocked the next
  attempt at that name. The draft is now deleted, as in the C# and TypeScript
  SDKs. After a failed seal it is only deleted when the server clearly
  rejected the seal, because a seal lost in transit may have been applied.
- A response that cannot be decoded is logged with its API path.

### Added

- `PhotoUploadMetadata::replace_existing_draft`: replace an unsealed draft of
  the same name from any client, not only this session (C#
  `overrideExistingDraftByOtherClient`). A resumed import needs it after a
  fresh login, because the server compares drafts against the session id.
- `PhotoUploadMetadata::location`: write the photo's position to the encrypted
  extended attributes (`Location { Latitude, Longitude }`), as the web client
  does. Build it with `PhotoLocation::from_claimed`.
- `FoundPhotoDuplicateDto::active_name_hash` and `known_content_hash`.

### Breaking

- `PhotoUploadMetadata` has two new fields. Struct literals must set them or
  use `..Default::default()`.
- `FoundPhotoDuplicateDto::name_hash` and `content_hash` are `Option<String>`.
- `ExtendedAttributes` has a new `location` field.

## [0.11.0] — 2026-11-05

### Changed

- **Modification timestamps retain their UTC offset and fractional seconds.**
  Folder creation, streaming file uploads (including draft replacement), and
  revision uploads accept `ModificationTime`, an alias for
  `chrono::DateTime<chrono::FixedOffset>`. Ported from upstream `271f64e4`.
  Downloaded claimed timestamps remain verbatim strings.

### Added

- `PhotoUploadMetadata::last_modification_time`, independent of `capture_time`.
  An unset modification time is omitted; capture time still defaults to the
  upload time.

### Breaking

- Modification-time parameters change from `Option<i64>` to
  `Option<ModificationTime>`. `None` needs no change. For an offset timestamp:

  ```rust
  use proton_drive_rs::ModificationTime;
  let modified: ModificationTime = "2026-11-05T09:55:00.1234567+08:00".parse()?;
  // Pass Some(modified) to create_folder or a streaming upload.
  ```

  For epoch seconds, add `chrono = "0.4"` to the caller's dependencies and use
  `chrono::DateTime::from_timestamp(seconds, 0).map(|time| time.fixed_offset())`.
  This yields a UTC offset and returns `None` for an out-of-range timestamp.
- `PhotoUploadMetadata` struct literals must provide `last_modification_time`
  or use `..Default::default()`. Photo uploads no longer copy capture time into
  modification time; set both fields explicitly when that is intended.

## [0.10.1] — 2026-10-31

### Fixed

- **Address keys whose token is for an inactive account key.** An address key's
  token was decrypted with the active account keys only. A token encrypted to
  an account key since marked inactive never opened, although that key still
  opens with the password, so the address failed with "has no primary key".
  Tokens are now tried with every account key that opens, active ones first.
  Signing still uses active keys only. `AccountClient::key_report` follows the
  same chain.
- **One broken address no longer fails the account.** `AccountClient::addresses`
  failed as a whole when any one address's keys did not open. That address is
  now left out with a warning, and the others work. It fails only when no
  address opens. `address_private_keys` names the reason for a left-out
  address, and `default_address` fails with it when the left-out address is the
  default, instead of handing out the next address.

### Added

- `AccountClient::address(id)`: one address by id, failing with the reason when
  its keys did not open. `proton-drive-rs` uses it to resolve membership
  addresses, which before said "membership address not found" for such an
  address.

## [0.10.0] — 2026-10-26

### Added

- **Server-side copy.** `ProtonDriveClient::copy_node(uid, new_parent, name)`
  copies a file, or a folder with everything in it, without downloading and
  uploading it. The copy may get a new name and may land on another volume; the
  returned uid is on the target volume. Ported from the TypeScript SDK
  (`copyNode`).
- **Folder size.** `ProtonDriveClient::get_folder_size(uid)` returns a
  `FolderSize` with the total size and the number of descendants, trashed nodes
  included. Folders count as descendants, and the size is in encrypted bytes.
  Ported from the TypeScript SDK (`getFolderSize`).
- **Changing a public link.** `ProtonDriveClient::update_public_link(uid, role,
  custom_password, expiration_time)` sets the role, the custom password and the
  expiry of the link on a node. The URL does not change. `None` removes a custom
  password or an expiry. A legacy link cannot be updated. Ported from the
  TypeScript SDK (`updateSharedLink`).
- **A public link's custom password.** `PublicLink::custom_password` holds the
  custom password of a link, recovered from the stored link password, so a
  caller can keep it while `update_public_link` changes the role or the expiry.
- **Walking a public link.** `ProtonDrivePublicLinkClient::enumerate_subtree`
  and `enumerate_subtree_reporting` return every node below a shared folder,
  breadth first, listing several folders of a level at once.
- **Bookmark names.** `list_bookmarks` now decrypts the bookmarked item's name
  into `Bookmark::node_name`, and returns the link's custom password in the new
  `Bookmark::custom_password` field.
- **Album capabilities from the C# SDK** (`a36cc423`):
  - `ProtonPhotosClient::set_album_cover`;
  - `ProtonPhotosClient::delete_album_saving_photos`, which on
    `AlbumContainsPhotosNotInTimeline` (code 200302) saves the photos that are
    only in the album to the timeline and deletes the album again;
  - `add_photos_to_album` adds photos from another volume by copying them in,
    instead of refusing them;
  - a photo group the server reports as incomplete is retried once with the
    missing related photos.
- `ResponseCode::AlbumContainsPhotosNotInTimeline`.
- `ApiHttpClient::post_query`, a POST that only reads and may be sent again.

### Changed

- **A read is sent again when its connection drops.** A GET, a block download or
  a `post_query` that loses its connection mid-request or while reading the body
  is retried under the client's retry policy. A write still is not: it may have
  been applied. Read-only POSTs in `proton-drive-rs` (link details, thumbnails,
  photo duplicates, `checkAvailableHashes`) now use `post_query`.
- `Debug` for `PublicLink` and `Bookmark` no longer prints the URL or the
  custom password; it shows `<redacted>` instead.
- `remove_photos_from_album` refuses a photo on another volume per photo, in
  the input order, without sending it.

### Fixed

- A bookmark's URL fragment is now only the generated password, as in the URL
  the web client shows. It used to include the custom password as well.

### Breaking

- `Bookmark` and `PublicLink` have a new public field, `custom_password`. Code
  that builds either with a struct literal must set it.
- `ResponseCode` has a new variant. An exhaustive `match` on it needs an arm.
