//! The high-level Drive client: what it holds and how it is configured.
//!
//! Its operations live in one module per area; each adds its own
//! `impl ProtonDriveClient` block.

mod albums;
mod bookmarks;
mod devices;
mod download;
mod events;
mod folders;
mod invitations;
mod keys;
mod moves;
mod nodes;
mod photo_transfers;
mod photos;
mod public_links;
mod revisions;
mod sharing;
#[cfg(test)]
pub(crate) mod test_server;
mod thumbnails;
mod trash;
mod upload;
mod upload_blocks;
mod upload_drafts;
mod upload_small;
mod volumes;

pub use nodes::{existing_node, is_proton_document};
pub(crate) use nodes::{reencrypt_name, validate_node_name};
pub use public_links::parse_public_link_url;
pub(crate) use thumbnails::MAX_THUMBNAIL_IDS_PER_REQUEST;
pub use upload::{RevisionUpload, SealedUpload};
pub(crate) use upload_blocks::{BlockPipeline, PhotoClaims};
pub(crate) use upload_drafts::RevisionDraft;

use keys::ParentKeyId;

use std::collections::HashMap;
use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, KeyInit, Mac};
use lru::LruCache;
use proton_sdk::account::{AccountClient, KeyPassphrases, KeySalt};
use proton_sdk::cache::{CacheRepository, InMemoryCacheRepository};
use proton_sdk::crypto::{ContentKey, PrivateKey};
use proton_sdk::error::{ProtonApiError, ProtonError, Result};
use proton_sdk::http::ApiHttpClient;
use proton_sdk::ids::{AddressId, LinkId, NodeUid, ShareId, VolumeId};
use proton_sdk::session::ProtonApiSession;
use proton_sdk::telemetry::{NoopTelemetry, Telemetry};
use sha2::Sha256;
use tokio::sync::{Mutex, RwLock, Semaphore};

use crate::cache::DriveEntityCache;
use crate::dtos::{AggregateLinksResponse, MyFilesShareResponse};
use crate::node::Node;
use crate::single_flight::SingleFlight;
use crate::transport::RevisionTransport;

/// Maximum links per batch trash/restore/delete request (C#
/// `NodeOperations.MaximumBatchCount`).
pub(crate) const MAX_BATCH_COUNT: usize = 150;

/// Link-detail batches fetched at once, per volume, when enumerating nodes.
pub(crate) const MAX_CONCURRENT_DETAIL_FETCHES: usize = 4;

/// Nodes decrypted at once within one batch of link details.
///
/// Each build runs its PGP work on the blocking pool (`crypto::decrypt_link_*`),
/// so this is what spreads a folder listing's per-node S2K derivations over
/// several cores; the author-key lookups it also overlaps are the smaller half.
const MAX_CONCURRENT_NODE_BUILDS: usize = 8;

/// Content blocks a client keeps in memory at once, across every transfer it is
/// running — downloads and uploads alike.
///
/// [`MAX_CONCURRENT_BLOCK_DOWNLOADS`] and [`MAX_CONCURRENT_BLOCK_UPLOADS`] bound
/// one file; nothing bounded the host, so N concurrent transfers cost N times
/// that — a mount pinning a handful of large files could hold hundreds of MiB of
/// block buffers. This is the missing global ceiling (TypeScript caps concurrent
/// *files* instead, in `internal/download/queue.ts`; capping blocks bounds the
/// memory directly).
///
/// Sized a little above one file's pipeline (an upload holds up to
/// 14 permits, see `MAX_CONCURRENT_BLOCK_ENCRYPTS`) so a lone transfer still
/// saturates it and a second one is not starved.
pub(crate) const DEFAULT_MAX_INFLIGHT_BLOCKS: usize = 16;

/// Where Proton serves public links: `{base}/urls/{token}#{password}`.
/// Another server speaking the Proton Drive API serves them elsewhere; see
/// [`ProtonDriveClient::with_public_link_base`].
pub const DEFAULT_PUBLIC_LINK_BASE: &str = "https://drive.proton.me";

/// High-level Proton Drive client.
///
/// Holds an authenticated session plus an [`AccountClient`]. Because Proton's
/// key model requires the mailbox password for decryption, the client is
/// constructed with it (see [`ProtonDriveClient::new`]).
#[derive(Clone)]
pub struct ProtonDriveClient {
    http: ApiHttpClient,
    account: AccountClient,
    /// In-memory session/secret cache: the resolved My Files share key, root,
    /// volume id and per-folder decrypted node keys. Mirrors the C#
    /// `DriveSecretCache` (kept in-memory; PGP keys are not serialized here).
    cache: Arc<Mutex<DriveCache>>,
    /// Persistable entity cache (node metadata, ids). Mirrors C#
    /// `DriveEntityCache`; defaults to an in-memory repository but accepts any
    /// [`CacheRepository`] (e.g. an encrypted/on-disk one) via
    /// [`ProtonDriveClient::with_entity_cache`].
    entities: DriveEntityCache,
    /// Telemetry sink for instrumented operations. Defaults to
    /// [`NoopTelemetry`]; supply one via
    /// [`ProtonDriveClient::with_telemetry`].
    telemetry: Arc<dyn Telemetry>,
    /// Global cap on content blocks resident in memory across *all* downloads
    /// this client is running. See
    /// [`with_max_inflight_blocks`](ProtonDriveClient::with_max_inflight_blocks).
    /// Shared across clones, which is the point: the bound is per host, not per
    /// download.
    block_slots: Arc<Semaphore>,
    /// Explicit substitute for upstream's `DriveSmallFileUpload` remote flag.
    small_file_upload: Arc<AtomicBool>,
    /// Serializes the My Files and Photos bootstraps against themselves.
    ///
    /// [`ensure_my_files`](ProtonDriveClient::ensure_my_files) and
    /// [`ensure_photos`](ProtonDriveClient::ensure_photos) are check-then-act:
    /// they read `cache`, drop its guard, fetch and decrypt a share over the
    /// network, then re-acquire and store. Concurrent first calls would each run
    /// the whole bootstrap. Holding this across the network is safe precisely
    /// because it guards nothing else — `cache` stays free for every other
    /// caller — and the loser re-checks and finds the work already done.
    bootstrap: Arc<Bootstrap>,
    /// In-flight [`get_node`](ProtonDriveClient::get_node) loads. Concurrent
    /// lookups of the same node used to issue one link-details request and one
    /// S2K each; now the first runs and the rest wait on it.
    node_loads: Arc<SingleFlight<NodeUid, Option<Node>>>,
    /// In-flight parent-key resolutions, keyed by the volume, the key being
    /// resolved, and the photos routing flag. Siblings enumerated concurrently
    /// all want the same folder key, and resolving it walks (and decrypts) the
    /// whole ancestor chain.
    parent_key_loads: Arc<SingleFlight<(VolumeId, ParentKeyId, bool), PrivateKey>>,
    /// Serializes context-share lookups against moves and remote invalidations.
    ///
    /// Lookups hold a read guard through cache/network/cache; context-changing
    /// operations hold a write guard through pre/post invalidation and the
    /// request. This makes stale cache reinsertion impossible without changing
    /// the normal HTTP error path.
    context_share_gate: Arc<RwLock<()>>,
    /// The origin public links are built on when the API does not name one
    /// (bookmarks carry only a token). See
    /// [`with_public_link_base`](ProtonDriveClient::with_public_link_base).
    public_link_base: Arc<str>,
}

/// The one-time-per-account setup that [`ProtonDriveClient`] single-flights.
/// Separate locks: a Photos bootstrap has no reason to wait behind a My Files
/// one, and neither ever waits on the other.
#[derive(Default)]
struct Bootstrap {
    my_files: Mutex<()>,
    photos: Mutex<()>,
}

/// Upper bound on decrypted folder node keys held in memory. Reached only by a
/// daemon that has navigated into more than this many distinct folders; eviction
/// is always safe (a missing key is re-derived from the parent chain or, for a
/// root, the share key), so this caps memory rather than changing behavior. See
/// SDK plan #9.
const FOLDER_KEY_CACHE_CAP: usize = 512;

/// Upper bound on node-to-context-share mappings held in memory. A miss is safe:
/// the context endpoint is read-only and repopulates the entry.
const CONTEXT_SHARE_CACHE_CAP: usize = 512;

/// Upper bound on files whose thumbnail lookup is remembered (about 200 bytes
/// each). A gallery grid asks for the same files again when it scrolls back,
/// retries, or falls back from a thumbnail to a preview; a miss repeats the
/// link and revision requests.
const THUMBNAIL_TARGET_CACHE_CAP: usize = 4096;

/// What fetching a file's thumbnails needs: its content key and the
/// thumbnail block ids of its active revision, by thumbnail type.
#[derive(Clone)]
struct ThumbnailTargets {
    content_key: ContentKey,
    ids: Vec<(i32, String)>,
}

struct DriveCache {
    main_volume_id: Option<VolumeId>,
    my_files_share: Option<ShareKey>,
    my_files_root: Option<NodeUid>,
    /// Resolved Photos share + root, populated on first photos access. `None`
    /// until [`ProtonDriveClient::ensure_photos`] runs; the share fields stay
    /// `None` when the account has no photos volume yet.
    photos_share: Option<ShareKey>,
    photos_root: Option<NodeUid>,
    /// `Some(false)` records a confirmed-absent photos volume so we don't re-hit
    /// `v2/shares/photos` on every timeline page; `None` means "not yet checked".
    photos_volume_exists: Option<bool>,
    /// Decrypted node key per folder, used as the parent key for its children.
    /// Bounded LRU ([`FOLDER_KEY_CACHE_CAP`]): a long-running daemon would
    /// otherwise accumulate one entry per folder ever visited and never release
    /// them. Entries are also dropped on the matching remote event
    /// ([`ProtonDriveClient::invalidate_caches_for_event`]).
    folder_keys: LruCache<NodeUid, PrivateKey>,
    /// Decrypted hash key per folder, which names its children. Every upload,
    /// folder creation, rename and move into a folder needs it, and fetching
    /// it cost one link read each time. A folder's hash key never changes, but
    /// entries are dropped with [`folder_keys`](Self::folder_keys) all the same.
    folder_hash_keys: LruCache<NodeUid, Vec<u8>>,
    /// Thumbnail lookups per file. Dropped with the node's events, and on a
    /// failed fetch, since a new revision has new thumbnail ids.
    thumbnail_targets: LruCache<NodeUid, ThumbnailTargets>,
    /// The membership share behind each node another user shares with us, keyed
    /// by the shared node itself (which is that share's root link). `None` until
    /// [`ProtonDriveClient::shared_with_me_shares`] pages `v2/sharedwithme`.
    shared_with_me_shares: Option<HashMap<NodeUid, ShareId>>,
    /// The highest (closest-to-root) share through which each node is reached.
    /// Move, subtree deletion, and access-change invalidations clear the cache
    /// because one event can affect mappings beyond the node it names.
    context_share_ids: LruCache<NodeUid, ShareId>,
}

impl Default for DriveCache {
    fn default() -> Self {
        Self {
            main_volume_id: None,
            my_files_share: None,
            my_files_root: None,
            photos_share: None,
            photos_root: None,
            photos_volume_exists: None,
            folder_keys: LruCache::new(
                NonZeroUsize::new(FOLDER_KEY_CACHE_CAP).expect("cap is non-zero"),
            ),
            folder_hash_keys: LruCache::new(
                NonZeroUsize::new(FOLDER_KEY_CACHE_CAP).expect("cap is non-zero"),
            ),
            thumbnail_targets: LruCache::new(
                NonZeroUsize::new(THUMBNAIL_TARGET_CACHE_CAP).expect("cap is non-zero"),
            ),
            shared_with_me_shares: None,
            context_share_ids: LruCache::new(
                NonZeroUsize::new(CONTEXT_SHARE_CACHE_CAP).expect("cap is non-zero"),
            ),
        }
    }
}

#[derive(Clone)]
struct ShareKey {
    share_id: ShareId,
    /// The address that owns the share — the membership/signing address used
    /// when creating nodes under it.
    address_id: AddressId,
    key: PrivateKey,
}

impl ProtonDriveClient {
    /// Build a Drive client from a resumed session and the mailbox password.
    ///
    /// The entity cache defaults to an in-memory store; use
    /// [`with_entity_cache`](Self::with_entity_cache) to supply a persistent
    /// (e.g. encrypted/on-disk) [`CacheRepository`].
    pub fn new(session: &ProtonApiSession, mailbox_password: impl Into<Vec<u8>>) -> Self {
        Self::with_entity_cache(session, mailbox_password, InMemoryCacheRepository::shared())
    }

    /// Build a Drive client backed by a caller-supplied entity-cache
    /// repository. Wrap it in an
    /// [`EncryptedCacheRepository`](proton_sdk::cache::EncryptedCacheRepository)
    /// and/or an on-disk implementation to persist node metadata across runs.
    pub fn with_entity_cache(
        session: &ProtonApiSession,
        mailbox_password: impl Into<Vec<u8>>,
        entity_repository: Arc<dyn CacheRepository>,
    ) -> Self {
        Self {
            http: session.http().with_base_route("drive/"),
            account: AccountClient::new(session, mailbox_password),
            cache: Arc::new(Mutex::new(DriveCache::default())),
            entities: DriveEntityCache::new(entity_repository),
            telemetry: NoopTelemetry::shared(),
            block_slots: Arc::new(Semaphore::new(DEFAULT_MAX_INFLIGHT_BLOCKS)),
            small_file_upload: Arc::new(AtomicBool::new(false)),
            bootstrap: Arc::new(Bootstrap::default()),
            node_loads: Arc::new(SingleFlight::default()),
            parent_key_loads: Arc::new(SingleFlight::default()),
            context_share_gate: Arc::new(RwLock::new(())),
            public_link_base: Arc::from(DEFAULT_PUBLIC_LINK_BASE),
        }
    }

    /// Build a Drive client whose key chain unlocks from already-known key
    /// salts, so no `core/v4/keys/salts` call is made.
    ///
    /// That endpoint needs the `locked` scope, which a token from
    /// `auth/v4/refresh` does not carry — a daemon that resumes a persisted
    /// session would otherwise fail every start with a 403 once its original
    /// login token has been refreshed. Capture the salts right after login via
    /// [`account`](Self::account) + [`AccountClient::key_salts`], persist them
    /// with the session, and pass them here on resume.
    pub fn with_key_salts(
        session: &ProtonApiSession,
        mailbox_password: impl Into<Vec<u8>>,
        key_salts: Vec<KeySalt>,
    ) -> Self {
        Self::with_account(
            session,
            AccountClient::with_key_salts(session, mailbox_password, key_salts),
        )
    }

    /// Build a Drive client whose key chain unlocks from per-key passphrases
    /// already derived, with no mailbox password at all.
    ///
    /// For a client that persists a session: storing the derived passphrases
    /// ([`AccountClient::key_passphrases`], captured right after login) in
    /// place of the mailbox password means the store never holds the
    /// password itself — which, on a single-password account, is the login
    /// password. They unlock the keys all the same, so keep them as secret.
    pub fn with_key_passphrases(
        session: &ProtonApiSession,
        key_passphrases: KeyPassphrases,
    ) -> Self {
        Self::with_account(
            session,
            AccountClient::with_key_passphrases(session, key_passphrases),
        )
    }

    fn with_account(session: &ProtonApiSession, account: AccountClient) -> Self {
        Self {
            http: session.http().with_base_route("drive/"),
            account,
            cache: Arc::new(Mutex::new(DriveCache::default())),
            entities: DriveEntityCache::new(InMemoryCacheRepository::shared()),
            telemetry: NoopTelemetry::shared(),
            block_slots: Arc::new(Semaphore::new(DEFAULT_MAX_INFLIGHT_BLOCKS)),
            small_file_upload: Arc::new(AtomicBool::new(false)),
            bootstrap: Arc::new(Bootstrap::default()),
            node_loads: Arc::new(SingleFlight::default()),
            parent_key_loads: Arc::new(SingleFlight::default()),
            context_share_gate: Arc::new(RwLock::new(())),
            public_link_base: Arc::from(DEFAULT_PUBLIC_LINK_BASE),
        }
    }

    /// The account client backing this Drive client's key chain.
    pub fn account(&self) -> &AccountClient {
        &self.account
    }

    /// The address the My Files share belongs to, and the keys its passphrase
    /// is encrypted to (see [`proton_sdk::crypto::recipients`]). Decrypts
    /// nothing and creates nothing, so it answers even when the share key does
    /// not open: matched against
    /// [`AccountClient::key_report`](proton_sdk::account::AccountClient::key_report),
    /// it names the address key My Files needs.
    pub async fn my_files_share_recipients(&self) -> Result<(AddressId, Vec<Option<String>>)> {
        let response: MyFilesShareResponse = self.http.get("v2/shares/my-files").await?;
        let recipients = proton_sdk::crypto::recipients(&response.share.passphrase)?;
        Ok((response.share.address_id, recipients))
    }

    /// Total account storage usage (`MaxSpace`/`UsedSpace`), account-wide across
    /// all Proton products. Convenience passthrough to
    /// [`AccountClient::quota`](proton_sdk::account::AccountClient::quota).
    pub async fn quota(&self) -> Result<proton_sdk::account::Quota> {
        self.account.quota().await
    }

    /// Swap in a caller-supplied entity-cache repository on an already-built
    /// client.
    ///
    /// [`with_entity_cache`](Self::with_entity_cache) is a constructor, so it
    /// cannot be combined with [`with_key_salts`](Self::with_key_salts) — and a
    /// client that resumes a persisted session needs the salts *and* wants a
    /// persistent cache. This is the chainable form, so both are reachable:
    ///
    /// ```ignore
    /// let client = ProtonDriveClient::with_key_salts(&session, password, salts)
    ///     .with_entity_repository(my_repo);
    /// ```
    ///
    /// The repository holds *decrypted* node metadata (names, sizes, parents) —
    /// never key material, which stays in the in-memory secret cache — so a
    /// persistent implementation should be encrypted at rest unless the caller
    /// already persists the same metadata itself.
    pub fn with_entity_repository(mut self, entity_repository: Arc<dyn CacheRepository>) -> Self {
        self.entities = DriveEntityCache::new(entity_repository);
        self
    }

    /// Attach a telemetry observer to receive a
    /// [`TelemetryEvent`](proton_sdk::telemetry::TelemetryEvent) for each
    /// instrumented operation (transfers, navigation, mutations) plus a
    /// per-request event from the shared HTTP client (`http_request` for API
    /// calls, `storage_download` / `storage_upload` for block storage).
    /// Defaults to a no-op sink; pass
    /// [`TracingTelemetry::shared`](proton_sdk::telemetry::TracingTelemetry::shared)
    /// to bridge into `tracing`, or any custom [`Telemetry`] implementation.
    pub fn with_telemetry(mut self, telemetry: Arc<dyn Telemetry>) -> Self {
        // Also feed the shared HTTP client so per-request events (the
        // `http_request` / `storage_download` / `storage_upload` ops) reach the
        // same sink as the high-level Drive ops.
        self.http.set_telemetry(telemetry.clone());
        self.telemetry = telemetry;
        self
    }

    /// Cap the content blocks this client holds in memory at once, across every
    /// transfer it is running — downloads *and* uploads. Defaults to
    /// `DEFAULT_MAX_INFLIGHT_BLOCKS`.
    ///
    /// A permit is held from the moment a block's fetch starts until its
    /// plaintext is consumed (download), or from the moment its plaintext is
    /// read until its ciphertext has been stored (upload), so
    /// `blocks * BLOCK_SIZE` is roughly the ceiling on resident block memory —
    /// the knob to turn down on a memory-constrained host, at the cost of
    /// transfer throughput. Must be non-zero; a zero cap would deadlock every
    /// transfer, so it is clamped to 1. Setting it to 1 serializes block
    /// transfers entirely, which is what the throughput comparison in
    /// `PERF_PLAN.md` uses to reproduce the pre-pipeline behavior.
    ///
    /// Applies to this client and every clone made from it *afterwards*; clones
    /// already taken keep the previous cap (they share the previous semaphore).
    pub fn with_max_inflight_blocks(mut self, blocks: usize) -> Self {
        self.block_slots = Arc::new(Semaphore::new(blocks.max(1)));
        self
    }

    /// Enable or disable the atomic small-file upload endpoint.
    ///
    /// Disabled by default because upstream protects the endpoint with the
    /// `DriveSmallFileUpload` remote feature flag, which this crate does not
    /// currently fetch. The setting is shared by all clones.
    pub fn with_small_file_upload(self, enabled: bool) -> Self {
        self.small_file_upload.store(enabled, Ordering::Relaxed);
        self
    }

    /// Build public link URLs on `base` (for example `https://drive.example.org`)
    /// instead of [`DEFAULT_PUBLIC_LINK_BASE`].
    ///
    /// Only links whose URL the client rebuilds itself use it: bookmarks, whose
    /// API answer carries only the token. Links the API answers with a
    /// `PublicUrl` keep the server's URL. A trailing slash is dropped.
    pub fn with_public_link_base(mut self, base: impl AsRef<str>) -> Self {
        self.public_link_base = Arc::from(base.as_ref().trim_end_matches('/'));
        self
    }

    /// The URL of the public link `token`, with `password` as its fragment.
    pub(crate) fn public_link_url(&self, token: &str, password: &str) -> String {
        format!("{}/urls/{token}#{password}", self.public_link_base)
    }

    /// The global in-flight block permits, for [`RevisionReader`], the
    /// whole-file download path and the upload pipeline to acquire against.
    pub(crate) fn block_slots(&self) -> Arc<Semaphore> {
        self.block_slots.clone()
    }

    /// What a [`RevisionReader`] needs from this client, and nothing else.
    ///
    /// The session is `Static` because an ordinary bearer session refreshes its
    /// own tokens inside [`ApiHttpClient`] on a 401; by the time an error
    /// reaches the transport there is nothing left to retry. The visitor path
    /// supplies a session that can genuinely be renewed.
    pub(crate) fn revision_transport(&self) -> RevisionTransport {
        RevisionTransport::authenticated(self.http.clone(), self.block_slots())
    }
}

/// Whether an API error means the requested entity simply is not there.
///
/// Both `DoesNotExist` in the envelope and a bare HTTP 404 occur in the wild for
/// the same condition, depending on the endpoint.
fn is_not_found(error: &ProtonError) -> bool {
    matches!(
        error,
        ProtonError::Api(e)
            if e.code == proton_sdk::api::ResponseCode::DoesNotExist || e.http_status == 404
    )
}

/// base64-encode bytes with the standard alphabet.
fn base64_encode(bytes: impl AsRef<[u8]>) -> String {
    BASE64.encode(bytes)
}

/// The current Unix epoch, in seconds.
fn now_epoch_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Split a `1001 MultipleResponses` batch envelope into one outcome per link,
/// in the order the API listed them. A non-success per-link code becomes a
/// [`ProtonApiError`] carrying that code — callers that need to branch on
/// *why* a link failed (C# `MoveNodesAsync`'s per-node result) get the machine
/// -readable code, not just a message. `http_status` is the batch request's own
/// 200: the transport succeeded, the individual link did not.
pub(crate) fn aggregate_outcomes(response: AggregateLinksResponse) -> Vec<(LinkId, Result<()>)> {
    response
        .responses
        .into_iter()
        .map(|pair| {
            let outcome = if pair.response.is_success() {
                Ok(())
            } else {
                Err(ProtonError::Api(ProtonApiError {
                    code: pair.response.code,
                    http_status: 200,
                    message: pair.response.error_message.unwrap_or_default(),
                    details: pair.response.details,
                }))
            };
            (pair.link_id, outcome)
        })
        .collect()
}

/// HMAC-SHA256 of `data` under `key` (the parent folder hash key).
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Run `request`, and meanwhile `follow_up` for `expected`, which the answer is
/// expected to name. Returns the follow-up with the value it was made for; one
/// that failed is `None`, for the caller to make again when it knows better.
async fn with_head_start<A, B, F: Future<Output = Result<B>>>(
    request: impl Future<Output = Result<A>>,
    expected: Option<String>,
    follow_up: impl FnOnce(String) -> F,
) -> Result<(A, Option<(String, B)>)> {
    let Some(expected) = expected else {
        return Ok((request.await?, None));
    };
    let early = async { Ok(follow_up(expected.clone()).await.ok()) };
    let (answer, early) = futures::future::try_join(request, early).await?;
    Ok((answer, early.map(|early| (expected, early))))
}

#[cfg(test)]
mod tests {
    use super::{
        CONTEXT_SHARE_CACHE_CAP, DriveCache, FOLDER_KEY_CACHE_CAP, aggregate_outcomes,
        with_head_start,
    };
    use crate::dtos::{AggregateLinksResponse, LinkIdResponsePair};
    use proton_sdk::api::{ApiResponse, ResponseCode};
    use proton_sdk::error::ProtonError;
    use proton_sdk::ids::{LinkId, NodeUid, ShareId, VolumeId};

    #[tokio::test]
    async fn a_head_start_runs_beside_the_request_it_guesses_at() {
        // Each side waits for the other, so this only ends if both run at once.
        let meet = tokio::sync::Barrier::new(2);
        let request = async {
            meet.wait().await;
            Ok("details")
        };
        let follow_up = |id: String| {
            let meet = &meet;
            async move {
                meet.wait().await;
                Ok(format!("blocks of {id}"))
            }
        };
        let both = with_head_start(request, Some("r1".into()), follow_up);
        let both = tokio::time::timeout(std::time::Duration::from_secs(5), both);
        let (details, early) = both.await.expect("ran one after the other").unwrap();
        assert_eq!(details, "details");
        assert_eq!(early, Some(("r1".into(), "blocks of r1".into())));
    }

    #[tokio::test]
    async fn a_head_start_that_fails_is_not_the_requests_failure() {
        let failed = || ProtonError::invalid_operation("no such revision");
        let (details, early) = with_head_start(async { Ok(1) }, Some("gone".into()), |_| async {
            Err::<(), _>(failed())
        })
        .await
        .unwrap();
        assert_eq!((details, early), (1, None));

        // Without a guess nothing is asked early.
        let (_, early) = with_head_start(async { Ok(1) }, None, |_| async {
            panic!("asked for an unknown revision");
            #[allow(unreachable_code)]
            Ok(())
        })
        .await
        .unwrap();
        assert!(early.is_none());

        // A failed request does not wait for the follow-up.
        let request = async { Err::<(), _>(failed()) };
        let never = |_| std::future::pending::<Result<(), ProtonError>>();
        assert!(
            with_head_start(request, Some("r".into()), never)
                .await
                .is_err()
        );
    }

    /// A batch envelope with one successful link and one that failed with `code`.
    fn mixed_aggregate(code: ResponseCode) -> AggregateLinksResponse {
        AggregateLinksResponse {
            responses: vec![
                LinkIdResponsePair {
                    link_id: LinkId::new("ok-link"),
                    response: ApiResponse {
                        code: ResponseCode::Success,
                        error_message: None,
                        details: None,
                    },
                },
                LinkIdResponsePair {
                    link_id: LinkId::new("bad-link"),
                    response: ApiResponse {
                        code,
                        error_message: Some("nope".to_string()),
                        details: None,
                    },
                },
            ],
        }
    }

    #[test]
    fn aggregate_outcomes_keeps_per_link_codes() {
        let outcomes = aggregate_outcomes(mixed_aggregate(ResponseCode::DoesNotExist));

        assert_eq!(outcomes.len(), 2, "one outcome per link, in response order");
        assert_eq!(outcomes[0].0, LinkId::new("ok-link"));
        assert!(outcomes[0].1.is_ok());
        assert_eq!(outcomes[1].0, LinkId::new("bad-link"));
        // A failed link keeps the machine-readable code — the whole point of
        // reporting per-node move outcomes instead of one formatted message.
        match outcomes[1].1.as_ref().expect_err("bad-link must fail") {
            ProtonError::Api(e) => {
                assert_eq!(e.code, ResponseCode::DoesNotExist);
                assert_eq!(e.message, "nope");
                assert_eq!(e.http_status, 200, "the batch request itself succeeded");
            }
            other => panic!("expected an API error, got {other:?}"),
        }
    }

    #[test]
    fn folder_key_cache_is_bounded() {
        // The LRU that plan #9 introduced must actually carry the cap, or the
        // daemon leaks one decrypted folder key per folder ever visited.
        let cache = DriveCache::default();
        assert_eq!(cache.folder_keys.cap().get(), FOLDER_KEY_CACHE_CAP);
        assert_eq!(cache.folder_hash_keys.cap().get(), FOLDER_KEY_CACHE_CAP);
    }

    #[test]
    fn context_share_cache_is_bounded_and_promotes_hits() {
        let mut cache = DriveCache::default();
        assert_eq!(cache.context_share_ids.cap().get(), CONTEXT_SHARE_CACHE_CAP);

        for index in 0..CONTEXT_SHARE_CACHE_CAP {
            cache.context_share_ids.put(
                NodeUid::new(
                    VolumeId::new("volume-1"),
                    LinkId::new(format!("link-{index}")),
                ),
                ShareId::new(format!("share-{index}")),
            );
        }

        let oldest = NodeUid::new(VolumeId::new("volume-1"), LinkId::new("link-0"));
        assert_eq!(
            cache.context_share_ids.get(&oldest),
            Some(&ShareId::new("share-0"))
        );
        cache.context_share_ids.put(
            NodeUid::new(VolumeId::new("volume-1"), LinkId::new("overflow")),
            ShareId::new("overflow-share"),
        );

        assert!(
            cache.context_share_ids.peek(&oldest).is_some(),
            "a hit must promote the entry"
        );
        assert!(
            cache
                .context_share_ids
                .peek(&NodeUid::new(
                    VolumeId::new("volume-1"),
                    LinkId::new("link-1")
                ))
                .is_none(),
            "the least-recently-used entry must be evicted"
        );
    }
}
