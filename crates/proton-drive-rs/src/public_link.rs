//! Consuming a public share link — the read side of someone *else's* link.
//!
//! Ported from the TypeScript SDK (`internal/sharingPublic`, exposed as
//! `ProtonDrivePublicLinkClient`); the C# SDK has no equivalent.
//! [`ProtonDriveClient::create_public_link`](crate::ProtonDriveClient::create_public_link)
//! is the mirror image of this module — it *mints* the link this opens.
//!
//! A visitor needs no Proton account. The flow is:
//!
//! 1. `GET urls/{token}/info` (unauthenticated) opens an SRP handshake and says
//!    whether a custom password is also required.
//! 2. `POST urls/{token}/auth` completes it, returning an anonymous session
//!    (`x-pm-uid` + bearer) and the link's encrypted share key.
//! 3. The share key is unlocked with the link password: bcrypt-derive the key
//!    password from `SharePasswordSalt`, symmetrically decrypt `SharePassphrase`
//!    with it, then unlock `ShareKey` with the recovered passphrase.
//!
//! After that the *ordinary* Drive endpoints serve the shared subtree — only the
//! session headers and the root key differ — so node listing and download reuse
//! the same wire shapes as [`crate::ProtonDriveClient`].
//!
//! ## Verification
//!
//! Signature verification is deliberately absent here. Verifying authorship
//! needs the owner's public keys from `core/v4/keys/all`, which an anonymous
//! visitor cannot read; the TypeScript SDK disables the same fallback
//! (`SharingPublicNodesCryptoService.allowContentKeyPacketFallbackVerification =
//! false`). Nodes come back with a default [`NodeVerification`], i.e. nothing
//! claimed, rather than a verification that silently passed.

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures::stream::{self, StreamExt, TryStreamExt};
use lru::LruCache;
use tokio::sync::Semaphore;

use proton_sdk::config::ProtonClientConfiguration;
use proton_sdk::crypto::{
    ContentKey, DEFAULT_BIT_LENGTH, PrivateKey, decrypt_armored_with_password,
    derive_key_passphrase, generate_node_hash_key, generate_node_key, generate_proofs_trusting,
};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::http::{
    ApiHttpClient, Observed, Tokens, get_unauthenticated_observed, post_unauthenticated_observed,
};
use proton_sdk::ids::{LinkId, NodeUid, SessionId, VolumeId};
use proton_sdk::telemetry::{NoopTelemetry, Telemetry};

use crate::client::{
    BlockPipeline, DEFAULT_MAX_INFLIGHT_BLOCKS, MAX_BATCH_COUNT, MAX_CONCURRENT_DETAIL_FETCHES,
    MAX_THUMBNAIL_IDS_PER_REQUEST, PhotoClaims, RevisionDraft, aggregate_outcomes, hmac_sha256,
    parse_public_link_url, reencrypt_name, validate_node_name,
};
use crate::crypto::{decrypt_extended_attributes_unverified, decrypt_link, decrypt_link_blocking};

/// Nodes built at once from one batch of link details, as in the account client.
const MAX_CONCURRENT_NODE_BUILDS: usize = 8;
use crate::dtos::{
    AggregateLinksResponse, FileCreationRequest, FileCreationResponse, FileDto,
    FolderChildrenResponse, FolderCreationRequest, FolderCreationResponse, HashCheckRequest,
    HashCheckResponse, LinkDetailsDto, LinkDetailsRequest, LinkDetailsResponse, LinkType,
    MultipleLinksRequest, PublicLinkAuthRequest, PublicLinkAuthResponse, PublicLinkInfoResponse,
    RenameLinkRequest, RevisionCreationRequest, RevisionCreationResponse,
    ThumbnailBlockListRequest, ThumbnailBlockListResponse,
};
use crate::node::{FileThumbnail, Node, NodeKind, RevisionState, Thumbnail, ThumbnailType};
use crate::revision::{
    BlockTargets, MAX_CONCURRENT_BLOCK_DOWNLOADS, RevisionReader, decrypt_block_blocking,
};
use crate::sharing::MemberRole;
use crate::single_flight::SingleFlight;
use crate::transport::{BlockSession, RevisionTransport, rank_block_sizes};

/// How many folders of one level [`ProtonDrivePublicLinkClient::enumerate_subtree`]
/// lists at once. Each listing fans out again into up to
/// [`MAX_CONCURRENT_DETAIL_FETCHES`] detail batches, so this multiplies the
/// requests in flight; six keeps them in the low tens.
const MAX_CONCURRENT_FOLDER_LISTINGS: usize = 6;

/// What Proton says about one file's hash, see
/// [`check_hashes`](ProtonDrivePublicLinkClient::check_hashes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashVerdict {
    Safe,
    /// The hash is in Proton's malware database.
    Malware,
    /// The file could not be checked; the server's message for the user.
    Unknown(String),
}

/// Link metadata readable before authenticating, from `GET urls/{token}/info`.
///
/// Fetch it with [`ProtonDrivePublicLinkClient::info`] to learn whether the user
/// must also be prompted for a custom password before
/// [`open`](ProtonDrivePublicLinkClient::open) can succeed.
#[derive(Debug, Clone)]
pub struct PublicLinkInfo {
    /// The link needs a custom password in addition to the URL fragment.
    pub is_custom_password_protected: bool,
    /// A legacy link, which neither this SDK nor the upstream TypeScript SDK
    /// can open.
    pub is_legacy: bool,
    /// Non-zero for links owned by another Proton app (Docs and friends) rather
    /// than by Drive.
    pub vendor_type: i32,
}

/// Everything needed to run the handshake, and nothing that a completed
/// handshake produced.
///
/// Split out from [`PublicLinkSession`] so a session can be *constructed* around
/// an already-authenticated client while still being able to replay the
/// handshake later — the credentials outlive any particular session.
struct Credentials {
    config: ProtonClientConfiguration,
    token: String,
    /// URL fragment password concatenated with any custom password — the TS SDK
    /// treats the pair as one secret throughout.
    password: String,
    /// Where the handshake, and every session it mints, reports its requests.
    telemetry: Arc<dyn Telemetry>,
}

/// The labels the handshake's requests report. Fixed strings, because the
/// paths carry the link's token.
const INFO_ENDPOINT: &str = "drive/urls/{token}/info";
const AUTH_ENDPOINT: &str = "drive/urls/{token}/auth";

/// What one completed handshake yields.
struct AuthOutcome {
    http: ApiHttpClient,
    share_key: PrivateKey,
    root_uid: NodeUid,
    public_role: MemberRole,
}

impl Credentials {
    async fn info(&self) -> Result<PublicLinkInfoResponse> {
        get_unauthenticated_observed(
            &self.config,
            &format!("drive/urls/{}/info", self.token),
            Some(Observed {
                endpoint: INFO_ENDPOINT,
                telemetry: &self.telemetry,
            }),
        )
        .await
    }

    /// Run the SRP handshake and unlock the share key.
    async fn auth(&self) -> Result<AuthOutcome> {
        let info = self.info().await?;
        if info.is_legacy() {
            return Err(ProtonError::invalid_operation(
                "this public link uses a legacy format that is no longer supported",
            ));
        }

        // SRP proofs are a bcrypt derivation plus 2048-bit modular
        // exponentiations — tens of milliseconds of pure CPU. Inline they stalled
        // the reactor thread; the crate offloads its crypto everywhere else
        // (`crypto::decrypt_link_verified`) and this is no different.
        let version = info.version;
        let password = self.password.clone();
        let url_password_salt = decode_base64(&info.url_password_salt, "UrlPasswordSalt")?;
        let modulus = info.modulus.clone();
        let server_ephemeral = decode_base64(&info.server_ephemeral, "ServerEphemeral")?;
        let trusted_keys = self.config.trusted_modulus_keys.clone();
        let proofs = blocking(move || {
            Ok(generate_proofs_trusting(
                version,
                password.as_bytes(),
                &url_password_salt,
                &modulus,
                &server_ephemeral,
                DEFAULT_BIT_LENGTH,
                &trusted_keys,
            )?)
        })
        .await?;

        let request = PublicLinkAuthRequest {
            client_proof: BASE64.encode(&proofs.client_proof),
            client_ephemeral: BASE64.encode(&proofs.client_ephemeral),
            srp_session: info.srp_session,
        };
        let response: PublicLinkAuthResponse = post_unauthenticated_observed(
            &self.config,
            &format!("drive/urls/{}/auth", self.token),
            &request,
            None,
            Some(Observed {
                endpoint: AUTH_ENDPOINT,
                telemetry: &self.telemetry,
            }),
        )
        .await?;

        // The server proves it knows the verifier. A mismatch means we are not
        // talking to the party that holds the link's secret — refuse before
        // handing it any further requests.
        if response.server_proof != BASE64.encode(&proofs.expected_server_proof) {
            return Err(ProtonError::invalid_operation(
                "public link server proof did not match; refusing the session",
            ));
        }

        let share_key = self.unlock_share_key(&response).await?;

        // An absent AccessToken means the server accepted an existing Proton
        // session instead of minting an anonymous one. We have no such session
        // to fall back on, so it is an error rather than a silent no-auth state.
        let access_token = response.access_token.clone().ok_or_else(|| {
            ProtonError::invalid_operation("public link auth returned no access token")
        })?;

        let http = ApiHttpClient::new(
            self.config.clone(),
            SessionId::from(response.uid.clone()),
            Tokens {
                access_token,
                // An anonymous public-link session cannot be refreshed; it is
                // re-established by replaying the handshake instead.
                refresh_token: String::new(),
            },
        )?
        // Public-link data requests take the `drive/unauth/` prefix, not the
        // `drive/` one an authenticated client uses (TS `getUnauthEndpoint`).
        // The endpoints and payloads are otherwise identical; only this prefix
        // tells the API to accept a session that has no `full`/`nondelinquent`
        // scope. Sending them to `drive/` returns 403 `MissingScopes`.
        // The session routes (`drive/urls/{token}/…`) are exempt — they run
        // unauthenticated, before this client exists.
        .with_base_route("drive/unauth/")
        // The refresh token above is empty, so `ApiHttpClient`'s built-in 401
        // handling would POST it to `auth/v4/refresh` and replace the real 401
        // with an error about refreshing. Opt out, and let the 401 reach
        // `RevisionTransport`, which recovers by replaying *this* handshake.
        .without_token_refresh();
        // A session minted by a later handshake reports to the same sink.
        http.set_telemetry(self.telemetry.clone());

        Ok(AuthOutcome {
            http,
            share_key,
            root_uid: NodeUid::new(
                response.share.volume_id.clone(),
                response.share.link_id.clone(),
            ),
            public_role: MemberRole::from_permissions(response.share.public_permissions),
        })
    }

    /// Recover the share private key from the link password.
    ///
    /// TS `SharingPublicSessionManager.decryptShareKey` →
    /// `DriveCrypto.decryptKeyWithSrpPassword`. The salt is a bcrypt salt, not
    /// the SRP one: the same `derive_key_passphrase` the create side used to
    /// wrap this passphrase.
    /// Runs on the blocking pool: the bcrypt derivation and the share key's S2K
    /// are each tens of milliseconds of CPU.
    async fn unlock_share_key(&self, response: &PublicLinkAuthResponse) -> Result<PrivateKey> {
        let salt = decode_base64(&response.share.share_password_salt, "SharePasswordSalt")?;
        let password = self.password.clone();
        let armored_passphrase = response.share.share_passphrase.clone();
        let armored_share_key = response.share.share_key.clone();
        blocking(move || {
            let key_password = derive_key_passphrase(password.as_bytes(), &salt)?;
            let passphrase = decrypt_armored_with_password(&armored_passphrase, &key_password)?;
            Ok(PrivateKey::from_armored(&armored_share_key, &passphrase)?)
        })
        .await
    }
}

/// Run CPU-bound crypto off the runtime, mapping a join failure into a
/// [`ProtonError`]. The public-link handshake is the one path in the crate whose
/// crypto is not already behind `crypto::blocking` (that helper is about link
/// decryption and takes an `AccountClient`, which a visitor has no equivalent of).
async fn blocking<T, F>(work: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(work).await.map_err(|e| {
        ProtonError::invalid_operation(format!("public link crypto task failed: {e}"))
    })?
}

/// The client a public-link session is currently issuing requests through,
/// tagged with the handshake that produced it.
struct LiveSession {
    http: ApiHttpClient,
    generation: u64,
}

/// An authenticated, anonymous session against one public link.
///
/// Mirrors TS `SharingPublicLinkSession`. Holds the link password so an expired
/// session can be re-established by replaying the handshake — which matters more
/// here than anywhere else in the SDK, because the anonymous session is minted
/// with an **empty refresh token** and so cannot renew itself the ordinary way.
/// A long read (a film, say) will outlive it.
///
/// The live client is swapped behind a lock rather than handed back to the
/// caller as a new object, so every [`RevisionReader`](crate::RevisionReader)
/// already opened over this session keeps working across the swap. Swapping the
/// *whole* client is required, not just its tokens: a re-auth mints a new
/// `x-pm-uid` as well as a new bearer, and an [`ApiHttpClient`] binds one
/// session id for its lifetime.
struct PublicLinkSession {
    credentials: Credentials,
    /// Read on every request, written only by a handshake. A `std` lock because
    /// [`BlockSession::http`] is synchronous; it is never held across an await,
    /// and never poisoned in practice, so poisoning is recovered from rather
    /// than propagated.
    live: std::sync::RwLock<LiveSession>,
    /// Serializes handshakes, so a burst of expired-session failures replays one
    /// SRP exchange rather than one per caller.
    renewing: tokio::sync::Mutex<()>,
}

impl PublicLinkSession {
    /// Authenticate and wrap the result in a renewable session.
    ///
    /// Returns the outcome alongside the session because the share key, root uid
    /// and role belong to the *link*, not to the session, and the client keeps
    /// them directly.
    async fn open(credentials: Credentials) -> Result<(Arc<Self>, AuthOutcome)> {
        let auth = credentials.auth().await?;
        let session = Arc::new(Self {
            credentials,
            live: std::sync::RwLock::new(LiveSession {
                http: auth.http.clone(),
                generation: 0,
            }),
            renewing: tokio::sync::Mutex::new(()),
        });
        Ok((session, auth))
    }

    fn read_live<T>(&self, f: impl FnOnce(&LiveSession) -> T) -> T {
        let live = self
            .live
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&live)
    }
}

#[async_trait]
impl BlockSession for PublicLinkSession {
    fn http(&self) -> (ApiHttpClient, u64) {
        self.read_live(|live| (live.http.clone(), live.generation))
    }

    async fn renew(&self, seen: u64) -> Result<()> {
        let _guard = self.renewing.lock().await;

        if self.read_live(|live| live.generation) != seen {
            // Someone else re-authenticated while we waited; their session is at
            // least as fresh as one we would mint now.
            return Ok(());
        }

        let auth = self.credentials.auth().await?;

        let mut live = self
            .live
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        live.http = auth.http;
        live.generation += 1;
        Ok(())
    }
}

/// Read access to one public share link, as a visitor.
///
/// Obtained from [`open`](Self::open). The client holds an anonymous session and
/// the link's share key; every operation is scoped to the shared subtree.
///
/// Cloning is cheap and shares the session, so a clone recovers from an expiry
/// the original recovered from, and vice versa.
#[derive(Clone)]
pub struct ProtonDrivePublicLinkClient {
    session: Arc<PublicLinkSession>,
    /// Every request goes through here rather than through a bare
    /// [`ApiHttpClient`], so an expired anonymous session is replayed once and
    /// retried instead of surfacing as a 401.
    transport: RevisionTransport,
    /// The link's share key — the parent key of the shared root node.
    share_key: PrivateKey,
    root_uid: NodeUid,
    public_role: MemberRole,
    /// Unlocked node keys, so a folder's children do not each re-derive their
    /// shared parent's key.
    ///
    /// Unlocking a key is an S2K derivation — tens of milliseconds. Listing a
    /// folder of 500 episodes walked the ancestor chain and re-unlocked every
    /// key on it *per child*, which is the difference between a catalog crawl
    /// taking seconds and taking minutes.
    node_keys: Arc<std::sync::Mutex<LruCache<NodeUid, PrivateKey>>>,
    /// Collapses concurrent misses for the same key onto one load, so the
    /// fanned-out detail fetches below do not each start the same ancestor walk
    /// before any of them has populated the cache.
    key_loads: Arc<SingleFlight<NodeUid, PrivateKey>>,
}

/// Unlocked node keys held per client.
///
/// A shared subtree's *distinct* keys are its folders, so this only has to
/// outlive a crawl of one directory's worth of ancestors; it is a bound on
/// pathological trees, not a working-set estimate.
const NODE_KEY_CACHE_CAPACITY: usize = 512;

impl ProtonDrivePublicLinkClient {
    /// Read a link's public metadata without opening it.
    ///
    /// Use this to discover [`is_custom_password_protected`](PublicLinkInfo::is_custom_password_protected)
    /// before prompting for a password. `url` is the full share URL including
    /// its `#password` fragment.
    pub async fn info(config: ProtonClientConfiguration, url: &str) -> Result<PublicLinkInfo> {
        Self::info_with_telemetry(config, url, NoopTelemetry::shared()).await
    }

    /// [`info`](Self::info), reporting its request to `telemetry` as an
    /// `http_request` event with the endpoint `drive/urls/{token}/info`. The
    /// token itself is never reported.
    pub async fn info_with_telemetry(
        config: ProtonClientConfiguration,
        url: &str,
        telemetry: Arc<dyn Telemetry>,
    ) -> Result<PublicLinkInfo> {
        let (token, password) = parse_public_link_url(url)?;
        let credentials = Credentials {
            config,
            token,
            password,
            telemetry,
        };
        let raw = credentials.info().await?;
        Ok(PublicLinkInfo {
            is_custom_password_protected: raw.is_custom_password_protected(),
            is_legacy: raw.is_legacy(),
            vendor_type: raw.vendor_type,
        })
    }

    /// Authenticate against a public link and open it for reading.
    ///
    /// `url` is the full share URL including its `#password` fragment (the form
    /// [`PublicLink::url`](crate::PublicLink::url) hands back).
    /// `custom_password` is required exactly when
    /// [`info`](Self::info) reports the link is custom-password protected;
    /// supplying the wrong one fails the SRP handshake, not the decryption.
    pub async fn open(
        config: ProtonClientConfiguration,
        url: &str,
        custom_password: Option<&str>,
    ) -> Result<Self> {
        Self::open_with_telemetry(config, url, custom_password, NoopTelemetry::shared()).await
    }

    /// [`open`](Self::open), reporting every request the client makes to
    /// `telemetry`: the handshake's two (`drive/urls/{token}/info` and
    /// `…/auth`), the session's API calls, its block downloads, and the
    /// handshake again whenever an expired session is replaced. Attached
    /// before the first request, unlike a sink set on an open client.
    pub async fn open_with_telemetry(
        config: ProtonClientConfiguration,
        url: &str,
        custom_password: Option<&str>,
        telemetry: Arc<dyn Telemetry>,
    ) -> Result<Self> {
        let (token, url_password) = parse_public_link_url(url)?;
        let password = match custom_password {
            Some(custom) if !custom.is_empty() => format!("{url_password}{custom}"),
            _ => url_password,
        };

        let (session, auth) = PublicLinkSession::open(Credentials {
            config,
            token,
            password,
            telemetry,
        })
        .await?;

        let transport = RevisionTransport::new(
            session.clone(),
            Arc::new(Semaphore::new(DEFAULT_MAX_INFLIGHT_BLOCKS)),
        );

        Ok(Self {
            session,
            transport,
            share_key: auth.share_key,
            root_uid: auth.root_uid,
            public_role: auth.public_role,
            node_keys: Arc::new(std::sync::Mutex::new(LruCache::new(
                NonZeroUsize::new(NODE_KEY_CACHE_CAPACITY).expect("capacity is non-zero"),
            ))),
            key_loads: Arc::new(SingleFlight::default()),
        })
    }

    /// Cap the content blocks this client keeps in memory at once, across every
    /// read it is running.
    ///
    /// Mirrors
    /// [`ProtonDriveClient::with_max_inflight_blocks`](crate::ProtonDriveClient::with_max_inflight_blocks).
    /// The default is sized for a background sync; a player that seeks wants it
    /// higher. Must be non-zero; a zero cap would deadlock every read, so it is
    /// clamped to 1.
    ///
    /// Applies to this client and every clone made from it *afterwards*; clones
    /// already taken keep the previous cap.
    pub fn with_max_inflight_blocks(mut self, blocks: usize) -> Self {
        self.transport = RevisionTransport::new(
            self.session.clone(),
            Arc::new(Semaphore::new(blocks.max(1))),
        );
        self
    }

    /// The role the link grants its visitors — [`MemberRole::Viewer`] for a
    /// read-only link, [`MemberRole::Editor`] for one that permits uploads.
    pub fn public_role(&self) -> MemberRole {
        self.public_role
    }

    /// The uid of the shared node: the folder or file the link points at.
    pub fn root_uid(&self) -> &NodeUid {
        &self.root_uid
    }

    /// The shared node itself, decrypted.
    ///
    /// A link may point at a single file as easily as at a folder — check
    /// [`Node::is_folder`] before listing children.
    pub async fn get_root_node(&self) -> Result<Node> {
        self.get_node(&self.root_uid.clone())
            .await?
            .ok_or_else(|| ProtonError::invalid_operation("the shared node no longer exists"))
    }

    /// Fetch one node inside the shared subtree.
    ///
    /// Returns `Ok(None)` when the node does not exist. Nodes outside the shared
    /// subtree are not readable — the server rejects them, and their parent key
    /// is not derivable from the share key regardless.
    pub async fn get_node(&self, uid: &NodeUid) -> Result<Option<Node>> {
        let mut nodes = self.enumerate_nodes(std::slice::from_ref(uid)).await?;
        Ok(nodes.pop())
    }

    /// Enumerate the [`NodeUid`]s of a shared folder's children.
    ///
    /// Same paging contract as
    /// [`ProtonDriveClient::enumerate_folder_children_node_uids`](crate::ProtonDriveClient::enumerate_folder_children_node_uids):
    /// uids only, materialized on demand via [`enumerate_nodes`](Self::enumerate_nodes).
    pub async fn enumerate_folder_children_node_uids(
        &self,
        folder_uid: &NodeUid,
    ) -> Result<Vec<NodeUid>> {
        let mut uids = Vec::new();
        let mut anchor: Option<LinkId> = None;

        loop {
            let mut path = format!(
                "v2/volumes/{}/folders/{}/children",
                folder_uid.volume_id, folder_uid.link_id
            );
            if let Some(anchor_id) = &anchor {
                path.push_str(&format!("?AnchorID={anchor_id}"));
            }

            let page: FolderChildrenResponse = self.transport.get(&path).await?;
            if page.link_ids.is_empty() {
                break;
            }
            for link_id in page.link_ids {
                uids.push(NodeUid::new(folder_uid.volume_id.clone(), link_id));
            }
            if !page.more_results_exist {
                break;
            }
            anchor = page.anchor_id;
            if anchor.is_none() {
                break;
            }
        }

        Ok(uids)
    }

    /// Every node below a shared folder, breadth first: the folder's children,
    /// then their children, and so on. The folder itself is not included.
    ///
    /// The authenticated client walks a tree with `get_node_hierarchy`; a
    /// visitor has no such endpoint, so this lists one folder per request. A
    /// whole level is listed at once, six folders at a time, because a shared
    /// library is wide: hundreds of sibling folders, each one listing plus a
    /// detail fetch, which one at a time is minutes of round trips. Nodes come back in a stable order: by level, then in the
    /// order their folders were listed.
    ///
    /// A failed listing fails the walk. A caller that walks large shares over a
    /// flaky network may want to wrap [`enumerate_folder_children_node_uids`]
    /// with its own retry instead.
    ///
    /// [`enumerate_folder_children_node_uids`]: Self::enumerate_folder_children_node_uids
    pub async fn enumerate_subtree(&self, folder_uid: &NodeUid) -> Result<Vec<Node>> {
        self.enumerate_subtree_reporting(folder_uid, |_| {}).await
    }

    /// As [`enumerate_subtree`](Self::enumerate_subtree), calling `progress`
    /// with the number of nodes found so far each time a folder's listing
    /// comes back. A walk of a large share takes minutes; a rising count shows
    /// it is not stuck.
    pub async fn enumerate_subtree_reporting(
        &self,
        folder_uid: &NodeUid,
        progress: impl Fn(usize),
    ) -> Result<Vec<Node>> {
        let mut level = vec![folder_uid.clone()];
        let mut found = Vec::new();

        while !level.is_empty() {
            let listings = level.into_iter().map(|folder| {
                let client = self.clone();
                async move { client.list_folder(&folder).await }
            });
            let mut listings = stream::iter(listings).buffered(MAX_CONCURRENT_FOLDER_LISTINGS);

            let mut next = Vec::new();
            while let Some(children) = listings.try_next().await? {
                next.extend(
                    children
                        .iter()
                        .filter(|child| child.is_folder())
                        .map(|child| child.uid.clone()),
                );
                found.extend(children);
                progress(found.len());
            }
            level = next;
        }

        Ok(found)
    }

    /// One folder's children, decrypted.
    async fn list_folder(&self, folder_uid: &NodeUid) -> Result<Vec<Node>> {
        let child_uids = self.enumerate_folder_children_node_uids(folder_uid).await?;
        self.enumerate_nodes(&child_uids).await
    }

    /// Fetch decrypted metadata for many nodes in the shared subtree.
    ///
    /// A node that does not exist is omitted; one that fails to decrypt is
    /// logged and skipped, so the result may be shorter than `uids` — the same
    /// partial-listing behavior as the authenticated client.
    ///
    /// Link ids are batched at `MAX_BATCH_COUNT` per request — the server's
    /// limit, which an unchunked call silently exceeded on any folder past 150
    /// children — and the batches are fetched several at a time.
    pub async fn enumerate_nodes(&self, uids: &[NodeUid]) -> Result<Vec<Node>> {
        self.enumerate_nodes_detail(uids, false).await
    }

    /// As [`enumerate_nodes`](Self::enumerate_nodes), decrypting only what the
    /// parent key reads: each node's name. No node's own key is unlocked, so a
    /// file comes without `claimed_size`, `claimed_modification_time` or
    /// `content_sha1`; its revision id, media type and size on storage are
    /// there.
    ///
    /// Unlocking a node key is an S2K derivation of tens of milliseconds, and
    /// [`enumerate_nodes`](Self::enumerate_nodes) does it for every node it
    /// builds. A walk that only needs names and revisions — a catalog crawl
    /// that knows the sizes it read before — pays it for nothing; this skips
    /// it. A folder's key is still unlocked once, and cached, when its own
    /// children are listed.
    pub async fn enumerate_nodes_light(&self, uids: &[NodeUid]) -> Result<Vec<Node>> {
        self.enumerate_nodes_detail(uids, true).await
    }

    /// One folder's children, as [`enumerate_nodes_light`](Self::enumerate_nodes_light)
    /// gives them.
    pub async fn enumerate_folder_children_light(&self, folder_uid: &NodeUid) -> Result<Vec<Node>> {
        let child_uids = self.enumerate_folder_children_node_uids(folder_uid).await?;
        self.enumerate_nodes_light(&child_uids).await
    }

    async fn enumerate_nodes_detail(&self, uids: &[NodeUid], light: bool) -> Result<Vec<Node>> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }

        let mut nodes = Vec::with_capacity(uids.len());
        for (volume_id, link_ids) in group_by_volume(uids) {
            // The closure takes its batch *by value*. Taking `&[LinkId]` — which
            // `chunks()` hands out directly — would give the fetch future a
            // higher-ranked lifetime that `tokio::spawn` rejects in callers
            // ("implementation of `FnOnce` is not general enough"), an error that
            // surfaces only downstream. `tests/spawnable.rs` pins it.
            let chunks: Vec<Vec<LinkId>> = link_ids
                .chunks(MAX_BATCH_COUNT)
                .map(<[LinkId]>::to_vec)
                .collect();
            let batches = chunks.into_iter().map(|link_ids| {
                let client = self.clone();
                let volume_id = volume_id.clone();
                async move { client.fetch_link_details(&volume_id, &link_ids).await }
            });

            // `buffered` yields in request order, so a listing keeps the order
            // its uids were given in.
            let mut responses = stream::iter(batches).buffered(MAX_CONCURRENT_DETAIL_FETCHES);

            while let Some(response) = responses.try_next().await? {
                let mut keyed = Vec::with_capacity(response.links.len());
                for details in response.links {
                    match self.resolve_parent_key(&volume_id, &details).await {
                        Ok(key) => keyed.push((details, key)),
                        Err(e) => {
                            tracing::warn!(link_id = %details.link.id, "skipping node: {e}");
                        }
                    }
                }
                // On the blocking pool, several at once, so a listing uses more
                // than one core and never stalls the reactor. That goes for a
                // light build too: it decrypts only a name, but a batch has up
                // to `MAX_BATCH_COUNT` of them.
                let built: Vec<(LinkId, Result<Node>)> =
                    stream::iter(keyed.into_iter().map(|(details, key)| {
                        let client = self.clone();
                        let volume_id = volume_id.clone();
                        async move {
                            let link_id = details.link.id.clone();
                            let built = blocking(move || {
                                client.build_node(&volume_id, &details, &key, light)
                            })
                            .await;
                            (link_id, built)
                        }
                    }))
                    .buffered(MAX_CONCURRENT_NODE_BUILDS)
                    .collect()
                    .await;
                for (link_id, node) in built {
                    match node {
                        Ok(node) => nodes.push(node),
                        Err(e) => tracing::warn!(link_id = %link_id, "skipping node: {e}"),
                    }
                }
            }
        }

        Ok(nodes)
    }

    /// One batch of link details. Callers must keep `link_ids` within
    /// `MAX_BATCH_COUNT`.
    async fn fetch_link_details(
        &self,
        volume_id: &VolumeId,
        link_ids: &[LinkId],
    ) -> Result<LinkDetailsResponse> {
        self.transport
            .post_query(
                &format!("v2/volumes/{volume_id}/links"),
                &LinkDetailsRequest { link_ids },
            )
            .await
    }

    /// Download a shared file's active revision.
    ///
    /// Unlike the authenticated client's
    /// [`download_file`](crate::ProtonDriveClient::download_file), the content
    /// manifest is **not** verified: doing so needs the uploader's address keys,
    /// which an anonymous visitor cannot fetch. The bytes are decrypted with the
    /// file's content key, so they are still authentic to whoever holds the node
    /// key — but nothing here attests *who* that was.
    pub async fn download_file(&self, uid: &NodeUid) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.download_file_to(uid, &mut out).await?;
        Ok(out)
    }

    /// As [`download_file`](Self::download_file), streaming into `writer`.
    pub async fn download_file_to<W: std::io::Write>(
        &self,
        uid: &NodeUid,
        writer: &mut W,
    ) -> Result<()> {
        let details = self.link_details(uid).await?;

        let revision_id = file_properties(&details)
            .and_then(|file| file.active_revision.as_ref())
            .map(|revision| revision.id.clone())
            .ok_or_else(|| {
                ProtonError::invalid_operation("the shared file has no active revision")
            })?;

        let parent_key = self.resolve_parent_key(&uid.volume_id, &details).await?;
        let decrypted = decrypt_link_blocking(&parent_key, &details.link).await?;
        let content_key = self.content_key(&details, &decrypted.node_key)?;

        // Paged: a single un-paged GET returns only the first 50 blocks, which
        // silently truncated any file past 200 MiB.
        let (_, blocks) = self
            .transport
            .list_blocks(&uid.volume_id, &uid.link_id, &revision_id)
            .await?;

        // Fetched and decrypted several at a time but yielded in block order, so
        // the writer still sees the file sequentially and no more than
        // `MAX_CONCURRENT_BLOCK_DOWNLOADS` blocks are ever resident.
        let block_count = blocks.len();
        // Shared with the authenticated download path: block URLs expire on a
        // server-side schedule we are not told, so a long transfer re-lists the
        // revision once per expiry rather than failing.
        let targets = Arc::new(BlockTargets::new(
            self.transport.clone(),
            uid.clone(),
            revision_id,
            blocks,
            block_count,
        ));

        let mut plaintexts = stream::iter((0..block_count).map(|index| {
            let transport = self.transport.clone();
            let targets = targets.clone();
            let content_key = content_key.clone();
            async move {
                let permit = transport.block_slots().acquire_owned().await.map_err(|e| {
                    ProtonError::invalid_operation(format!("block slots closed: {e}"))
                })?;
                let ciphertext = targets.ciphertext(index).await?;
                let plaintext = decrypt_block_blocking(content_key, ciphertext).await?;
                Ok::<_, ProtonError>((plaintext, permit))
            }
        }))
        .buffered(MAX_CONCURRENT_BLOCK_DOWNLOADS);

        // `_permit` frees once the block is written, not when it is decrypted.
        while let Some((plaintext, _permit)) = plaintexts.try_next().await? {
            writer
                .write_all(&plaintext)
                .map_err(|e| ProtonError::invalid_operation(format!("write block: {e}")))?;
        }

        Ok(())
    }

    /// Download and decrypt only the plaintext byte range
    /// `[offset, offset + length)` of a shared file's active revision.
    ///
    /// A one-shot convenience over [`open_revision`](Self::open_revision), which
    /// callers issuing more than one read should hold instead — this repeats the
    /// whole resolution (link details, ancestor walk, node-key unlock, revision
    /// listing) every time.
    pub async fn download_range(&self, uid: &NodeUid, offset: u64, length: u64) -> Result<Vec<u8>> {
        self.open_revision(uid).await?.read_at(offset, length).await
    }

    /// Open the active revision of a shared file for seekable reads.
    ///
    /// This is what makes a public link streamable: every content block is a
    /// self-contained PGP packet under one session key, so a
    /// [`RevisionReader`] can serve any byte range by fetching only the blocks
    /// that overlap it, several at a time — no whole-file download, no
    /// sequential decrypt.
    ///
    /// The reader holds this client's session and renews it on expiry, so it
    /// keeps working past the anonymous session's lifetime.
    ///
    /// The reader is pinned to the revision that is active now; it does not
    /// follow later revisions of the same file.
    pub async fn open_revision(&self, uid: &NodeUid) -> Result<RevisionReader> {
        self.open_revision_inner(uid, None).await
    }

    /// As [`open_revision`](Self::open_revision), on an explicit revision.
    ///
    /// A visitor cannot enumerate a file's revision history, so `revision_id`
    /// has to come from somewhere that already knew it —
    /// [`NodeKind::File::active_revision_id`](crate::NodeKind) recorded earlier,
    /// typically, to reopen the same bytes a previous session was reading.
    pub async fn open_revision_at(
        &self,
        uid: &NodeUid,
        revision_id: &str,
    ) -> Result<RevisionReader> {
        self.open_revision_inner(uid, Some(revision_id)).await
    }

    async fn open_revision_inner(
        &self,
        uid: &NodeUid,
        revision_id: Option<&str>,
    ) -> Result<RevisionReader> {
        let details = self.link_details(uid).await?;
        let active = file_properties(&details).and_then(|file| file.active_revision.as_ref());

        let revision_id = match revision_id {
            Some(id) => id.to_string(),
            None => active.map(|revision| revision.id.clone()).ok_or_else(|| {
                ProtonError::invalid_operation("the shared file has no active revision")
            })?,
        };

        let parent_key = self.resolve_parent_key(&uid.volume_id, &details).await?;
        let node_key = decrypt_link_blocking(&parent_key, &details.link)
            .await?
            .node_key;
        let content_key = self.content_key(&details, &node_key)?;

        let mut revision = self
            .transport
            .block_page(&uid.volume_id, &uid.link_id, &revision_id, 0)
            .await?;
        let first_page = std::mem::take(&mut revision.blocks);

        // Prefer the revision's own extended attributes. Fall back to the copy
        // the link-details response above already delivered for the *active*
        // revision — the visitor route has a history of stripping fields the
        // authenticated one returns, and without a usable size the reader cannot
        // place block boundaries and refuses to open a multi-block file at all.
        let armored = revision.extended_attributes.as_deref().or_else(|| {
            active
                .filter(|candidate| candidate.id == revision_id)
                .and_then(|candidate| candidate.extended_attributes.as_deref())
        });

        let common = armored.and_then(|xattr| {
            match decrypt_extended_attributes_unverified(&node_key, xattr) {
                Ok(attrs) => attrs.common,
                Err(e) => {
                    tracing::debug!(error = %e, "revision extended attributes did not decrypt");
                    None
                }
            }
        });

        let (blocks, block_count) = self
            .transport
            .reader_blocks(
                &uid.volume_id,
                &uid.link_id,
                &revision_id,
                first_page,
                common.as_ref(),
            )
            .await?;
        let block_sizes = rank_block_sizes(common.as_ref(), &revision_id, block_count)?;

        Ok(RevisionReader::new(
            self.transport.clone(),
            uid.clone(),
            revision_id,
            content_key,
            blocks,
            None,
            block_sizes,
        ))
    }

    /// Download and decrypt a shared file's thumbnail of the given type, if it
    /// has one.
    ///
    /// Ports the authenticated
    /// [`download_thumbnail`](crate::ProtonDriveClient::download_thumbnail): the
    /// revision's thumbnail header names a block id, `POST volumes/{vid}/thumbnails`
    /// resolves it to a download URL, and the bytes decrypt under the same
    /// content key as the file's content blocks. Only the route prefix differs.
    /// Returns `Ok(None)` when the file has no thumbnail of that type.
    pub async fn download_thumbnail(
        &self,
        uid: &NodeUid,
        thumbnail_type: ThumbnailType,
    ) -> Result<Option<Vec<u8>>> {
        let (content_key, thumbnail_id) = match self.thumbnail_target(uid, thumbnail_type).await? {
            (content_key, Some(id)) => (content_key, id),
            (_, None) => return Ok(None),
        };

        let response: ThumbnailBlockListResponse = self
            .transport
            .post_query(
                &format!("volumes/{}/thumbnails", uid.volume_id),
                &ThumbnailBlockListRequest {
                    thumbnail_ids: vec![thumbnail_id.clone()],
                },
            )
            .await?;

        let block = response
            .blocks
            .into_iter()
            .find(|block| block.thumbnail_id == thumbnail_id)
            .ok_or_else(|| {
                let reason = response
                    .errors
                    .iter()
                    .find(|e| e.thumbnail_id == thumbnail_id)
                    .map(|e| e.error.clone())
                    .unwrap_or_else(|| "thumbnail block not returned".to_string());
                ProtonError::invalid_operation(format!("resolve thumbnail block: {reason}"))
            })?;

        let ciphertext = self
            .transport
            .http()
            .get_storage_blob(&block.bare_url, &block.token)
            .await?;
        Ok(Some(content_key.decrypt_thumbnail(&ciphertext)?))
    }

    /// Ask Proton which of these files its malware database knows.
    ///
    /// `hashes` are SHA-1 digests in lowercase hex, as
    /// [`NodeKind::File::content_sha1`](crate::NodeKind::File) has them. Each
    /// hash the server answered for comes back with its verdict; one it left
    /// out is missing. Asking tells Proton the digests of the files, which it
    /// otherwise never sees, so ask only when the user wants the check.
    /// Mirrors TS `scanHashes` (`POST urls/{token}/security`).
    pub async fn check_hashes(&self, hashes: &[String]) -> Result<HashMap<String, HashVerdict>> {
        let path = format!("urls/{}/security", self.session.credentials.token);
        let response: HashCheckResponse = self
            .transport
            .post_query(&path, &HashCheckRequest { hashes })
            .await?;
        let results = response.results.into_iter().map(|result| {
            let verdict = if result.safe {
                HashVerdict::Safe
            } else {
                HashVerdict::Malware
            };
            (result.hash, verdict)
        });
        let errors = response
            .errors
            .into_iter()
            .map(|error| (error.hash, HashVerdict::Unknown(error.error)));
        // A result wins over an error for the same hash.
        Ok(errors.chain(results).collect())
    }

    /// Batch-download the thumbnails of `uids`.
    ///
    /// The shape a poster wall wants: block ids are resolved in batches of up to
    /// `MAX_THUMBNAIL_IDS_PER_REQUEST`, and a per-file failure — no thumbnail
    /// of that type, a decrypt error, a node that is not a file — is reported in
    /// that file's [`FileThumbnail`] instead of failing the batch. Returned
    /// order does not track the input order.
    pub async fn enumerate_thumbnails(
        &self,
        uids: &[NodeUid],
        thumbnail_type: ThumbnailType,
    ) -> Result<Vec<FileThumbnail>> {
        let mut results: Vec<FileThumbnail> = Vec::new();

        for (volume_id, link_ids) in group_by_volume(uids) {
            // thumbnail id -> the file it belongs to and the key it decrypts under.
            let mut targets: HashMap<String, (NodeUid, ContentKey)> = HashMap::new();

            for link_id in link_ids {
                let uid = NodeUid::new(volume_id.clone(), link_id);
                match self.thumbnail_target(&uid, thumbnail_type).await {
                    Ok((content_key, Some(id))) => {
                        targets.insert(id, (uid, content_key));
                    }
                    Ok((_, None)) => results.push(FileThumbnail::missing(uid)),
                    Err(e) => results.push(FileThumbnail::err(uid, e)),
                }
            }

            let thumbnail_ids: Vec<String> = targets.keys().cloned().collect();
            for chunk in thumbnail_ids.chunks(MAX_THUMBNAIL_IDS_PER_REQUEST) {
                self.drain_thumbnail_chunk(&volume_id, chunk, &mut targets, &mut results)
                    .await;
            }
        }

        Ok(results)
    }

    /// Resolve one chunk of thumbnail ids to blocks, download them, and record
    /// an outcome for every id in the chunk — including the ones the server said
    /// nothing about at all.
    async fn drain_thumbnail_chunk(
        &self,
        volume_id: &VolumeId,
        chunk: &[String],
        targets: &mut HashMap<String, (NodeUid, ContentKey)>,
        results: &mut Vec<FileThumbnail>,
    ) {
        let response: ThumbnailBlockListResponse = match self
            .transport
            .post_query(
                &format!("volumes/{volume_id}/thumbnails"),
                &ThumbnailBlockListRequest {
                    thumbnail_ids: chunk.to_vec(),
                },
            )
            .await
        {
            Ok(response) => response,
            // The chunk request itself failed: every file in it gets that error.
            Err(e) => {
                for id in chunk {
                    if let Some((uid, _)) = targets.remove(id) {
                        results.push(FileThumbnail::err(
                            uid,
                            ProtonError::invalid_operation(format!(
                                "resolve thumbnail blocks: {e}"
                            )),
                        ));
                    }
                }
                return;
            }
        };

        for block in response.blocks {
            let Some((uid, content_key)) = targets.remove(&block.thumbnail_id) else {
                continue;
            };
            let downloaded = match self
                .transport
                .http()
                .get_storage_blob(&block.bare_url, &block.token)
                .await
            {
                Ok(ciphertext) => content_key
                    .decrypt_thumbnail(&ciphertext)
                    .map_err(ProtonError::from),
                Err(e) => Err(e),
            };
            results.push(match downloaded {
                Ok(bytes) => FileThumbnail::ok(uid, bytes),
                Err(e) => FileThumbnail::err(uid, e),
            });
        }

        for error in response.errors {
            if let Some((uid, _)) = targets.remove(&error.thumbnail_id) {
                results.push(FileThumbnail::err(
                    uid,
                    ProtonError::invalid_operation(error.error),
                ));
            }
        }

        // Anything still in `targets` was neither returned nor errored on. Left
        // unreported it would look like a file that was never asked about.
        for id in chunk {
            if let Some((uid, _)) = targets.remove(id) {
                results.push(FileThumbnail::err(
                    uid,
                    ProtonError::invalid_operation("thumbnail not found".to_string()),
                ));
            }
        }
    }

    /// A file's content key and the block id of its thumbnail of
    /// `thumbnail_type`, if it has one.
    async fn thumbnail_target(
        &self,
        uid: &NodeUid,
        thumbnail_type: ThumbnailType,
    ) -> Result<(ContentKey, Option<String>)> {
        let details = self.link_details(uid).await?;
        let revision_id = file_properties(&details)
            .and_then(|file| file.active_revision.as_ref())
            .map(|revision| revision.id.clone())
            .ok_or_else(|| {
                ProtonError::invalid_operation("the shared file has no active revision")
            })?;

        let parent_key = self.resolve_parent_key(&uid.volume_id, &details).await?;
        let node_key = decrypt_link_blocking(&parent_key, &details.link)
            .await?
            .node_key;
        let content_key = self.content_key(&details, &node_key)?;

        // The thumbnail headers ride along with the revision's block listing.
        let revision = self
            .transport
            .block_page(&uid.volume_id, &uid.link_id, &revision_id, 0)
            .await?;
        let wanted = thumbnail_type.as_i32();
        let thumbnail_id = revision
            .thumbnails
            .iter()
            .find(|thumbnail| thumbnail.thumbnail_type == wanted)
            .and_then(|thumbnail| thumbnail.id.clone());

        Ok((content_key, thumbnail_id))
    }

    /// Re-run the handshake, replacing the session behind this client.
    ///
    /// The anonymous session carries no refresh token, so an expiry is recovered
    /// from by authenticating again (TS `SharingPublicLinkSession.reauth`).
    ///
    /// Rarely needed directly: every request this client makes already replays
    /// the handshake once on an expired session, and so does every
    /// [`RevisionReader`](crate::RevisionReader) it hands out. Reach for it to
    /// renew *ahead* of a long read rather than to repair a failed one.
    ///
    /// The share key, root uid and role belong to the link and cannot change
    /// under a successful re-auth, so only the session is replaced.
    pub async fn refresh_session(&self) -> Result<()> {
        let (_, generation) = self.session.http();
        self.session.renew(generation).await
    }

    /// As [`refresh_session`](Self::refresh_session), returning a client for
    /// callers written against the older shape.
    ///
    /// The returned client shares this one's session rather than owning a
    /// separate one — which is the point of the change: readers opened from
    /// *either* handle recover from the expiry, where previously the original
    /// client and everything it had handed out were stranded.
    pub async fn reauth(&self) -> Result<Self> {
        self.refresh_session().await?;
        Ok(self.clone())
    }

    /// The key that decrypts `link`: the share key at the shared root, otherwise
    /// the parent node's key.
    ///
    /// The walk terminates at the shared root because the visitor cannot see
    /// past it — a link whose parent chain does not reach the root is not
    /// readable with this session's material.
    async fn resolve_parent_key(
        &self,
        volume_id: &VolumeId,
        details: &LinkDetailsDto,
    ) -> Result<PrivateKey> {
        if details.link.id == self.root_uid.link_id {
            return Ok(self.share_key.clone());
        }

        let parent_id = details.link.parent_id.clone().ok_or_else(|| {
            ProtonError::invalid_operation("node has no parent and is not the shared root")
        })?;

        self.node_key(&NodeUid::new(volume_id.clone(), parent_id))
            .await
    }

    /// A node's own unlocked key, from cache when it is there.
    ///
    /// Walks *up* to the nearest cached ancestor (or the shared root, whose
    /// parent key is the share key), then unlocks back *down*, caching every key
    /// on the way. Written iteratively rather than recursively so it is one
    /// finite future — an `async fn` that awaited itself would need boxing at
    /// the recursion point, and its `Send`-ness would depend on its own, which
    /// the compiler cannot resolve.
    async fn node_key(&self, uid: &NodeUid) -> Result<PrivateKey> {
        if let Some(key) = self.cached_node_key(uid) {
            return Ok(key);
        }

        let client = self.clone();
        let target = uid.clone();
        self.key_loads
            .run(uid.clone(), async move {
                // Up: collect the chain from `target` towards the root, stopping
                // at the first key already unlocked.
                let mut chain: Vec<LinkDetailsDto> = Vec::new();
                let mut cursor = target.clone();

                let mut key = loop {
                    if let Some(key) = client.cached_node_key(&cursor) {
                        break key;
                    }

                    let details = client.link_details(&cursor).await?;

                    if details.link.id == client.root_uid.link_id {
                        let key = decrypt_link_blocking(&client.share_key, &details.link)
                            .await?
                            .node_key;
                        client.cache_node_key(&cursor, &key);
                        break key;
                    }

                    let parent_id = details.link.parent_id.clone().ok_or_else(|| {
                        ProtonError::invalid_operation(
                            "node has no parent and is not the shared root",
                        )
                    })?;
                    let parent = NodeUid::new(cursor.volume_id.clone(), parent_id);
                    chain.push(details);
                    cursor = parent;
                };

                // Down: each node's key unlocks the next, and every one is worth
                // keeping — the siblings still to be listed will ask for them.
                while let Some(details) = chain.pop() {
                    key = decrypt_link_blocking(&key, &details.link).await?.node_key;
                    client.cache_node_key(
                        &NodeUid::new(target.volume_id.clone(), details.link.id.clone()),
                        &key,
                    );
                }

                Ok(key)
            })
            .await
    }

    fn cached_node_key(&self, uid: &NodeUid) -> Option<PrivateKey> {
        self.node_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(uid)
            .cloned()
    }

    fn cache_node_key(&self, uid: &NodeUid, key: &PrivateKey) {
        self.node_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .put(uid.clone(), key.clone());
    }

    async fn link_details(&self, uid: &NodeUid) -> Result<LinkDetailsDto> {
        let response = self
            .fetch_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        response
            .links
            .into_iter()
            .next()
            .ok_or_else(|| ProtonError::invalid_operation(format!("node {uid} was not found")))
    }

    /// Unwrap a file's content key from its `ContentKeyPacket`.
    fn content_key(&self, details: &LinkDetailsDto, node_key: &PrivateKey) -> Result<ContentKey> {
        let packet = file_properties(details)
            .and_then(|file| file.content_key_packet.as_ref())
            .ok_or_else(|| ProtonError::invalid_operation("the file has no content key packet"))?;
        let packet_bytes = decode_base64(packet, "ContentKeyPacket")?;
        Ok(node_key.decrypt_content_key(&packet_bytes)?)
    }

    /// Build a public [`Node`] from a decrypted link. `light` reads the name
    /// only and leaves the node's key locked; see
    /// [`enumerate_nodes_light`](Self::enumerate_nodes_light).
    ///
    /// Verification is left at its default (nothing claimed) — see the module
    /// note on why an anonymous visitor cannot check authorship.
    fn build_node(
        &self,
        volume_id: &VolumeId,
        details: &LinkDetailsDto,
        parent_key: &PrivateKey,
        light: bool,
    ) -> Result<Node> {
        let link = &details.link;
        let decrypted = if light {
            None
        } else {
            Some(decrypt_link(parent_key, link)?)
        };
        let name = match &decrypted {
            Some(decrypted) => decrypted.name.clone(),
            None => {
                String::from_utf8(parent_key.decrypt_armored_message(&link.name)?).map_err(|e| {
                    ProtonError::invalid_operation(format!("node name is not valid UTF-8: {e}"))
                })?
            }
        };

        let kind = if matches!(link.parsed_type(), LinkType::Folder) {
            NodeKind::Folder
        } else {
            let file = file_properties(details);
            let active = file.and_then(|f| f.active_revision.as_ref());

            // The link-details response already carries the active revision's
            // `XAttr`, so the uploader's claimed size, mtime and digest cost
            // nothing beyond one decrypt — no extra round-trip. Unverified,
            // because a visitor has no address book to resolve the signer
            // through; see the module note.
            let common = decrypted
                .as_ref()
                .zip(active.and_then(|revision| revision.extended_attributes.as_deref()))
                .and_then(|(decrypted, xattr)| {
                    match decrypt_extended_attributes_unverified(&decrypted.node_key, xattr) {
                        Ok(attrs) => attrs.common,
                        // Present but unreadable is worth a line — absent is
                        // ordinary, and says nothing.
                        Err(e) => {
                            tracing::debug!(link_id = %link.id, error = %e,
                                "revision extended attributes did not decrypt");
                            None
                        }
                    }
                });

            NodeKind::File {
                media_type: file.map(|f| f.media_type.clone()).unwrap_or_default(),
                total_size_on_storage: file.map(|f| f.total_size_on_storage).unwrap_or_default(),
                active_revision_state: active
                    .map(|revision| RevisionState::from_raw(revision.state)),
                active_revision_id: active.map(|revision| revision.id.clone()),
                claimed_size: common.as_ref().and_then(|c| c.size),
                claimed_modification_time: common
                    .as_ref()
                    .and_then(|c| c.modification_time.clone()),
                content_sha1: common
                    .as_ref()
                    .and_then(|c| c.digests.as_ref())
                    .and_then(|d| d.sha1.clone()),
            }
        };

        Ok(Node {
            uid: NodeUid::new(volume_id.clone(), link.id.clone()),
            parent_uid: link
                .parent_id
                .clone()
                .map(|parent| NodeUid::new(volume_id.clone(), parent)),
            kind,
            name,
            creation_time: link.creation_time,
            modification_time: link.modification_time,
            trashed: link.is_trashed(),
            is_shared: true,
            is_shared_publicly: true,
            signature_email: link.name_signature_email.clone(),
            // A public-link visitor has no account membership — access comes
            // from the link's own share password, not from a share member row.
            membership: None,
            direct_role: None,
            share_id: None,
            // A public link points at a Drive folder or file; the photos volume
            // is not reachable this way, so there is no photo/album metadata.
            photo: None,
            album: None,
            verification: Default::default(),
        })
    }
}

/// A node's file properties, wherever the server chose to put them.
///
/// The photos volume returns them under `Photo` rather than `File`
/// (C# `linkDetailsDto.File ?? linkDetailsDto.Photo`) — a public link may point
/// into either.
fn file_properties(details: &LinkDetailsDto) -> Option<&FileDto> {
    details
        .file
        .as_ref()
        .or_else(|| details.photo.as_ref().map(|photo| &photo.file))
}

fn decode_base64(value: &str, what: &str) -> Result<Vec<u8>> {
    BASE64
        .decode(value)
        .map_err(|e| ProtonError::invalid_operation(format!("{what} is not valid base64: {e}")))
}

/// Group uids by volume, preserving first-seen order.
fn group_by_volume(uids: &[NodeUid]) -> Vec<(VolumeId, Vec<LinkId>)> {
    let mut order: Vec<VolumeId> = Vec::new();
    let mut groups: HashMap<VolumeId, Vec<LinkId>> = HashMap::new();
    for uid in uids {
        let entry = groups.entry(uid.volume_id.clone()).or_insert_with(|| {
            order.push(uid.volume_id.clone());
            Vec::new()
        });
        entry.push(uid.link_id.clone());
    }
    order
        .into_iter()
        .map(|volume_id| {
            let link_ids = groups.remove(&volume_id).unwrap_or_default();
            (volume_id, link_ids)
        })
        .collect()
}

/// Writing through an editable link, as an anonymous visitor.
///
/// Ported from the TypeScript SDK's `ProtonDrivePublicLinkClient`
/// (`createFolder`, `renameNode`, `getFileUploader`,
/// `getFileRevisionUploader`, `deleteNodes`) over the `drive/unauth/`
/// endpoints. A visitor has no address, so, as TS `getNodeSigningKeys` does
/// in an anonymous context, names and passphrases are signed with the parent
/// folder's node key, content with the file's own node key, and every
/// signature email is `null`. Each call needs a link that grants
/// [`MemberRole::Editor`].
///
/// Writes are not retried on an expired session: re-sending one could apply
/// it twice. A long session renews on its next read.
impl ProtonDrivePublicLinkClient {
    /// Create a folder named `name` under `parent_uid`.
    pub async fn create_folder(&self, parent_uid: &NodeUid, name: &str) -> Result<NodeUid> {
        self.require_editor()?;
        validate_node_name(name)?;
        let (parent_key, parent_hash_key) = self.folder_keys(parent_uid).await?;
        let node = generate_node_key()?;
        let request = FolderCreationRequest {
            name: parent_key.encrypt_and_sign(&parent_key, name.as_bytes(), true, false)?,
            name_hash: hex::encode(hmac_sha256(&parent_hash_key, name.as_bytes())),
            parent_link_id: parent_uid.link_id.clone(),
            passphrase: parent_key.encrypt(&node.passphrase)?,
            passphrase_signature: parent_key.sign_detached(&node.passphrase)?,
            node_hash_key: generate_node_hash_key(&node.key)?,
            key: node.locked_armored,
            signature_email: None,
            extended_attributes: None,
        };
        let path = format!("v2/volumes/{}/folders", parent_uid.volume_id);
        let created: FolderCreationResponse = self.transport.http().post(&path, &request).await?;
        Ok(NodeUid::new(
            parent_uid.volume_id.clone(),
            created.folder.link_id,
        ))
    }

    /// Rename `uid` to `new_name`. The name keeps its session key, so the
    /// link's owner and the share's members still read it. The shared root
    /// cannot be renamed through its link.
    pub async fn rename_node(&self, uid: &NodeUid, new_name: &str) -> Result<()> {
        self.require_editor()?;
        validate_node_name(new_name)?;
        let details = self.link_details(uid).await?;
        let link = &details.link;
        if link.id == self.root_uid.link_id {
            return Err(ProtonError::invalid_operation(
                "the shared node of a public link cannot be renamed through it",
            ));
        }
        let parent_id = link
            .parent_id
            .clone()
            .ok_or_else(|| ProtonError::invalid_operation("the node has no parent"))?;
        let parent_uid = NodeUid::new(uid.volume_id.clone(), parent_id);
        let (parent_key, parent_hash_key) = self.folder_keys(&parent_uid).await?;
        let original_hash = match &link.name_hash {
            Some(hash) => hash.clone(),
            None => hex::encode(hmac_sha256(
                &parent_hash_key,
                &parent_key.decrypt_armored_message(&link.name)?,
            )),
        };
        let request = RenameLinkRequest {
            name: reencrypt_name(
                &parent_key,
                &link.name,
                &parent_key,
                &parent_key,
                new_name.as_bytes(),
            )?,
            name_hash: hex::encode(hmac_sha256(&parent_hash_key, new_name.as_bytes())),
            name_signature_email: None,
            media_type: file_properties(&details).map(|file| file.media_type.clone()),
            original_hash,
        };
        let path = format!("v2/volumes/{}/links/{}/rename", uid.volume_id, uid.link_id);
        let _: proton_sdk::api::ApiResponse = self.transport.http().put(&path, &request).await?;
        Ok(())
    }

    /// Upload `contents` as a new file `name` under `parent_uid`.
    pub async fn upload_file(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        media_type: &str,
        contents: &[u8],
    ) -> Result<NodeUid> {
        self.upload_file_from(
            parent_uid,
            name,
            media_type,
            std::io::Cursor::new(contents),
            contents.len() as i64,
            Vec::new(),
        )
        .await
    }

    /// Streaming form of [`upload_file`](Self::upload_file): the plaintext
    /// is read block by block from `reader`. `intended_size` is the size hint
    /// for the draft; `thumbnails` are attached to the revision.
    pub async fn upload_file_from<R: std::io::Read + Send>(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        media_type: &str,
        reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
    ) -> Result<NodeUid> {
        self.require_editor()?;
        validate_node_name(name)?;
        let (parent_key, parent_hash_key) = self.folder_keys(parent_uid).await?;
        let node = generate_node_key()?;
        let content_key = ContentKey::generate();
        let http = self.transport.http();
        let request = FileCreationRequest {
            name: parent_key.encrypt_and_sign(&parent_key, name.as_bytes(), true, false)?,
            name_hash: hex::encode(hmac_sha256(&parent_hash_key, name.as_bytes())),
            parent_link_id: parent_uid.link_id.clone(),
            passphrase: parent_key.encrypt(&node.passphrase)?,
            passphrase_signature: parent_key.sign_detached(&node.passphrase)?,
            key: node.locked_armored.clone(),
            media_type: media_type.to_owned(),
            content_key_packet: BASE64.encode(content_key.to_packet(&node.key)?),
            content_key_signature: node.key.sign_detached(&content_key.export()?)?,
            signature_address: None,
            client_uid: Some(http.session_id().to_string()),
            intended_upload_size: intended_size,
        };
        let path = format!("v2/volumes/{}/files", parent_uid.volume_id);
        let created: FileCreationResponse = http.post(&path, &request).await?;
        let draft = RevisionDraft {
            volume_id: parent_uid.volume_id.clone(),
            link_id: created.file.link_id,
            revision_id: created.file.revision_id,
            node_key: node.key.clone(),
            content_key,
            address_id: None,
            email: None,
            signing_key: node.key,
            parent_hash_key,
        };
        let file_uid = NodeUid::new(draft.volume_id.clone(), draft.link_id.clone());
        if let Err(error) = self.write_and_seal(&draft, reader, thumbnails).await {
            // A draft holds no content; leave nothing half-made behind.
            let body = MultipleLinksRequest {
                link_ids: std::slice::from_ref(&draft.link_id),
            };
            let path = format!("v2/volumes/{}/delete_multiple", draft.volume_id);
            if let Err(cleanup) = http.post::<_, AggregateLinksResponse>(&path, &body).await {
                tracing::warn!(error = %cleanup, "could not delete an abandoned public link draft");
            }
            return Err(error);
        }
        Ok(file_uid)
    }

    /// Upload `contents` as a new revision of the file `file_uid`.
    pub async fn upload_new_revision(&self, file_uid: &NodeUid, contents: &[u8]) -> Result<()> {
        self.require_editor()?;
        let details = self.link_details(file_uid).await?;
        let file = file_properties(&details).ok_or_else(|| {
            ProtonError::invalid_operation(format!("node {file_uid} is not a file"))
        })?;
        let current_revision_id = file
            .active_revision
            .as_ref()
            .map(|revision| revision.id.clone())
            .ok_or_else(|| ProtonError::invalid_operation("the file has no active revision"))?;
        let node_key = self.node_key(file_uid).await?;
        let content_key = self.content_key(&details, &node_key)?;
        let http = self.transport.http();
        let request = RevisionCreationRequest {
            current_revision_id,
            client_uid: Some(http.session_id().to_string()),
            intended_upload_size: contents.len() as i64,
        };
        let path = format!(
            "v2/volumes/{}/files/{}/revisions",
            file_uid.volume_id, file_uid.link_id
        );
        let created: RevisionCreationResponse = http.post(&path, &request).await?;
        let draft = RevisionDraft {
            volume_id: file_uid.volume_id.clone(),
            link_id: file_uid.link_id.clone(),
            revision_id: created.revision.revision_id,
            node_key: node_key.clone(),
            content_key,
            address_id: None,
            email: None,
            signing_key: node_key,
            parent_hash_key: Vec::new(),
        };
        if let Err(error) = self
            .write_and_seal(&draft, std::io::Cursor::new(contents), Vec::new())
            .await
        {
            let path = format!(
                "v2/volumes/{}/files/{}/revisions/{}",
                draft.volume_id, draft.link_id, draft.revision_id
            );
            if let Err(cleanup) = http.delete::<proton_sdk::api::ApiResponse>(&path).await {
                tracing::warn!(error = %cleanup, "could not delete an abandoned public link revision");
            }
            return Err(error);
        }
        Ok(())
    }

    /// Delete nodes this visitor created, skipping the trash
    /// (`POST v2/volumes/{vid}/remove-mine`). The server allows it only for
    /// nodes made in this session, within the last hour, and for folders
    /// only when empty. Returns one outcome per node the server reported on.
    pub async fn delete_nodes(&self, uids: &[NodeUid]) -> Result<Vec<(NodeUid, Result<()>)>> {
        self.require_editor()?;
        let http = self.transport.http();
        let mut outcomes = Vec::with_capacity(uids.len());
        for (volume_id, link_ids) in group_by_volume(uids) {
            for chunk in link_ids.chunks(MAX_BATCH_COUNT) {
                let path = format!("v2/volumes/{volume_id}/remove-mine");
                let response: AggregateLinksResponse = http
                    .post(&path, &MultipleLinksRequest { link_ids: chunk })
                    .await?;
                outcomes.extend(
                    aggregate_outcomes(response)
                        .into_iter()
                        .map(|(link_id, outcome)| {
                            (NodeUid::new(volume_id.clone(), link_id), outcome)
                        }),
                );
            }
        }
        Ok(outcomes)
    }

    fn require_editor(&self) -> Result<()> {
        if self.public_role == MemberRole::Editor {
            Ok(())
        } else {
            Err(ProtonError::invalid_operation(
                "this public link does not allow changes",
            ))
        }
    }

    /// A folder's node key and the key its children's names are hashed with.
    async fn folder_keys(&self, uid: &NodeUid) -> Result<(PrivateKey, Vec<u8>)> {
        let key = self.node_key(uid).await?;
        let details = self.link_details(uid).await?;
        let folder = details
            .folder_properties()
            .ok_or_else(|| ProtonError::invalid_operation("the parent node is not a folder"))?;
        let hash_key = key.decrypt_armored_message(folder.hash_key)?;
        Ok((key, hash_key))
    }

    async fn write_and_seal<R: std::io::Read + Send>(
        &self,
        draft: &RevisionDraft,
        reader: R,
        thumbnails: Vec<Thumbnail>,
    ) -> Result<()> {
        let pipeline = BlockPipeline {
            http: self.transport.http(),
            block_slots: self.transport.block_slots(),
        };
        let written = pipeline.write_blocks(draft, reader, thumbnails).await?;
        pipeline
            .seal(draft, &written, None, None, PhotoClaims::default())
            .await
    }
}

#[cfg(test)]
mod tests {
    use crate::client::parse_public_link_url;
    use crate::dtos::PublicLinkInfoResponse;

    fn info(flags: i32) -> PublicLinkInfoResponse {
        PublicLinkInfoResponse {
            version: 4,
            modulus: String::new(),
            server_ephemeral: String::new(),
            url_password_salt: String::new(),
            srp_session: String::new(),
            flags,
            vendor_type: 0,
        }
    }

    /// Every event a sink receives, for assertions.
    #[derive(Default)]
    struct Capture(std::sync::Mutex<Vec<proton_sdk::telemetry::TelemetryEvent>>);

    impl proton_sdk::telemetry::Telemetry for Capture {
        fn record(&self, event: &proton_sdk::telemetry::TelemetryEvent) {
            self.0.lock().unwrap().push(event.clone());
        }
    }

    /// A loopback server that answers every request with `status` and `body`,
    /// returning its base URL and the request lines it saw.
    async fn serve(
        status: &'static str,
        body: &'static str,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]);
                log.lock()
                    .unwrap()
                    .push(request.lines().next().unwrap_or_default().to_owned());
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });
        (format!("http://{addr}/"), seen)
    }

    fn config(base: &str) -> proton_sdk::config::ProtonClientConfiguration {
        proton_sdk::config::ProtonClientConfiguration::new("test@1.0")
            .with_base_url(base)
            .with_retry_policy(proton_sdk::config::RetryPolicy::disabled())
    }

    /// A token no id heuristic would take for an id: letters only.
    const TOKEN: &str = "SECRETTOKENXYZ";

    fn leaks(events: &[proton_sdk::telemetry::TelemetryEvent]) -> bool {
        events.iter().any(|e| {
            e.attributes
                .iter()
                .any(|(_, v)| v.contains(TOKEN) || v.contains("pw"))
        })
    }

    #[tokio::test]
    async fn a_link_handshake_is_reported_without_its_token() {
        use proton_sdk::telemetry::Outcome;
        // A legacy link: `open` stops after the info request.
        let (base, seen) = serve("200 OK", r#"{"Code":1000,"Version":4,"Flags":0}"#).await;
        let capture = std::sync::Arc::new(Capture::default());
        let url = format!("https://drive.proton.me/urls/{TOKEN}#pw");
        let opened = super::ProtonDrivePublicLinkClient::open_with_telemetry(
            config(&base),
            &url,
            None,
            capture.clone(),
        )
        .await;
        assert!(opened.is_err(), "a legacy link is refused");
        let info = super::ProtonDrivePublicLinkClient::info_with_telemetry(
            config(&base),
            &url,
            capture.clone(),
        )
        .await
        .unwrap();
        assert!(info.is_legacy);

        let events = capture.0.lock().unwrap().clone();
        assert_eq!(events.len(), 2, "one event per request: {events:?}");
        assert_eq!(seen.lock().unwrap().len(), 2, "and one request per event");
        for event in &events {
            assert_eq!(event.operation, "http_request");
            assert_eq!(event.outcome, Outcome::Success);
            assert!(
                event
                    .attributes
                    .contains(&("endpoint", "drive/urls/{token}/info".into()))
            );
            assert!(event.attributes.contains(&("status", "200".into())));
        }
        assert!(
            !leaks(&events),
            "the token reached the observer: {events:?}"
        );
    }

    #[tokio::test]
    async fn a_failed_handshake_is_a_failure_without_its_token() {
        use proton_sdk::telemetry::Outcome;
        let (base, _) = serve(
            "404 Not Found",
            r#"{"Code":2501,"Error":"link SECRETTOKENXYZ not found"}"#,
        )
        .await;
        let capture = std::sync::Arc::new(Capture::default());
        let url = format!("https://drive.proton.me/urls/{TOKEN}#pw");
        let info = super::ProtonDrivePublicLinkClient::info_with_telemetry(
            config(&base),
            &url,
            capture.clone(),
        )
        .await;
        assert!(info.is_err());
        let events = capture.0.lock().unwrap().clone();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].outcome, Outcome::Failure);
        assert!(events[0].attributes.contains(&("status", "404".into())));
        assert!(
            !leaks(&events),
            "the token reached the observer: {events:?}"
        );
    }

    /// An open client of a link to the folder `root`, whose server answers every
    /// request with `body`. The handshake is left out.
    async fn opened(
        body: String,
        root_key: &proton_sdk::crypto::PrivateKey,
    ) -> super::ProtonDrivePublicLinkClient {
        use super::*;
        let (base, _) = serve("200 OK", body.leak()).await;
        let tokens = Tokens {
            access_token: "access".into(),
            refresh_token: String::new(),
        };
        let http = ApiHttpClient::new(config(&base), SessionId::new("session"), tokens).unwrap();
        let session = Arc::new(PublicLinkSession {
            credentials: Credentials {
                config: config(&base),
                token: TOKEN.into(),
                password: "pw".into(),
                telemetry: NoopTelemetry::shared(),
            },
            live: std::sync::RwLock::new(LiveSession {
                http,
                generation: 0,
            }),
            renewing: tokio::sync::Mutex::new(()),
        });
        let slots = Arc::new(Semaphore::new(DEFAULT_MAX_INFLIGHT_BLOCKS));
        let root_uid = NodeUid::new(VolumeId::new("volume"), LinkId::new("root"));
        let mut node_keys = LruCache::new(NonZeroUsize::new(NODE_KEY_CACHE_CAPACITY).unwrap());
        node_keys.put(root_uid.clone(), root_key.clone());
        ProtonDrivePublicLinkClient {
            transport: RevisionTransport::new(session.clone(), slots),
            session,
            share_key: root_key.clone(),
            root_uid,
            public_role: MemberRole::Viewer,
            node_keys: Arc::new(std::sync::Mutex::new(node_keys)),
            key_loads: Arc::new(SingleFlight::default()),
        }
    }

    #[tokio::test]
    async fn a_listing_keeps_its_order_and_skips_only_what_it_cannot_open() {
        use proton_sdk::crypto::generate_node_key;
        use proton_sdk::ids::{LinkId, NodeUid, VolumeId};
        use serde_json::json;

        const FILES: usize = 30;
        const BROKEN: usize = 7;
        let root = generate_node_key().unwrap();
        let node = generate_node_key().unwrap();
        let passphrase = root.key.encrypt(&node.passphrase).unwrap();
        let links: Vec<_> = (0..FILES)
            .map(|n| {
                // The broken one is written for a key that nobody here has.
                let reader = if n == BROKEN { &node.key } else { &root.key };
                let size = format!(r#"{{"Common":{{"Size":{n}}}}}"#);
                json!({
                    "Link": {
                        "LinkID": format!("link{n}"), "Type": 2, "ParentLinkID": "root",
                        "State": 1, "CreateTime": 1, "ModifyTime": 1,
                        "Name": reader.encrypt(format!("file {n}").as_bytes()).unwrap(),
                        "NodeKey": node.locked_armored, "NodePassphrase": passphrase,
                        "NodePassphraseSignature": null, "SignatureEmail": null,
                        "NameSignatureEmail": null,
                    },
                    "File": {
                        "MediaType": "text/plain", "TotalEncryptedSize": 1,
                        "ContentKeyPacket": null, "ContentKeyPacketSignature": null,
                        "ActiveRevision": {
                            "RevisionID": "revision", "CreateTime": 1, "State": 1,
                            "EncryptedSize": 1, "SignatureEmail": null,
                            "XAttr": node.key.encrypt(size.as_bytes()).unwrap(),
                        },
                    },
                })
            })
            .collect();
        let uids: Vec<NodeUid> = (0..FILES)
            .map(|n| NodeUid::new(VolumeId::new("volume"), LinkId::new(format!("link{n}"))))
            .collect();
        let body = json!({ "Code": 1000, "Links": links }).to_string();
        let client = opened(body, &root.key).await;

        let readable: Vec<usize> = (0..FILES).filter(|n| *n != BROKEN).collect();
        let names: Vec<String> = readable.iter().map(|n| format!("file {n}")).collect();
        let light = client.enumerate_nodes_light(&uids).await.unwrap();
        let full = client.enumerate_nodes(&uids).await.unwrap();
        for nodes in [&light, &full] {
            let found: Vec<&str> = nodes.iter().map(|node| node.name.as_str()).collect();
            assert_eq!(found, names);
        }
        let size = |node: &crate::Node| match &node.kind {
            crate::NodeKind::File { claimed_size, .. } => *claimed_size,
            other => panic!("not a file: {other:?}"),
        };
        assert!(light.iter().all(|node| size(node).is_none()));
        let sizes: Vec<_> = full.iter().map(size).collect();
        let expected: Vec<_> = readable.iter().map(|n| Some(*n as i64)).collect();
        assert_eq!(sizes, expected);
    }

    #[test]
    fn parses_token_and_password_from_a_share_url() {
        let (token, password) =
            parse_public_link_url("https://drive.proton.me/urls/ABC123#s3cr3t").unwrap();
        assert_eq!(token, "ABC123");
        assert_eq!(password, "s3cr3t");
    }

    #[test]
    fn tolerates_a_trailing_slash_before_the_fragment() {
        let (token, password) =
            parse_public_link_url("https://drive.proton.me/urls/ABC123/#s3cr3t").unwrap();
        assert_eq!(token, "ABC123");
        assert_eq!(password, "s3cr3t");
    }

    #[test]
    fn a_query_string_is_not_part_of_the_token() {
        let (token, password) =
            parse_public_link_url("https://drive.proton.me/urls/ABC123?ref=mail#s3cr3t").unwrap();
        assert_eq!(token, "ABC123");
        assert_eq!(password, "s3cr3t");
        let (token, _) =
            parse_public_link_url("  https://drive.proton.me/urls/ABC123#pw\n").unwrap();
        assert_eq!(token, "ABC123");
    }

    #[test]
    fn rejects_urls_without_a_usable_secret() {
        // No fragment at all: the URL carries no password to open anything with.
        assert!(parse_public_link_url("https://drive.proton.me/urls/ABC123").is_err());
        // Empty fragment, empty token.
        assert!(parse_public_link_url("https://drive.proton.me/urls/ABC123#").is_err());
        assert!(parse_public_link_url("https://drive.proton.me/urls/#s3cr3t").is_err());
    }

    #[test]
    fn link_flags_classify_custom_password_and_legacy_links() {
        // TS: isCustomPasswordProtected = (Flags & 1) === 1,
        //     isLegacy = Flags === 0 || Flags === 1.
        assert!(info(0).is_legacy());
        assert!(info(1).is_legacy());
        assert!(!info(2).is_legacy());
        assert!(!info(3).is_legacy());

        assert!(!info(2).is_custom_password_protected());
        assert!(info(3).is_custom_password_protected());
    }
}
