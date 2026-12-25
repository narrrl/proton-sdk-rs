//! Looking nodes up: listings, details, paths and decrypting a link into a node.

use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures::stream;
use futures::stream::{StreamExt, TryStreamExt};
use proton_sdk::api::ResponseCode;
use proton_sdk::crypto::PrivateKey;
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{LinkId, NodeUid, VolumeId};
use proton_sdk::telemetry::TelemetryExt;

use super::keys::{ParentKeyId, resolve_parent_keys};
use super::trash::group_by_volume;
use super::{
    MAX_BATCH_COUNT, MAX_CONCURRENT_DETAIL_FETCHES, MAX_CONCURRENT_NODE_BUILDS, ProtonDriveClient,
    now_epoch_seconds,
};
use crate::crypto::{
    decrypt_content_key_verified, decrypt_extended_attributes_verified, decrypt_link_name_verified,
    decrypt_link_verified,
};
use crate::dtos::{
    FolderChildrenResponse, LinkDetailsDto, LinkDetailsRequest, LinkDetailsResponse, LinkType,
    ReportRecentlyAccessedItem, ReportRecentlyAccessedRequest, RevisionConflict,
};
use crate::node::{
    AlbumProperties, Node, NodeKind, PhotoLocation, PhotoMedia, PhotoProperties,
    RecentlyAccessedReportItem, RevisionState,
};
use crate::photos::PhotoTag;
use crate::sharing::MemberRole;

/// How much of a node to decrypt when building it.
///
/// Unlocking a node's own key costs an S2K derivation (tens of milliseconds), so
/// it is worth avoiding for callers that do not need what it protects.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum NodeDetail {
    /// Decrypt everything: the node's key, and for a file the content key and
    /// extended attributes it protects (so `claimed_size` and
    /// `claimed_modification_time` are populated).
    Full,
    /// Decrypt only what the *parent* key can read: name, and signature
    /// statuses. A file's key is left locked, leaving its claimed metadata and
    /// content-key/xattr verification absent. Folders are unaffected — their key
    /// is needed to reach their children.
    Light,
}

/// Longest node name the API accepts (C# `NodeOperations.MaxNodeNameLength`).
const MAX_NODE_NAME_LENGTH: usize = 255;

impl ProtonDriveClient {
    /// Resolve (and cache) the user's "My Files" root folder.
    pub async fn get_my_files_folder(&self) -> Result<Node> {
        self.ensure_my_files().await?;
        let root_uid = self
            .cache
            .lock()
            .await
            .my_files_root
            .clone()
            .expect("ensure_my_files populates the root uid");
        // The root folder was decrypted and cached during ensure_my_files; fetch
        // it back as a public node.
        self.get_node(&root_uid)
            .await?
            .ok_or_else(|| ProtonError::invalid_operation("My Files root folder not found"))
    }

    /// Fetch a single node's decrypted metadata, or `None` if it does not exist.
    ///
    /// Read-through: a node already in the entity cache is returned without the
    /// link-details round-trip or the S2K decryption the cold path pays (SDK plan
    /// #7). The cache is kept honest by event-driven invalidation
    /// ([`invalidate_caches_for_event`](Self::invalidate_caches_for_event) drops
    /// a node on its remote change), so a hit is as fresh as the last event poll
    /// — the same staleness window a consumer's own tree has. Callers that must
    /// bypass the cache to force a refresh use
    /// [`enumerate_nodes`](Self::enumerate_nodes), which always hits the network.
    pub async fn get_node(&self, uid: &NodeUid) -> Result<Option<Node>> {
        let mut timer = self.telemetry.start("get_node");
        if let Some(info) = self.entities.try_get_node(uid).await? {
            timer.attr("cache", "hit");
            timer.success();
            return Ok(Some(info.node));
        }

        // Concurrent callers asking for the same node share one load: the fetch
        // *and* the node-key S2K behind it.
        let client = self.clone();
        let target = uid.clone();
        let node = self
            .node_loads
            .run(uid.clone(), async move { client.load_node(&target).await })
            .await?;

        timer.success();
        Ok(node)
    }

    /// The network half of [`get_node`](Self::get_node): link details, parent
    /// key, decrypt. Runs behind [`ProtonDriveClient::node_loads`].
    async fn load_node(&self, uid: &NodeUid) -> Result<Option<Node>> {
        let response = self
            .get_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        let Some(details) = response.links.into_iter().next() else {
            // Not found is a successful lookup, not a failure.
            return Ok(None);
        };

        let parent_key = self
            .resolve_parent_key(&uid.volume_id, &details.link)
            .await?;
        let node = self
            .build_node(&uid.volume_id, &details, &parent_key, NodeDetail::Full)
            .await?;
        Ok(Some(node))
    }

    /// Enumerate the [`NodeUid`]s of a folder's (non-trashed) children.
    ///
    /// Mirrors C# `FolderOperations.EnumerateChildrenAsync` (renamed to
    /// `EnumerateFolderChildrenNodeUidsAsync` on the client): enumeration now
    /// only lists uids — it does not fetch the folder key, link details, or
    /// decrypt anything. Callers materialize the nodes they care about via
    /// [`enumerate_nodes`](Self::enumerate_nodes), avoiding per-child decryption
    /// of the whole listing.
    pub async fn enumerate_folder_children_node_uids(
        &self,
        folder_uid: &NodeUid,
    ) -> Result<Vec<NodeUid>> {
        let mut timer = self.telemetry.start("enumerate_folder_children_node_uids");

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

            let page: FolderChildrenResponse = self.http.get(&path).await?;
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

        timer.attr("node_count", uids.len());
        timer.success();
        Ok(uids)
    }

    /// Tell the server which nodes the user recently opened.
    ///
    /// Mirrors upstream `ReportRecentlyAccessedAsync` (`POST recently-accessed-items`),
    /// in batches of 50. An item without an access time is stamped with the
    /// moment of the call. A failed batch ends the call; earlier batches stay
    /// reported.
    pub async fn report_recently_accessed(
        &self,
        items: &[RecentlyAccessedReportItem],
    ) -> Result<()> {
        self.report_recently_accessed_to("recently-accessed-items", items)
            .await
    }

    /// As [`report_recently_accessed`](Self::report_recently_accessed), for
    /// photos (`POST photos/recently-accessed-items`).
    pub(crate) async fn report_photos_recently_accessed(
        &self,
        items: &[RecentlyAccessedReportItem],
    ) -> Result<()> {
        self.report_recently_accessed_to("photos/recently-accessed-items", items)
            .await
    }

    async fn report_recently_accessed_to(
        &self,
        path: &str,
        items: &[RecentlyAccessedReportItem],
    ) -> Result<()> {
        /// Items per request (upstream `RecentlyAccessedOperations.BatchSize`).
        const REPORT_BATCH: usize = 50;

        let now = now_epoch_seconds();
        for batch in items.chunks(REPORT_BATCH) {
            let request = ReportRecentlyAccessedRequest {
                items: batch
                    .iter()
                    .map(|item| ReportRecentlyAccessedItem {
                        volume_id: item.uid.volume_id.clone(),
                        link_id: item.uid.link_id.clone(),
                        access_time: item.access_time.unwrap_or(now),
                    })
                    .collect(),
            };
            let _: proton_sdk::api::ApiResponse = self.http.post(path, &request).await?;
        }
        Ok(())
    }

    /// Fetch decrypted metadata for many nodes in one pass.
    ///
    /// Mirrors C# `NodeOperations.EnumerateNodesAsync(uids)`: the uids are
    /// grouped by volume and their link details fetched in batches of
    /// `MAX_BATCH_COUNT`, then each node is decrypted against its resolved
    /// parent key. A node that does not exist is simply omitted; one that fails
    /// to decrypt is logged and skipped (matching enumeration's partial-node
    /// behavior), so the result may be shorter than `uids`.
    pub async fn enumerate_nodes(&self, uids: &[NodeUid]) -> Result<Vec<Node>> {
        self.enumerate_nodes_detail(uids, NodeDetail::Full).await
    }

    /// As [`enumerate_nodes`](Self::enumerate_nodes), but skips the parts of a
    /// *file* that only its own node key can decrypt. The returned files carry
    /// no [`claimed_size`](NodeKind::File::claimed_size) or
    /// [`claimed_modification_time`](NodeKind::File::claimed_modification_time),
    /// and no content-key or extended-attribute verification status. Everything
    /// else — name, uid, parentage, timestamps, trashed/shared flags, and
    /// `total_size_on_storage` — is identical. Folders are returned in full.
    ///
    /// Unlocking a file's node key costs an S2K derivation of tens of
    /// milliseconds, which dominates a walk over a large tree. Use this to
    /// enumerate cheaply and find what changed, then call
    /// [`enumerate_nodes`](Self::enumerate_nodes) for the few nodes whose
    /// claimed metadata you actually need.
    pub async fn enumerate_nodes_light(&self, uids: &[NodeUid]) -> Result<Vec<Node>> {
        self.enumerate_nodes_detail(uids, NodeDetail::Light).await
    }

    /// The shared body of [`enumerate_nodes`](Self::enumerate_nodes) and
    /// [`enumerate_nodes_light`](Self::enumerate_nodes_light).
    ///
    /// Three things happen concurrently where they used to be strictly serial:
    /// the per-volume batches are fetched [`MAX_CONCURRENT_DETAIL_FETCHES`] at a
    /// time, and within a batch the nodes are decrypted
    /// [`MAX_CONCURRENT_NODE_BUILDS`] at a time — which, now that the link crypto
    /// runs on the blocking pool, spreads the per-node S2K over several cores.
    /// Parent keys are still resolved *before* that fan-out, one per distinct
    /// [`ParentKeyId`]: siblings share a parent, and resolving concurrently would
    /// walk and decrypt the same ancestor chain many times over.
    ///
    /// Order is preserved (`buffered`, not `buffer_unordered`), as is the
    /// skip-and-warn behavior for a node whose parent key or own crypto fails.
    async fn enumerate_nodes_detail(
        &self,
        uids: &[NodeUid],
        detail: NodeDetail,
    ) -> Result<Vec<Node>> {
        Ok(self
            .enumerate_links_detail(uids, detail)
            .await?
            .into_iter()
            .map(|(node, _)| node)
            .collect())
    }

    /// The body of [`enumerate_nodes_detail`](Self::enumerate_nodes_detail),
    /// keeping each link's trash time next to its node.
    pub(super) async fn enumerate_links_detail(
        &self,
        uids: &[NodeUid],
        detail: NodeDetail,
    ) -> Result<Vec<(Node, Option<i64>)>> {
        let mut nodes = Vec::new();

        for (volume_id, link_ids) in group_by_volume(uids) {
            let chunks: Vec<Vec<LinkId>> = link_ids
                .chunks(MAX_BATCH_COUNT)
                .map(<[LinkId]>::to_vec)
                .collect();

            let mut fetches = stream::iter(chunks.into_iter().map(|chunk| {
                let client = self.clone();
                let volume_id = volume_id.clone();
                async move { client.get_link_details(&volume_id, &chunk).await }
            }))
            .buffered(MAX_CONCURRENT_DETAIL_FETCHES);

            while let Some(details) = fetches.try_next().await? {
                self.load_parent_keys(&volume_id, &details.links, false)
                    .await;
                let parent_keys = resolve_parent_keys(&details.links, |link| {
                    self.resolve_parent_key(&volume_id, link)
                })
                .await;

                let buildable = details.links.into_iter().filter_map(|link_details| {
                    let parent_key = parent_keys
                        .get(&ParentKeyId::of(&link_details.link))?
                        .clone();
                    Some((link_details, parent_key))
                });
                let mut built = stream::iter(buildable.map(|(link_details, parent_key)| {
                    let client = self.clone();
                    let volume_id = volume_id.clone();
                    async move {
                        let link_id = link_details.link.id.clone();
                        let trash_time = link_details
                            .link
                            .trash_time
                            .or(link_details.link.trashed_legacy);
                        match client
                            .build_node(&volume_id, &link_details, &parent_key, detail)
                            .await
                        {
                            Ok(node) => Some((node, trash_time)),
                            Err(e) => {
                                tracing::warn!(link_id = %link_id, error = %e, "skipping undecryptable node");
                                None
                            }
                        }
                    }
                }))
                .buffered(MAX_CONCURRENT_NODE_BUILDS);

                while let Some(node) = built.next().await {
                    nodes.extend(node);
                }
            }
        }

        Ok(nodes)
    }

    /// The chain of nodes from the tree root down to `uid`, inclusive.
    ///
    /// The first element is the root (the node with no parent — My Files, a
    /// device root, or a share root); the last is `uid` itself. Mirrors JS
    /// `nodesAccess.getNodeHierarchy` and C# `TraversalOperations.FindRootForNode`,
    /// which walks `ParentUid` upwards and rejects cycles.
    ///
    /// Returns `Ok(None)` when `uid` itself does not exist. A missing *ancestor*
    /// is an error, not a truncated chain: a node whose parent cannot be read is
    /// not placeable in the tree.
    pub async fn get_node_hierarchy(&self, uid: &NodeUid) -> Result<Option<Vec<Node>>> {
        let mut timer = self.telemetry.start("get_node_hierarchy");

        let Some(node) = self.get_node(uid).await? else {
            timer.success();
            return Ok(None);
        };

        // Leaf-first while walking, reversed to root-first before returning.
        let mut chain = vec![node];
        let mut visited: HashSet<NodeUid> = HashSet::new();
        visited.insert(uid.clone());

        while let Some(parent_uid) = chain.last().and_then(|n| n.parent_uid.clone()) {
            // Both upstream SDKs throw on a parent cycle rather than spinning.
            if !visited.insert(parent_uid.clone()) {
                return Err(ProtonError::invalid_operation(format!(
                    "Folder structure loop detected at {parent_uid}"
                )));
            }
            let parent = self.get_node(&parent_uid).await?.ok_or_else(|| {
                ProtonError::invalid_operation(format!(
                    "Node hierarchy is broken: parent {parent_uid} does not exist"
                ))
            })?;
            chain.push(parent);
        }

        chain.reverse();
        timer.attr("depth", chain.len());
        timer.success();
        Ok(Some(chain))
    }

    /// The absolute path of `uid` within its tree, e.g. `/Documents/report.pdf`.
    ///
    /// Built from [`get_node_hierarchy`](Self::get_node_hierarchy) with the root
    /// dropped — the root's decrypted name is an internal placeholder ("root"),
    /// not something a user ever sees. The root itself is therefore `/`.
    ///
    /// Beyond upstream: neither the C# nor the TypeScript SDK exposes paths.
    /// Names are not path-safe — a Drive node name may legitimately contain any
    /// character except `/` — so the result round-trips through
    /// [`get_node_by_path`](Self::get_node_by_path) but is not a filesystem path.
    pub async fn get_node_path(&self, uid: &NodeUid) -> Result<Option<String>> {
        let Some(hierarchy) = self.get_node_hierarchy(uid).await? else {
            return Ok(None);
        };
        Ok(Some(join_node_path(
            hierarchy.iter().skip(1).map(|node| node.name.as_str()),
        )))
    }

    /// Resolve a slash-separated path under `root_uid` to a node.
    ///
    /// `path` is matched segment by segment against decrypted child names;
    /// leading, trailing, and repeated slashes are ignored, so `/a/b/`, `a/b`,
    /// and `//a//b` are the same lookup. An empty path resolves to the root.
    /// Returns `Ok(None)` as soon as a segment has no match.
    ///
    /// Beyond upstream. Node names are encrypted server-side and there is no
    /// name-query endpoint, so this necessarily lists and decrypts one directory
    /// level per segment. It uses
    /// [`enumerate_nodes_light`](Self::enumerate_nodes_light) — only the name and
    /// kind matter here, so the per-file node-key unlock is skipped — then
    /// re-reads the final node in full so the returned [`Node`] carries complete
    /// metadata.
    ///
    /// Matching is exact and case-sensitive (Drive names are case-sensitive).
    /// When a folder holds several children of the same name — which the API
    /// permits — the first in listing order wins.
    pub async fn get_node_by_path(&self, root_uid: &NodeUid, path: &str) -> Result<Option<Node>> {
        let mut timer = self.telemetry.start("get_node_by_path");

        let mut current = root_uid.clone();
        let mut descended = false;

        for segment in path_segments(path) {
            let Some(child) = self.find_child_by_name(&current, segment).await? else {
                timer.success();
                return Ok(None);
            };
            current = child;
            descended = true;
        }

        // The walk only ever knew names and uids; fetch the target in full.
        let node = if descended {
            self.get_node(&current).await?
        } else {
            self.get_node(root_uid).await?
        };
        timer.success();
        Ok(node)
    }

    pub(super) async fn get_link_details(
        &self,
        volume_id: &VolumeId,
        link_ids: &[LinkId],
    ) -> Result<LinkDetailsResponse> {
        self.get_link_details_ctx(volume_id, link_ids, false).await
    }

    /// Link details, routed to the photos volume endpoint when `for_photos`.
    /// Mirrors C# `IPhotosApiClient.GetDetailsAsync` vs `ILinksApiClient`
    /// (`photos/volumes/{vid}/links` vs `v2/volumes/{vid}/links`).
    pub(super) async fn get_link_details_ctx(
        &self,
        volume_id: &VolumeId,
        link_ids: &[LinkId],
        for_photos: bool,
    ) -> Result<LinkDetailsResponse> {
        let path = if for_photos {
            format!("photos/volumes/{volume_id}/links")
        } else {
            format!("v2/volumes/{volume_id}/links")
        };
        let body = LinkDetailsRequest { link_ids };
        let mut response: LinkDetailsResponse = self.http.post_query(&path, &body).await?;
        for details in &mut response.links {
            if let Some(photo) = &details.photo {
                let albums = photo.album_inclusions.iter();
                details.link.album_ids = albums.map(|album| album.album_link_id.clone()).collect();
            }
            let sharing = details.sharing.as_ref();
            details.link.share_id = sharing.map(|sharing| sharing.share_id.clone());
        }
        Ok(response)
    }

    async fn build_node(
        &self,
        volume_id: &VolumeId,
        details: &LinkDetailsDto,
        parent_key: &PrivateKey,
        detail: NodeDetail,
    ) -> Result<Node> {
        self.build_node_ctx(volume_id, details, parent_key, false, detail)
            .await
    }

    pub(super) async fn build_node_ctx(
        &self,
        volume_id: &VolumeId,
        details: &LinkDetailsDto,
        parent_key: &PrivateKey,
        for_photos: bool,
        detail: NodeDetail,
    ) -> Result<Node> {
        let link = &details.link;

        // A file's node key is only needed to read its contents (content key,
        // extended attributes), so a `Light` build of a file skips unlocking it
        // — that unlock is an S2K derivation, and it dominates a walk over many
        // nodes. A folder's key is always unlocked: it is what its children are
        // decrypted with, so the walk cannot proceed without it.
        let want_node_key =
            detail == NodeDetail::Full || !matches!(link.parsed_type(), LinkType::File);
        let (name, node_key, mut verification) = if want_node_key {
            let (decrypted, verification) =
                decrypt_link_verified(&self.account, parent_key, link).await?;
            (decrypted.name, Some(decrypted.node_key), verification)
        } else {
            let (name, verification) =
                decrypt_link_name_verified(&self.account, parent_key, link).await?;
            (name, None, verification)
        };

        let uid = NodeUid::new(volume_id.clone(), link.id.clone());
        let parent_uid = link
            .parent_id
            .clone()
            .map(|pid| NodeUid::new(volume_id.clone(), pid));

        // Album- and photo-only metadata, layered onto the folder/file node the
        // way C# layers `AlbumNode : FolderNode` / `PhotoNode : FileNode`.
        let mut album = None;
        let mut photo = None;

        let kind = match link.parsed_type() {
            LinkType::Folder | LinkType::Album => {
                let node_key = node_key.as_ref().ok_or_else(|| {
                    ProtonError::invalid_operation("folder node built without its key")
                })?;
                // Cache the folder's node key for later child enumeration.
                self.cache
                    .lock()
                    .await
                    .folder_keys
                    .put(uid.clone(), node_key.clone());
                album = details.album.as_ref().map(|album| AlbumProperties {
                    photo_count: album.photo_count,
                    cover_photo_uid: album
                        .cover_link_id
                        .clone()
                        .map(|link_id| NodeUid::new(volume_id.clone(), link_id)),
                    last_activity_time: (album.last_activity_time != 0)
                        .then_some(album.last_activity_time),
                });
                NodeKind::Folder
            }
            LinkType::File => {
                let file = details.file_properties().ok_or_else(|| {
                    ProtonError::invalid_operation("file node missing file properties")
                })?;

                // Decrypt + verify the content key (`ContentKeyPacketSignature`).
                // Best-effort: a decode/decrypt failure leaves the status absent
                // rather than failing the whole node.
                if let Some(node_key) = node_key.as_ref()
                    && let Some(packet_b64) = file.content_key_packet.as_deref()
                {
                    match BASE64.decode(packet_b64) {
                        Ok(packet) => {
                            match decrypt_content_key_verified(
                                &self.account,
                                node_key,
                                link.signature_email.as_deref(),
                                &packet,
                                file.content_key_signature.as_deref(),
                            )
                            .await
                            {
                                Ok((_content_key, status)) => {
                                    verification.content_key = Some(status);
                                }
                                Err(e) => {
                                    tracing::warn!(link_id = %link.id, error = %e, "failed to decrypt content key");
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(link_id = %link.id, error = %e, "failed to decode content key packet");
                        }
                    }
                }

                // Decrypt + verify the active revision's extended attributes
                // (best-effort, mirroring C# `DtoToMetadataConverter`): a failure
                // leaves the claimed metadata absent rather than failing the node.
                let mut claimed_size = None;
                let mut claimed_modification_time = None;
                let mut content_sha1 = None;
                let mut location = None;
                let mut media = None;
                if let Some(node_key) = node_key.as_ref()
                    && let Some(rev) = file.active_revision.as_ref()
                    && let Some(xattr) = rev.extended_attributes.as_deref()
                {
                    match decrypt_extended_attributes_verified(
                        &self.account,
                        node_key,
                        rev.signature_email.as_deref(),
                        xattr,
                    )
                    .await
                    {
                        Ok((attrs, status)) => {
                            verification.extended_attributes = Some(status);
                            location = attrs
                                .location
                                .and_then(|l| PhotoLocation::from_claimed(l.latitude, l.longitude));
                            media = attrs.media.and_then(|m| {
                                let orientation = attrs.camera.and_then(|c| c.orientation);
                                PhotoMedia::from_claimed(m.width, m.height, m.duration, orientation)
                            });
                            if let Some(common) = attrs.common {
                                claimed_size = common.size;
                                claimed_modification_time = common.modification_time;
                                content_sha1 = common.digests.and_then(|d| d.sha1);
                            }
                        }
                        Err(e) => {
                            tracing::warn!(link_id = %link.id, error = %e, "failed to decrypt extended attributes");
                        }
                    }
                }
                photo = details.photo.as_ref().map(|photo| PhotoProperties {
                    capture_time: photo.capture_time,
                    content_hash: photo.content_hash.clone(),
                    main_photo_uid: photo
                        .main_photo_link_id
                        .clone()
                        .map(|link_id| NodeUid::new(volume_id.clone(), link_id)),
                    related_photo_uids: photo
                        .related_photo_link_ids
                        .iter()
                        .map(|link_id| NodeUid::new(volume_id.clone(), link_id.clone()))
                        .collect(),
                    // An unknown tag discriminant is dropped: the server may add
                    // tags this SDK predates, and that must not fail the node.
                    tags: photo
                        .tags
                        .iter()
                        .filter_map(|&t| PhotoTag::from_raw(t))
                        .collect(),
                    album_uids: photo
                        .album_inclusions
                        .iter()
                        .map(|album| NodeUid::new(volume_id.clone(), album.album_link_id.clone()))
                        .collect(),
                    location,
                    media,
                });
                NodeKind::File {
                    media_type: file.media_type.clone(),
                    total_size_on_storage: file.total_size_on_storage,
                    active_revision_state: file
                        .active_revision
                        .as_ref()
                        .map(|rev| RevisionState::from_raw(rev.state)),
                    active_revision_id: file.active_revision.as_ref().map(|rev| rev.id.clone()),
                    claimed_size,
                    claimed_modification_time,
                    content_sha1,
                }
            }
            LinkType::Unknown => {
                return Err(ProtonError::invalid_operation(format!(
                    "unsupported link type {}",
                    link.link_type
                )));
            }
        };

        // C# `DtoToMetadataConverter.BuildMembershipInfoAsync`: everything on
        // our own volumes is ours to administer; elsewhere the role is the
        // membership's, and a node below the shared root inherits.
        let direct_role = if self.is_own_volume(volume_id).await {
            MemberRole::Admin
        } else {
            MemberRole::from_permissions(details.membership.as_ref().map(|m| m.permissions))
        };
        let membership = match &details.membership {
            Some(dto) => Some(self.verified_membership(dto).await),
            None => None,
        };

        // C# `DtoToMetadataConverter`: the `Sharing` block's presence marks the
        // node as shared; a `ShareURLID` inside it marks it as publicly shared.
        let node = Node {
            uid: uid.clone(),
            parent_uid,
            kind,
            name,
            creation_time: link.creation_time,
            modification_time: link.modification_time,
            trashed: link.is_trashed(),
            is_shared: details.sharing.is_some(),
            is_shared_publicly: details
                .sharing
                .as_ref()
                .is_some_and(|sharing| sharing.share_url_id.is_some()),
            signature_email: link.signature_email.clone(),
            // Present only when the node is shared *with* us; it is what says
            // whether we may write to it.
            membership,
            direct_role: Some(direct_role),
            share_id: details
                .sharing
                .as_ref()
                .map(|sharing| sharing.share_id.clone()),
            photo,
            album,
            verification,
        };

        // Cache the node with its server-provided name hash + membership share so
        // later move/rename can supply `OriginalHash` without re-decrypting the
        // name (C# `DtoToMetadataConverter` → `SetNodeAsync`). Best-effort: a
        // cache failure must not fail the read.
        if let Some(name_hash) = &link.name_hash {
            let membership = if for_photos {
                self.photos_share_id().await
            } else {
                self.my_files_share_id().await
            };
            if let Err(e) = self
                .entities
                .set_node(&uid, &node, membership.as_ref(), name_hash)
                .await
            {
                tracing::warn!(link_id = %link.id, error = %e, "failed to cache node metadata");
            }
        }

        Ok(node)
    }
}

/// Reject a caller-supplied node name before it is encrypted and sent.
///
/// C# `NodeOperations.ValidateNodeName` (itself mirroring the JS SDK's
/// `validateNodeName`), applied on create, rename and rename-during-move. The
/// length is counted in `char`s: C# counts UTF-16 code units, which differs only
/// for astral-plane characters, and neither matches the server's own byte
/// accounting — this is a client-side guard against obviously bad input, not the
/// authority.
pub(crate) fn validate_node_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(ProtonError::invalid_operation("Name must not be empty"));
    }
    if name.chars().count() > MAX_NODE_NAME_LENGTH {
        return Err(ProtonError::invalid_operation(format!(
            "Name must be {MAX_NODE_NAME_LENGTH} characters long at most"
        )));
    }
    Ok(())
}

/// Split a caller-supplied path into its non-empty segments.
///
/// Leading, trailing, and repeated separators are ignored, so `/a/b/`, `a/b`,
/// and `//a//b` all yield `["a", "b"]`, and `""` / `"/"` yield nothing (the
/// root itself).
pub(super) fn path_segments(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|segment| !segment.is_empty())
}

/// Join node names into an absolute path. The empty chain is the root, `/`.
fn join_node_path<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let mut path = String::new();
    for name in names {
        path.push('/');
        path.push_str(name);
    }
    if path.is_empty() {
        path.push('/');
    }
    path
}

/// The node that already holds the name, when `error` is an `AlreadyExists`
/// (2500) answer that names it: from creating a folder or a file, or from
/// creating a revision. `volume_id` is the volume of the folder the name was
/// asked for. Mirrors C# `NodeWithSameNameExistsException.ConflictingNodeUid`,
/// which folder creation reports too since upstream `66531ca1`.
pub fn existing_node(error: &ProtonError, volume_id: &VolumeId) -> Option<NodeUid> {
    let ProtonError::Api(error) = error else {
        return None;
    };
    if error.code != ResponseCode::AlreadyExists {
        return None;
    }
    let conflict: RevisionConflict = serde_json::from_value(error.details.clone()?).ok()?;
    Some(NodeUid::new(volume_id.clone(), conflict.link_id?))
}

/// Whether `media_type` is one of Proton's own documents, such as a Proton
/// Docs document or sheet, whose content is not a file revision.
pub fn is_proton_document(media_type: &str) -> bool {
    media_type.starts_with("application/vnd.proton.")
}

/// Encrypt and sign `name` to `recipient` under the session key of the node's
/// current name, which `current_key` opens.
///
/// A share keeps the name's session key as its `NameKeyPacket`, so a member
/// opens the shared node's name with that packet and the name's data packet.
/// A rename or move that minted a fresh session key would leave the packet
/// pointing at the old key and break the name for every member ("Modification
/// Detection Code error"). The TypeScript SDK reuses the session key the same
/// way. Should the current name not yield its session key, a fresh one is
/// used, as before this reuse.
pub(crate) fn reencrypt_name(
    current_key: &PrivateKey,
    current_name: &str,
    recipient: &PrivateKey,
    signer: &PrivateKey,
    name: &[u8],
) -> Result<String> {
    match current_key.recover_message_session_key(current_name) {
        Ok(session_key) => Ok(session_key.encrypt_and_sign_text_to(recipient, signer, name)?),
        Err(_) => Ok(recipient.encrypt_and_sign(signer, name, true, false)?),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_NODE_NAME_LENGTH, existing_node, is_proton_document, join_node_path, path_segments,
        validate_node_name,
    };
    use proton_sdk::api::ResponseCode;
    use proton_sdk::error::{ProtonApiError, ProtonError};
    use proton_sdk::ids::{LinkId, NodeUid, VolumeId};

    #[test]
    fn proton_documents_are_told_apart_from_files() {
        assert!(is_proton_document("application/vnd.proton.doc"));
        assert!(is_proton_document("application/vnd.proton.sheet"));
        assert!(!is_proton_document("application/pdf"));
        assert!(!is_proton_document(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        ));
    }

    #[test]
    fn path_segments_ignores_separator_noise() {
        let split = |p| path_segments(p).collect::<Vec<_>>();
        assert_eq!(split("a/b"), ["a", "b"]);
        assert_eq!(split("/a/b"), ["a", "b"]);
        assert_eq!(split("/a/b/"), ["a", "b"]);
        assert_eq!(split("//a///b//"), ["a", "b"]);
        // The root is reachable as any of these, and must not yield a segment.
        assert!(split("").is_empty());
        assert!(split("/").is_empty());
        assert!(split("///").is_empty());
    }

    #[test]
    fn join_node_path_round_trips_through_path_segments() {
        // A name may hold any character but `/`, so joining then re-splitting
        // must recover exactly the names `get_node_by_path` will match on.
        let names = ["Documents", "a b", "weird: name?", "trailing "];
        let path = join_node_path(names.iter().copied());
        assert_eq!(path, "/Documents/a b/weird: name?/trailing ");
        assert_eq!(path_segments(&path).collect::<Vec<_>>(), names);
    }

    #[test]
    fn join_node_path_of_the_root_is_a_bare_slash() {
        assert_eq!(join_node_path(std::iter::empty()), "/");
    }

    #[test]
    fn node_names_are_validated_before_they_are_sent() {
        // C# `NodeOperations.ValidateNodeName`: empty and over-long names are
        // rejected client-side rather than round-tripping to a server error.
        assert!(validate_node_name("report.txt").is_ok());
        assert!(validate_node_name("").is_err());

        let longest = "a".repeat(MAX_NODE_NAME_LENGTH);
        assert!(validate_node_name(&longest).is_ok());
        assert!(validate_node_name(&format!("{longest}a")).is_err());

        // Counted in characters, not bytes: a 255-emoji name is 1020 bytes and
        // still legal.
        assert!(validate_node_name(&"🙂".repeat(MAX_NODE_NAME_LENGTH)).is_ok());
    }

    fn api_error(code: ResponseCode, http_status: u16) -> ProtonError {
        ProtonError::Api(ProtonApiError {
            code,
            http_status,
            message: String::new(),
            details: None,
        })
    }

    #[test]
    fn a_taken_name_names_the_node_that_holds_it() {
        let volume = VolumeId::new("vol");
        let taken = ProtonError::Api(ProtonApiError {
            code: ResponseCode::AlreadyExists,
            http_status: 422,
            message: "A file or folder with that name already exists".into(),
            details: Some(serde_json::json!({ "ConflictLinkID": "holder" })),
        });
        assert_eq!(
            existing_node(&taken, &volume),
            Some(NodeUid::new(volume.clone(), LinkId::new("holder")))
        );
        // Another error, or one without details, names nothing.
        assert_eq!(
            existing_node(&api_error(ResponseCode::AlreadyExists, 422), &volume),
            None
        );
        let other = ProtonError::Api(ProtonApiError {
            code: ResponseCode::DoesNotExist,
            http_status: 422,
            message: String::new(),
            details: Some(serde_json::json!({ "ConflictLinkID": "holder" })),
        });
        assert_eq!(existing_node(&other, &volume), None);
    }
}
