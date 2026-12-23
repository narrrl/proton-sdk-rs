//! The Photos timeline: nodes, duplicates and tags.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures::stream;
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{LinkId, NodeUid, VolumeId};
use proton_sdk::telemetry::TelemetryExt;
use sha1::Sha1;
use sha2::Digest;

use super::download::verify_manifest;
use super::nodes::NodeDetail;
use super::trash::group_by_volume;
use super::{MAX_BATCH_COUNT, ProtonDriveClient, hmac_sha256};
use crate::crypto::decrypt_link_blocking;
use crate::dtos::{
    FindPhotoDuplicatesRequest, FindPhotoDuplicatesResponse, PhotoTagsRequest, ThumbnailDto,
    TimelinePhotoListResponse,
};
use crate::node::Node;
use crate::photos::{
    PhotoDuplicateMatch, PhotoDuplicateMatchType, PhotoDuplicateQuery, PhotoDuplicateResult,
    PhotoTag, PhotoTagsUpdate, PhotosTimelineItem,
};
use crate::revision::BlockTargets;

/// Photos returned per timeline page (C# `PhotosNodeOperations.TimelinePageSize`).
const TIMELINE_PAGE_SIZE: usize = 500;

/// The remote photos with one name: unfinished uploads, which match on the
/// name alone, and the others with their content hash.
type NameCandidates = (Vec<PhotoDuplicateMatch>, Vec<(PhotoDuplicateMatch, String)>);

impl ProtonDriveClient {
    /// Fetch a single photo/photos-volume node, routed to the photos endpoint.
    /// C# `ProtonPhotosClient.GetNodeAsync` (`EnumerateNodesAsync forPhotos`).
    pub(crate) async fn get_photos_node(&self, uid: &NodeUid) -> Result<Option<Node>> {
        let response = self
            .get_link_details_ctx(&uid.volume_id, std::slice::from_ref(&uid.link_id), true)
            .await?;
        let Some(details) = response.links.into_iter().next() else {
            return Ok(None);
        };
        let parent_key = self
            .resolve_parent_key_ctx(&uid.volume_id, &details.link, true)
            .await?;
        let node = self
            .build_node_ctx(
                &uid.volume_id,
                &details,
                &parent_key,
                true,
                NodeDetail::Full,
            )
            .await?;
        Ok(Some(node))
    }

    /// Fetch decrypted metadata for many photo nodes (photos routing).
    /// C# `ProtonPhotosClient.EnumerateNodesAsync`. Undecryptable nodes are
    /// logged and skipped, matching the main-volume enumeration behavior.
    pub(crate) async fn enumerate_photos_nodes(&self, uids: &[NodeUid]) -> Result<Vec<Node>> {
        let mut nodes = Vec::new();
        for (volume_id, link_ids) in group_by_volume(uids) {
            for chunk in link_ids.chunks(MAX_BATCH_COUNT) {
                let details = self.get_link_details_ctx(&volume_id, chunk, true).await?;
                for detail in &details.links {
                    let parent_key = match self
                        .resolve_parent_key_ctx(&volume_id, &detail.link, true)
                        .await
                    {
                        Ok(key) => key,
                        Err(e) => {
                            tracing::warn!(link_id = %detail.link.id, error = %e, "skipping photo: parent key unavailable");
                            continue;
                        }
                    };
                    match self
                        .build_node_ctx(&volume_id, detail, &parent_key, true, NodeDetail::Full)
                        .await
                    {
                        Ok(node) => nodes.push(node),
                        Err(e) => {
                            tracing::warn!(link_id = %detail.link.id, error = %e, "skipping undecryptable photo");
                        }
                    }
                }
            }
        }
        Ok(nodes)
    }

    /// Page the photos timeline newest-first.
    ///
    /// Mirrors C# `PhotosNodeOperations.EnumeratePhotosTimelineAsync`:
    /// `GET volumes/{vid}/photos`, 500 per page, anchored on the last link id of
    /// a full page. Returns an empty list when no photos volume exists.
    pub(crate) async fn enumerate_photos_timeline(&self) -> Result<Vec<PhotosTimelineItem>> {
        if !self.ensure_photos().await? {
            return Ok(Vec::new());
        }
        let volume_id = self
            .cache
            .lock()
            .await
            .photos_root
            .as_ref()
            .expect("ensure_photos populated the photos root")
            .volume_id
            .clone();

        let mut items = Vec::new();
        let mut anchor: Option<LinkId> = None;
        loop {
            let mut path = format!("volumes/{volume_id}/photos");
            if let Some(anchor_id) = &anchor {
                path.push_str(&format!("?PreviousPageLastLinkID={anchor_id}"));
            }
            let page: TimelinePhotoListResponse = self.http.get(&path).await?;
            let count = page.photos.len();

            for photo in &page.photos {
                items.push(PhotosTimelineItem {
                    uid: NodeUid::new(volume_id.clone(), photo.id.clone()),
                    capture_time: photo.capture_time,
                    active_revision_id: photo.revision_id.clone(),
                    tags: photo.tags.as_ref().map(|tags| {
                        tags.iter()
                            .copied()
                            .filter_map(PhotoTag::from_raw)
                            .collect()
                    }),
                });
            }

            if count == TIMELINE_PAGE_SIZE {
                anchor = page.photos.last().map(|p| p.id.clone());
            } else {
                break;
            }
            if anchor.is_none() {
                break;
            }
        }
        Ok(items)
    }

    /// Find active photos whose encrypted name and plaintext content both match.
    pub(crate) async fn find_photo_duplicates(
        &self,
        name: &str,
        contents: &[u8],
    ) -> Result<Vec<NodeUid>> {
        if !self.ensure_photos().await? {
            return Err(ProtonError::invalid_operation(
                "account has no photos volume",
            ));
        }
        let photos_root = self
            .cache
            .lock()
            .await
            .photos_root
            .clone()
            .expect("ensure_photos populated the photos root");
        let root_key = self.folder_node_key(&photos_root).await?;
        let hash_key = self
            .parent_hash_key_ctx(&photos_root, &root_key, true)
            .await?;
        let name_hash = hex::encode(hmac_sha256(&hash_key, name.as_bytes()));

        let path = format!("volumes/{}/photos/duplicates", photos_root.volume_id);
        let response: FindPhotoDuplicatesResponse = self
            .http
            .post_query(
                &path,
                &FindPhotoDuplicatesRequest {
                    name_hashes: vec![name_hash.clone()],
                },
            )
            .await?;

        let sha1_hex = hex::encode(Sha1::digest(contents));
        let content_hash = hex::encode(hmac_sha256(&hash_key, sha1_hex.as_bytes()));
        Ok(response
            .duplicate_hashes
            .iter()
            .filter_map(|duplicate| {
                let (link_id, found_name_hash) = duplicate.active_name_hash()?;
                let found_content_hash = duplicate.known_content_hash()?;
                (found_name_hash == name_hash
                    && found_content_hash.eq_ignore_ascii_case(&content_hash))
                .then(|| NodeUid::new(photos_root.volume_id.clone(), link_id.clone()))
            })
            .collect())
    }

    /// Batch form of [`find_photo_duplicates`](Self::find_photo_duplicates):
    /// one `POST volumes/{vid}/photos/duplicates` per [`DUPLICATE_BATCH`] input
    /// pairs instead of one per photo.
    ///
    /// Each input is `(name, sha1_hex)` — the *plaintext* SHA-1 of the photo's
    /// contents, lowercase hex, which the caller usually already computed while
    /// reading the file. The result is one match list per input, in input order.
    ///
    /// Not an upstream port: the TS/C# SDKs only expose the one-photo call, but
    /// the endpoint already takes a `NameHashes` array, and a Google Takeout
    /// import asks this question tens of thousands of times.
    pub(crate) async fn find_photo_duplicates_many(
        &self,
        items: &[(String, String)],
    ) -> Result<Vec<Vec<NodeUid>>> {
        /// Name hashes per duplicates request.
        const DUPLICATE_BATCH: usize = 150;

        let mut out = vec![Vec::new(); items.len()];
        if items.is_empty() {
            return Ok(out);
        }
        if !self.ensure_photos().await? {
            return Err(ProtonError::invalid_operation(
                "account has no photos volume",
            ));
        }
        let photos_root = self
            .cache
            .lock()
            .await
            .photos_root
            .clone()
            .expect("ensure_photos populated the photos root");
        let root_key = self.folder_node_key(&photos_root).await?;
        let hash_key = self
            .parent_hash_key_ctx(&photos_root, &root_key, true)
            .await?;

        // Two inputs can share a name (the same photo under two Takeout album
        // folders), so a name hash maps to *every* input position that produced
        // it, and each position is matched on its own content hash.
        let mut positions: HashMap<String, Vec<usize>> = HashMap::new();
        let mut name_hashes: Vec<String> = Vec::new();
        let mut content_hashes: Vec<String> = Vec::with_capacity(items.len());
        for (index, (name, sha1_hex)) in items.iter().enumerate() {
            let name_hash = hex::encode(hmac_sha256(&hash_key, name.as_bytes()));
            positions
                .entry(name_hash.clone())
                .or_insert_with(|| {
                    name_hashes.push(name_hash.clone());
                    Vec::new()
                })
                .push(index);
            content_hashes.push(hex::encode(hmac_sha256(
                &hash_key,
                sha1_hex.to_ascii_lowercase().as_bytes(),
            )));
        }

        for chunk in name_hashes.chunks(DUPLICATE_BATCH) {
            let path = format!("volumes/{}/photos/duplicates", photos_root.volume_id);
            let response: FindPhotoDuplicatesResponse = self
                .http
                .post_query(
                    &path,
                    &FindPhotoDuplicatesRequest {
                        name_hashes: chunk.to_vec(),
                    },
                )
                .await?;

            for duplicate in &response.duplicate_hashes {
                // Drafts (an interrupted upload), trashed and deleted links
                // are not duplicates; neither is a candidate the server sent
                // without hashes.
                let (Some((link_id, found_name_hash)), Some(found_content_hash)) =
                    (duplicate.active_name_hash(), duplicate.known_content_hash())
                else {
                    continue;
                };
                // The server echoes the name hash it matched; find the inputs
                // that asked for it and keep the ones whose content agrees too.
                let Some(indices) = positions.get(&found_name_hash) else {
                    continue;
                };
                for &index in indices {
                    if found_content_hash.eq_ignore_ascii_case(&content_hashes[index]) {
                        out[index]
                            .push(NodeUid::new(photos_root.volume_id.clone(), link_id.clone()));
                    }
                }
            }
        }

        Ok(out)
    }

    /// See [`ProtonPhotosClient::find_duplicate_matches`](crate::ProtonPhotosClient::find_duplicate_matches).
    pub(crate) async fn find_photo_duplicate_matches<F, Fut>(
        &self,
        queries: &[PhotoDuplicateQuery],
        match_types: &[PhotoDuplicateMatchType],
        mut content_sha1: F,
    ) -> Result<Vec<PhotoDuplicateResult>>
    where
        F: FnMut(&str) -> Fut,
        Fut: std::future::Future<Output = Result<String>>,
    {
        /// Name hashes per duplicates request.
        const DUPLICATE_BATCH: usize = 150;

        if match_types.is_empty() {
            return Err(ProtonError::invalid_operation(
                "at least one duplicate match type is required",
            ));
        }
        if queries.is_empty() {
            return Ok(Vec::new());
        }
        if !self.ensure_photos().await? {
            return Err(ProtonError::invalid_operation(
                "account has no photos volume",
            ));
        }
        let photos_root = self
            .cache
            .lock()
            .await
            .photos_root
            .clone()
            .expect("ensure_photos populated the photos root");
        let root_key = self.folder_node_key(&photos_root).await?;
        let hash_key = self
            .parent_hash_key_ctx(&photos_root, &root_key, true)
            .await?;
        let volume_id = &photos_root.volume_id;

        // Queries that share a name share its name hash and its candidates.
        let mut positions: HashMap<String, Vec<usize>> = HashMap::new();
        let mut name_hashes: Vec<String> = Vec::new();
        for (index, query) in queries.iter().enumerate() {
            let name_hash = hex::encode(hmac_sha256(&hash_key, query.name.as_bytes()));
            positions
                .entry(name_hash.clone())
                .or_insert_with(|| {
                    name_hashes.push(name_hash.clone());
                    Vec::new()
                })
                .push(index);
        }

        let mut out: Vec<Option<Result<Vec<PhotoDuplicateMatch>>>> =
            (0..queries.len()).map(|_| None).collect();
        for chunk in name_hashes.chunks(DUPLICATE_BATCH) {
            let path = format!("volumes/{volume_id}/photos/duplicates");
            let response: FindPhotoDuplicatesResponse = self
                .http
                .post_query(
                    &path,
                    &FindPhotoDuplicatesRequest {
                        name_hashes: chunk.to_vec(),
                    },
                )
                .await?;

            // name hash -> the unfinished uploads and the candidates with a
            // content hash that carry it
            let mut found: HashMap<String, NameCandidates> = HashMap::new();
            for remote in &response.duplicate_hashes {
                let Some(name_hash) = remote.name_hash.as_deref().filter(|h| !h.is_empty()) else {
                    continue;
                };
                let Some(found_match) = duplicate_match(remote, volume_id) else {
                    tracing::warn!(
                        link_state = ?remote.link_state,
                        "skipped a remote photo with an unknown link state or no link id"
                    );
                    continue;
                };
                if !match_types.contains(&found_match.match_type()) {
                    continue;
                }
                let entry = found.entry(name_hash.to_ascii_lowercase()).or_default();
                if matches!(
                    found_match,
                    PhotoDuplicateMatch::Timeline {
                        is_unfinished_upload: true,
                        ..
                    }
                ) {
                    entry.0.push(found_match);
                } else if let Some(content_hash) = remote.known_content_hash() {
                    // Without a content hash a photo can never match on content.
                    entry
                        .1
                        .push((found_match, content_hash.to_ascii_lowercase()));
                }
            }

            for name_hash in chunk {
                let (drafts, candidates) = found.remove(name_hash).unwrap_or_default();
                for &index in &positions[name_hash] {
                    let query = &queries[index];
                    let mut matches = drafts.clone();
                    if !candidates.is_empty() {
                        // Only hash the content once a name is known to match.
                        let sha1_hex = match content_sha1(&query.query_id).await {
                            Ok(sha1_hex) => sha1_hex,
                            Err(e) => {
                                out[index] = Some(Err(e));
                                continue;
                            }
                        };
                        let content_hash = hex::encode(hmac_sha256(
                            &hash_key,
                            sha1_hex.to_ascii_lowercase().as_bytes(),
                        ));
                        matches.extend(
                            candidates
                                .iter()
                                .filter(|(_, hash)| *hash == content_hash)
                                .map(|(found_match, _)| found_match.clone()),
                        );
                    }
                    out[index] = Some(Ok(matches));
                }
            }
        }

        Ok(queries
            .iter()
            .zip(out)
            .map(|(query, matches)| PhotoDuplicateResult {
                query_id: query.query_id.clone(),
                matches: matches.unwrap_or_else(|| Ok(Vec::new())),
            })
            .collect())
    }

    /// Which of `names` any *active* photo on the volume already carries.
    ///
    /// The cheap half of [`find_photo_duplicates_many`](Self::find_photo_duplicates_many):
    /// it matches on the name hash alone, so it needs no content digest and
    /// therefore no reading of the candidate files. A `true` is "maybe a
    /// duplicate, hash it and ask again"; a `false` is conclusive.
    pub(crate) async fn photo_name_collisions(&self, names: &[String]) -> Result<Vec<bool>> {
        const DUPLICATE_BATCH: usize = 150;

        let mut out = vec![false; names.len()];
        if names.is_empty() {
            return Ok(out);
        }
        if !self.ensure_photos().await? {
            return Err(ProtonError::invalid_operation(
                "account has no photos volume",
            ));
        }
        let photos_root = self
            .cache
            .lock()
            .await
            .photos_root
            .clone()
            .expect("ensure_photos populated the photos root");
        let root_key = self.folder_node_key(&photos_root).await?;
        let hash_key = self
            .parent_hash_key_ctx(&photos_root, &root_key, true)
            .await?;

        let mut positions: HashMap<String, Vec<usize>> = HashMap::new();
        let mut name_hashes: Vec<String> = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let name_hash = hex::encode(hmac_sha256(&hash_key, name.as_bytes()));
            positions
                .entry(name_hash.clone())
                .or_insert_with(|| {
                    name_hashes.push(name_hash.clone());
                    Vec::new()
                })
                .push(index);
        }

        for chunk in name_hashes.chunks(DUPLICATE_BATCH) {
            let path = format!("volumes/{}/photos/duplicates", photos_root.volume_id);
            let response: FindPhotoDuplicatesResponse = self
                .http
                .post_query(
                    &path,
                    &FindPhotoDuplicatesRequest {
                        name_hashes: chunk.to_vec(),
                    },
                )
                .await?;
            for duplicate in &response.duplicate_hashes {
                let Some((_, found_name_hash)) = duplicate.active_name_hash() else {
                    continue;
                };
                if let Some(indices) = positions.get(&found_name_hash) {
                    for &index in indices {
                        out[index] = true;
                    }
                }
            }
        }

        Ok(out)
    }

    /// Apply tag additions/removals to photos.
    ///
    /// Mirrors C# `PhotoOperations.UpdatePhotosAsync`: one outcome per input
    /// update, in input order, so a photo that fails does not stop the others —
    /// the outer `Err` is reserved for what makes the whole call impossible.
    /// `Favorite` is special-cased exactly as upstream: it is *set* through
    /// `POST photos/volumes/{vid}/links/{lid}/favorite` and only for photos on
    /// our own photos volume, while every other tag (and every removal,
    /// `Favorite` included) goes through the tags endpoints.
    ///
    /// Favoriting a photo on someone else's volume needs the photo — and its
    /// related photos — re-encrypted for our timeline root and sent as the
    /// favorite request body (upstream `03b1cb7f`, `PhotoTransferPayloadBuilder`).
    /// That is not ported, so such an update fails with an explicit error rather
    /// than silently doing nothing.
    pub(crate) async fn update_photos(
        &self,
        updates: &[PhotoTagsUpdate],
    ) -> Result<Vec<(NodeUid, Result<()>)>> {
        let mut timer = self.telemetry.start("update_photos");
        timer.attr("photo_count", updates.len());
        if updates.is_empty() {
            timer.success();
            return Ok(Vec::new());
        }

        // Resolved once: the volume a bodyless favorite is valid on. `None` when
        // the account has no photos volume, which makes every favorite fail below.
        let own_photos_volume = if self.ensure_photos().await? {
            self.cache
                .lock()
                .await
                .photos_root
                .clone()
                .map(|root| root.volume_id)
        } else {
            None
        };

        let mut outcomes = Vec::with_capacity(updates.len());
        for update in updates {
            let outcome = self
                .apply_tag_update(update, own_photos_volume.as_ref())
                .await;
            outcomes.push((update.node_uid.clone(), outcome));
        }
        timer.success();
        Ok(outcomes)
    }

    /// [`update_photos`](Self::update_photos) as a stream: one outcome per
    /// photo, yielded as that photo's update finishes instead of after all of
    /// them (C# `PhotoOperations.UpdatePhotosAsync`'s
    /// `IAsyncEnumerable<PhotoUpdateResult>`). The single `Err` item is the
    /// photos-root resolution that makes the whole call impossible; it ends the
    /// stream.
    pub(crate) fn update_photos_streaming<'a>(
        &'a self,
        updates: &[PhotoTagsUpdate],
    ) -> impl futures::Stream<Item = Result<(NodeUid, Result<()>)>> + 'a {
        let updates: VecDeque<PhotoTagsUpdate> = updates.iter().cloned().collect();
        // `None` until the first item resolves the photos volume once, exactly
        // as the collecting variant does before its loop.
        let own_photos_volume: Option<Option<VolumeId>> = None;

        stream::unfold(
            (updates, own_photos_volume),
            move |(mut updates, own_photos_volume): (VecDeque<_>, Option<Option<VolumeId>>)| async move {
                let update = updates.pop_front()?;
                let own_photos_volume = match own_photos_volume {
                    Some(resolved) => resolved,
                    None => match self.ensure_photos().await {
                        Ok(true) => self
                            .cache
                            .lock()
                            .await
                            .photos_root
                            .clone()
                            .map(|root| root.volume_id),
                        Ok(false) => None,
                        Err(e) => return Some((Err(e), (VecDeque::new(), Some(None)))),
                    },
                };
                let outcome = self
                    .apply_tag_update(&update, own_photos_volume.as_ref())
                    .await;
                Some((
                    Ok((update.node_uid.clone(), outcome)),
                    (updates, Some(own_photos_volume)),
                ))
            },
        )
    }

    /// One photo's tag update (C# `PhotoOperations.ApplyTagUpdateAsync`).
    async fn apply_tag_update(
        &self,
        update: &PhotoTagsUpdate,
        own_photos_volume: Option<&VolumeId>,
    ) -> Result<()> {
        let volume_id = &update.node_uid.volume_id;
        let link_id = &update.node_uid.link_id;

        if update.tags_to_add.contains(&PhotoTag::Favorite) {
            match own_photos_volume {
                Some(own) if own == volume_id => {
                    let path = format!("photos/volumes/{volume_id}/links/{link_id}/favorite");
                    // An empty object, not `()`: serde renders the unit type as
                    // `null`, which the API rejects.
                    let _: proton_sdk::api::ApiResponse =
                        self.http.post(&path, &serde_json::json!({})).await?;
                }
                _ => {
                    return Err(ProtonError::invalid_operation(
                        "favoriting a photo that is not on this account's photos volume is not supported yet",
                    ));
                }
            }
        }

        // `Favorite` has its own endpoint and is never sent as a plain tag.
        let tags_to_add: Vec<i32> = update
            .tags_to_add
            .iter()
            .filter(|&&tag| tag != PhotoTag::Favorite)
            .map(|&tag| tag as i32)
            .collect();
        if !tags_to_add.is_empty() {
            let path = format!("photos/volumes/{volume_id}/links/{link_id}/tags");
            let _: proton_sdk::api::ApiResponse = self
                .http
                .post(&path, &PhotoTagsRequest { tags: tags_to_add })
                .await?;
        }

        if !update.tags_to_remove.is_empty() {
            let tags_to_remove: Vec<i32> = update
                .tags_to_remove
                .iter()
                .map(|&tag| tag as i32)
                .collect();
            let path = format!("photos/volumes/{volume_id}/links/{link_id}/tags");
            let _: proton_sdk::api::ApiResponse = self
                .http
                .delete_with_body(
                    &path,
                    &PhotoTagsRequest {
                        tags: tags_to_remove,
                    },
                )
                .await?;
        }

        Ok(())
    }

    /// Download and decrypt a photo's active revision into `output` (photos
    /// routing). C# `PhotosFileDownloader`: the node is resolved via the photos
    /// endpoint; blocks are fetched from their absolute storage URLs exactly as
    /// for main-volume files.
    pub(crate) async fn download_photo_to<W: std::io::Write>(
        &self,
        uid: &NodeUid,
        output: &mut W,
    ) -> Result<()> {
        let details = self
            .get_link_details_ctx(&uid.volume_id, std::slice::from_ref(&uid.link_id), true)
            .await?;
        let detail = details
            .links
            .into_iter()
            .next()
            .ok_or_else(|| ProtonError::invalid_operation(format!("photo {uid} not found")))?;
        let link = detail.link;
        let file = detail
            .file
            .or(detail.photo.map(|photo| photo.file))
            .ok_or_else(|| ProtonError::invalid_operation(format!("node {uid} is not a file")))?;

        let content_key_packet_b64 = file.content_key_packet.ok_or_else(|| {
            ProtonError::invalid_operation("photo is missing its content key packet")
        })?;
        let content_key_packet = BASE64.decode(content_key_packet_b64.trim()).map_err(|e| {
            ProtonError::invalid_operation(format!("decode content key packet: {e}"))
        })?;
        let revision_id = file
            .active_revision
            .map(|r| r.id)
            .ok_or_else(|| ProtonError::invalid_operation("photo has no active revision"))?;

        let parent_key = self
            .resolve_parent_key_ctx(&uid.volume_id, &link, true)
            .await?;
        let node_key = decrypt_link_blocking(&parent_key, &link).await?.node_key;
        let content_key = node_key.decrypt_content_key(&content_key_packet)?;

        let (revision, blocks) = self
            .fetch_revision_blocks(&uid.volume_id, &uid.link_id, &revision_id)
            .await?;

        let mut manifest = Vec::new();
        let mut thumbnails: Vec<&ThumbnailDto> = revision.thumbnails.iter().collect();
        thumbnails.sort_by_key(|t| t.thumbnail_type);
        for thumb in thumbnails {
            if let Some(hash_b64) = &thumb.hash_digest {
                let digest = BASE64.decode(hash_b64.trim()).map_err(|e| {
                    ProtonError::invalid_operation(format!("decode thumbnail digest: {e}"))
                })?;
                manifest.extend_from_slice(&digest);
            }
        }

        let block_count = blocks.len();
        let targets = Arc::new(BlockTargets::new(
            self.revision_transport(),
            uid.clone(),
            revision_id.clone(),
            blocks,
            block_count,
        ));
        self.write_content_blocks(targets, block_count, &content_key, &mut manifest, output)
            .await?;

        verify_manifest(&self.account, &revision, &node_key, &manifest).await;
        Ok(())
    }
}

/// What one photo the duplicates endpoint names is (C# `PhotoOperations.ToMatch`):
/// a draft is an unfinished upload, an active link a timeline photo, and a
/// trashed link or one with no state a removed photo. `None` for a state this
/// SDK does not know, or a draft or active photo without a link id.
fn duplicate_match(
    remote: &crate::dtos::FoundPhotoDuplicateDto,
    volume_id: &VolumeId,
) -> Option<PhotoDuplicateMatch> {
    let uid = remote
        .link_id
        .as_ref()
        .map(|link_id| NodeUid::new(volume_id.clone(), link_id.clone()));
    match remote.link_state {
        Some(0) => Some(PhotoDuplicateMatch::Timeline {
            uid: uid?,
            is_unfinished_upload: true,
            client_uid: remote.client_uid.clone(),
        }),
        Some(1) => Some(PhotoDuplicateMatch::Timeline {
            uid: uid?,
            is_unfinished_upload: false,
            client_uid: None,
        }),
        Some(2) | None => Some(PhotoDuplicateMatch::Removed { uid }),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::duplicate_match;
    use proton_sdk::ids::{LinkId, NodeUid, VolumeId};

    #[test]
    fn duplicate_candidates_are_told_apart_by_link_state() {
        use crate::photos::PhotoDuplicateMatch;
        let volume = VolumeId::new("vol");
        let remote = |state: Option<i32>, link: Option<&str>| {
            serde_json::from_value::<crate::dtos::FoundPhotoDuplicateDto>(serde_json::json!({
                "Hash": "aa",
                "ContentHash": "bb",
                "LinkState": state,
                "ClientUID": "client-1",
                "LinkID": link,
            }))
            .unwrap()
        };
        let uid = NodeUid::new(volume.clone(), LinkId::new("l"));
        assert_eq!(
            duplicate_match(&remote(Some(0), Some("l")), &volume),
            Some(PhotoDuplicateMatch::Timeline {
                uid: uid.clone(),
                is_unfinished_upload: true,
                client_uid: Some("client-1".into()),
            })
        );
        assert_eq!(
            duplicate_match(&remote(Some(1), Some("l")), &volume),
            Some(PhotoDuplicateMatch::Timeline {
                uid: uid.clone(),
                is_unfinished_upload: false,
                client_uid: None,
            })
        );
        assert_eq!(
            duplicate_match(&remote(Some(2), Some("l")), &volume),
            Some(PhotoDuplicateMatch::Removed { uid: Some(uid) })
        );
        assert_eq!(
            duplicate_match(&remote(None, None), &volume),
            Some(PhotoDuplicateMatch::Removed { uid: None }),
            "a deleted photo has no link"
        );
        assert_eq!(duplicate_match(&remote(Some(1), None), &volume), None);
        assert_eq!(duplicate_match(&remote(Some(7), Some("l")), &volume), None);
    }
}
