//! Fetching thumbnails, one by one and in batches.

use std::collections::{HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures::stream;
use futures::stream::{StreamExt, TryStreamExt};
use proton_sdk::crypto::ContentKey;
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{LinkId, NodeUid, VolumeId};

use super::{
    MAX_BATCH_COUNT, MAX_CONCURRENT_DETAIL_FETCHES, MAX_CONCURRENT_NODE_BUILDS, ProtonDriveClient,
    ThumbnailTargets,
};
use crate::crypto::decrypt_link_blocking;
use crate::dtos::{
    LinkDetailsDto, RevisionThumbnailListRequest, RevisionThumbnailListResponse,
    ThumbnailBlockListRequest, ThumbnailBlockListResponse, ThumbnailDto,
};
use crate::node::{FileThumbnail, ThumbnailType};

/// Thumbnail block ids resolved per `POST volumes/{vid}/thumbnails` request
/// (C# `FileOperations.MaxThumbnailIdsPerRequest`).
pub(crate) const MAX_THUMBNAIL_IDS_PER_REQUEST: usize = 30;

/// Thumbnails one batch of [`ProtonDriveClient::enumerate_thumbnails`]
/// downloads at once.
const THUMBNAIL_DOWNLOAD_CONCURRENCY: usize = 8;

/// The block id of each thumbnail a revision lists, by type.
fn listed_thumbnails(thumbnails: &[ThumbnailDto]) -> Vec<(i32, String)> {
    thumbnails
        .iter()
        .filter_map(|t| Some((t.thumbnail_type, t.id.clone()?)))
        .collect()
}

impl ProtonDriveClient {
    /// Download and decrypt a file's thumbnail of the given type, if it has one.
    ///
    /// Mirrors C# `FileOperations.EnumerateThumbnailsAsync` (single-file): pick
    /// the active revision's thumbnail header of `thumbnail_type`, resolve its
    /// block to a download URL (`POST volumes/{vid}/thumbnails`), fetch the
    /// ciphertext from block storage and decrypt it with the content key — the
    /// same session key and block format as content blocks. Returns `Ok(None)`
    /// when the file has no thumbnail of that type.
    pub async fn download_thumbnail(
        &self,
        uid: &NodeUid,
        thumbnail_type: ThumbnailType,
    ) -> Result<Option<Vec<u8>>> {
        self.download_thumbnail_ctx(uid, thumbnail_type, false)
            .await
    }

    /// As [`download_thumbnail`](Self::download_thumbnail), but routes node and
    /// ancestor lookups to the photos endpoint when `for_photos`.
    pub(crate) async fn download_thumbnail_ctx(
        &self,
        uid: &NodeUid,
        thumbnail_type: ThumbnailType,
        for_photos: bool,
    ) -> Result<Option<Vec<u8>>> {
        let cached = self.cache.lock().await.thumbnail_targets.get(uid).cloned();
        if let Some(targets) = cached {
            match self.fetch_thumbnail(uid, &targets, thumbnail_type).await {
                Ok(found) => return Ok(found),
                // The file may have a new revision since: look it up again.
                Err(_) => {
                    self.cache.lock().await.thumbnail_targets.pop(uid);
                }
            }
        }
        let targets = self.thumbnail_targets(uid, for_photos).await?;
        let found = self.fetch_thumbnail(uid, &targets, thumbnail_type).await;
        if found.is_ok() {
            self.cache
                .lock()
                .await
                .thumbnail_targets
                .put(uid.clone(), targets);
        }
        found
    }

    /// Download and decrypt one thumbnail of a file whose lookup is done.
    async fn fetch_thumbnail(
        &self,
        uid: &NodeUid,
        targets: &ThumbnailTargets,
        thumbnail_type: ThumbnailType,
    ) -> Result<Option<Vec<u8>>> {
        let wanted = thumbnail_type.as_i32();
        let Some(thumbnail_id) = targets
            .ids
            .iter()
            .find(|(kind, _)| *kind == wanted)
            .map(|(_, id)| id.clone())
        else {
            return Ok(None);
        };
        let content_key = &targets.content_key;

        let response: ThumbnailBlockListResponse = self
            .http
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
            .find(|b| b.thumbnail_id == thumbnail_id)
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
            .http
            .get_storage_blob(&block.bare_url, &block.token)
            .await?;
        let plaintext = content_key.decrypt_thumbnail(&ciphertext)?;
        Ok(Some(plaintext))
    }

    /// Batch-download the thumbnails of `uids` of the given `thumbnail_type`.
    ///
    /// Mirrors C# `FileOperations.EnumerateThumbnailsAsync` since upstream
    /// `38d36aa2`: files are grouped by volume, and for each batch of up to
    /// `MAX_BATCH_COUNT` one link-details request gives every file's content
    /// key and active revision, then one `POST volumes/{vid}/revisions/thumbnails`
    /// resolves those revisions' thumbnails to download URLs. The thumbnails
    /// are then fetched `THUMBNAIL_DOWNLOAD_CONCURRENCY` at a time. Per-file
    /// failures (node missing, not a file, no thumbnail of the requested type,
    /// download/decrypt error) are reported in the returned [`FileThumbnail`]
    /// rather than aborting the batch. Returned order is not guaranteed to
    /// match the input order, and a uid listed twice is reported once.
    pub async fn enumerate_thumbnails(
        &self,
        uids: &[NodeUid],
        thumbnail_type: ThumbnailType,
    ) -> Result<Vec<FileThumbnail>> {
        self.enumerate_thumbnails_ctx(uids, thumbnail_type, false)
            .await
    }

    /// As [`enumerate_thumbnails`](Self::enumerate_thumbnails), but routes
    /// lookups to the photos endpoint when `for_photos`.
    pub(crate) async fn enumerate_thumbnails_ctx(
        &self,
        uids: &[NodeUid],
        thumbnail_type: ThumbnailType,
        for_photos: bool,
    ) -> Result<Vec<FileThumbnail>> {
        let mut results = Vec::new();
        self.enumerate_thumbnails_with_ctx(uids, thumbnail_type, for_photos, |thumbnail| {
            results.push(thumbnail);
        })
        .await;
        Ok(results)
    }

    /// As [`enumerate_thumbnails`](Self::enumerate_thumbnails), but hands each
    /// thumbnail to `each` as it arrives, so the first ones can be shown while
    /// the others are on their way. `each` gets every file once and must not
    /// block.
    ///
    /// Beyond upstream.
    pub async fn enumerate_thumbnails_with(
        &self,
        uids: &[NodeUid],
        thumbnail_type: ThumbnailType,
        each: impl FnMut(FileThumbnail) + Send,
    ) {
        self.enumerate_thumbnails_with_ctx(uids, thumbnail_type, false, each)
            .await;
    }

    /// As [`enumerate_thumbnails_with`](Self::enumerate_thumbnails_with), but
    /// routes lookups to the photos endpoint when `for_photos`.
    pub(crate) async fn enumerate_thumbnails_with_ctx(
        &self,
        uids: &[NodeUid],
        thumbnail_type: ThumbnailType,
        for_photos: bool,
        mut each: impl FnMut(FileThumbnail) + Send,
    ) {
        // Group link ids by volume, preserving first-seen volume order.
        let mut volume_order: Vec<VolumeId> = Vec::new();
        let mut by_volume: HashMap<VolumeId, Vec<LinkId>> = HashMap::new();
        let mut seen: HashSet<&NodeUid> = HashSet::with_capacity(uids.len());
        for uid in uids.iter().filter(|uid| seen.insert(*uid)) {
            by_volume
                .entry(uid.volume_id.clone())
                .or_insert_with(|| {
                    volume_order.push(uid.volume_id.clone());
                    Vec::new()
                })
                .push(uid.link_id.clone());
        }

        for volume_id in volume_order {
            let link_ids = by_volume.remove(&volume_id).unwrap_or_default();
            for chunk in link_ids.chunks(MAX_BATCH_COUNT) {
                self.enumerate_thumbnail_batch(
                    &volume_id,
                    chunk,
                    thumbnail_type,
                    for_photos,
                    &mut each,
                )
                .await;
            }
        }
    }

    /// Without `revisions/thumbnails`, which a self-hosted server may not know:
    /// each file with requests of its own.
    async fn thumbnails_one_by_one(
        &self,
        files: Vec<NodeUid>,
        thumbnail_type: ThumbnailType,
        for_photos: bool,
        each: &mut (impl FnMut(FileThumbnail) + Send),
    ) {
        let mut found = stream::iter(files)
            .map(|uid| async move {
                let found = self.download_thumbnail_ctx(&uid, thumbnail_type, for_photos);
                match found.await {
                    Ok(Some(bytes)) => FileThumbnail::ok(uid, bytes),
                    Ok(None) => FileThumbnail::missing(uid),
                    Err(e) => FileThumbnail::err(uid, e),
                }
            })
            .buffer_unordered(THUMBNAIL_DOWNLOAD_CONCURRENCY);
        while let Some(thumbnail) = found.next().await {
            each(thumbnail);
        }
    }

    /// One batch of [`enumerate_thumbnails_ctx`](Self::enumerate_thumbnails_ctx):
    /// up to `MAX_BATCH_COUNT` files on one volume, every outcome handed to
    /// `each`.
    async fn enumerate_thumbnail_batch(
        &self,
        volume_id: &VolumeId,
        link_ids: &[LinkId],
        thumbnail_type: ThumbnailType,
        for_photos: bool,
        each: &mut (impl FnMut(FileThumbnail) + Send),
    ) {
        let uid_of = |link_id: &LinkId| NodeUid::new(volume_id.clone(), link_id.clone());
        let failed =
            |uid, what: &str| FileThumbnail::err(uid, ProtonError::invalid_operation(what));

        let details = match self
            .get_link_details_ctx(volume_id, link_ids, for_photos)
            .await
        {
            Ok(details) => details,
            Err(e) => {
                let what = format!("read file details: {e}");
                for uid in link_ids.iter().map(uid_of) {
                    each(failed(uid, &what));
                }
                return;
            }
        };

        // revision id -> (file uid, content key)
        let mut targets: HashMap<String, (NodeUid, ContentKey)> = HashMap::new();
        let mut listed: HashSet<LinkId> = HashSet::with_capacity(link_ids.len());
        self.load_parent_keys(volume_id, &details.links, for_photos)
            .await;
        // Each file's key takes an unlock, so they are spread over the cores.
        // Files in one folder share its key: the first load serves them all.
        let mut unlocking = Vec::with_capacity(details.links.len());
        for detail in details.links {
            let uid = uid_of(&detail.link.id);
            listed.insert(detail.link.id.clone());
            unlocking.push(async move {
                let key = self.file_content_key(&uid, detail, for_photos).await;
                (uid, key)
            });
        }
        let mut unlocked = stream::iter(unlocking).buffer_unordered(MAX_CONCURRENT_NODE_BUILDS);
        while let Some((uid, key)) = unlocked.next().await {
            match key {
                Ok((revision_id, content_key, thumbnails)) => {
                    // A viewer asks for the larger picture next.
                    let ids = listed_thumbnails(&thumbnails);
                    if !ids.is_empty() {
                        let content_key = content_key.clone();
                        let known = ThumbnailTargets { content_key, ids };
                        let mut cache = self.cache.lock().await;
                        cache.thumbnail_targets.put(uid.clone(), known);
                    }
                    targets.insert(revision_id, (uid, content_key));
                }
                Err(e) => each(FileThumbnail::err(uid, e)),
            }
        }
        for link_id in link_ids.iter().filter(|id| !listed.contains(*id)) {
            let uid = uid_of(link_id);
            let error = ProtonError::invalid_operation(format!("file {uid} not found"));
            each(FileThumbnail::err(uid, error));
        }
        if targets.is_empty() {
            return;
        }

        let request = RevisionThumbnailListRequest {
            revision_ids: targets.keys().cloned().collect(),
            thumbnail_type: thumbnail_type.as_i32(),
        };
        let path = format!("volumes/{volume_id}/revisions/thumbnails");
        let response: RevisionThumbnailListResponse =
            match self.http.post_query(&path, &request).await {
                Ok(response) => response,
                Err(ProtonError::Api(e)) if e.http_status == 404 => {
                    let files = targets.into_values().map(|(uid, _)| uid);
                    self.thumbnails_one_by_one(files.collect(), thumbnail_type, for_photos, each)
                        .await;
                    return;
                }
                Err(e) => {
                    let what = format!("resolve thumbnail blocks: {e}");
                    for (uid, _) in targets.into_values() {
                        each(failed(uid, &what));
                    }
                    return;
                }
            };

        for error in response.errors {
            if let Some((uid, _)) = targets.remove(&error.revision_id) {
                let error = ProtonError::invalid_operation(error.error);
                each(FileThumbnail::err(uid, error));
            }
        }
        let downloads: Vec<_> = response
            .blocks
            .into_iter()
            .filter_map(|block| {
                let (uid, content_key) = targets.remove(&block.revision_id)?;
                Some((uid, content_key, block))
            })
            .collect();
        let http = &self.http;
        let mut fetched = stream::iter(downloads)
            .map(|(uid, content_key, block)| async move {
                let downloaded = match http.get_storage_blob(&block.bare_url, &block.token).await {
                    Ok(ciphertext) => content_key
                        .decrypt_thumbnail(&ciphertext)
                        .map_err(ProtonError::from),
                    Err(e) => Err(e),
                };
                match downloaded {
                    Ok(bytes) => FileThumbnail::ok(uid, bytes),
                    Err(e) => FileThumbnail::err(uid, e),
                }
            })
            .buffer_unordered(THUMBNAIL_DOWNLOAD_CONCURRENCY);
        while let Some(thumbnail) = fetched.next().await {
            each(thumbnail);
        }

        // A revision the server neither resolved nor refused has no thumbnail
        // of this type.
        for (uid, _) in targets.into_values() {
            each(FileThumbnail::missing(uid));
        }
    }

    /// Look up a file's content key and the thumbnail ids of its active
    /// revision. The link details usually carry the ids; only when they
    /// don't is the revision itself read.
    pub(super) async fn thumbnail_targets(
        &self,
        uid: &NodeUid,
        for_photos: bool,
    ) -> Result<ThumbnailTargets> {
        let details = self
            .get_link_details_ctx(
                &uid.volume_id,
                std::slice::from_ref(&uid.link_id),
                for_photos,
            )
            .await?;
        let detail = details
            .links
            .into_iter()
            .next()
            .ok_or_else(|| ProtonError::invalid_operation(format!("file {uid} not found")))?;
        let (revision_id, content_key, revision_thumbnails) =
            self.file_content_key(uid, detail, for_photos).await?;

        let mut ids = listed_thumbnails(&revision_thumbnails);
        if ids.is_empty() {
            // The revision's thumbnail headers carry the block ids.
            let revision = self
                .revision_transport()
                .block_page(&uid.volume_id, &uid.link_id, &revision_id, 0)
                .await?;
            ids = listed_thumbnails(&revision.thumbnails);
        }
        Ok(ThumbnailTargets { content_key, ids })
    }

    /// A file's active revision id, its content key and the thumbnails its
    /// listing names, from its link details. The content key decrypts the
    /// thumbnail blocks (same session key and block format as content blocks).
    async fn file_content_key(
        &self,
        uid: &NodeUid,
        detail: LinkDetailsDto,
        for_photos: bool,
    ) -> Result<(String, ContentKey, Vec<ThumbnailDto>)> {
        let link = detail.link;
        let file = detail
            .file
            .or(detail.photo.map(|photo| photo.file))
            .ok_or_else(|| ProtonError::invalid_operation(format!("node {uid} is not a file")))?;

        let content_key_packet_b64 = file.content_key_packet.ok_or_else(|| {
            ProtonError::invalid_operation("file is missing its content key packet")
        })?;
        let content_key_packet = BASE64.decode(content_key_packet_b64.trim()).map_err(|e| {
            ProtonError::invalid_operation(format!("decode content key packet: {e}"))
        })?;
        let (revision_id, revision_thumbnails) = file
            .active_revision
            .map(|r| (r.id, r.thumbnails))
            .ok_or_else(|| ProtonError::invalid_operation("file has no active revision"))?;

        let parent_key = self
            .resolve_parent_key_ctx(&uid.volume_id, &link, for_photos)
            .await?;
        let node_key = decrypt_link_blocking(&parent_key, &link).await?.node_key;
        let content_key = node_key.decrypt_content_key(&content_key_packet)?;
        Ok((revision_id, content_key, revision_thumbnails))
    }

    /// Which of `uids` have no thumbnail at all on their active revision,
    /// without downloading or decrypting anything. Link details are read in
    /// batches; a file whose listing names no thumbnail is confirmed by
    /// reading its revision, since listings may leave them out. Folders and
    /// files without an active revision are not reported.
    pub(crate) async fn missing_thumbnails_ctx(
        &self,
        uids: &[NodeUid],
        for_photos: bool,
    ) -> Result<Vec<NodeUid>> {
        let mut by_volume: Vec<(VolumeId, Vec<LinkId>)> = Vec::new();
        for uid in uids {
            match by_volume
                .iter_mut()
                .find(|(volume, _)| *volume == uid.volume_id)
            {
                Some((_, links)) => links.push(uid.link_id.clone()),
                None => by_volume.push((uid.volume_id.clone(), vec![uid.link_id.clone()])),
            }
        }
        let mut unlisted: Vec<(NodeUid, String)> = Vec::new();
        for (volume_id, link_ids) in &by_volume {
            for chunk in link_ids.chunks(MAX_BATCH_COUNT) {
                let details = self
                    .get_link_details_ctx(volume_id, chunk, for_photos)
                    .await?;
                for detail in details.links {
                    let uid = NodeUid::new(volume_id.clone(), detail.link.id.clone());
                    let Some(revision) = detail
                        .file
                        .or(detail.photo.map(|photo| photo.file))
                        .and_then(|file| file.active_revision)
                    else {
                        continue;
                    };
                    if !revision.thumbnails.iter().any(|t| t.id.is_some()) {
                        unlisted.push((uid, revision.id));
                    }
                }
            }
        }
        let checked: Vec<Option<NodeUid>> = stream::iter(unlisted)
            .map(|(uid, revision_id)| async move {
                let revision = self
                    .revision_transport()
                    .block_page(&uid.volume_id, &uid.link_id, &revision_id, 0)
                    .await?;
                Ok::<_, ProtonError>(revision.thumbnails.is_empty().then_some(uid))
            })
            .buffer_unordered(MAX_CONCURRENT_DETAIL_FETCHES)
            .try_collect()
            .await?;
        Ok(checked.into_iter().flatten().collect())
    }
}
