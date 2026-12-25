//! Adding photos to albums and saving them to the timeline.

use std::collections::{HashMap, HashSet, VecDeque};

use proton_sdk::crypto::PrivateKey;
use proton_sdk::error::{ProtonApiError, ProtonError, Result};
use proton_sdk::ids::{LinkId, NodeUid, VolumeId};
use proton_sdk::telemetry::TelemetryExt;

use super::moves::anonymous_passphrase_signature;
use super::nodes::reencrypt_name;
use super::{MAX_BATCH_COUNT, ProtonDriveClient, hmac_sha256};
use crate::dtos::{
    AddPhotoToAlbumEntry, AddPhotosToAlbumRequest, CopyLinkResponse, CopyPhotoContent,
    CopyPhotoRelatedItem, CopyPhotoRequest, FavoritePhotoData, FavoritePhotoLink,
    FavoritePhotoRequest, FavoriteRelatedPhoto, TransferPhotoLinkItem, TransferPhotosRequest,
    TransferPhotosResponse,
};
use crate::node::NodeKind;
use crate::photos::{PhotoTag, PhotoTagsUpdate};

/// Where same-volume photos go in, which decides the endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PhotoTransferKind {
    /// The timeline root: the photos are *moved* in through
    /// `transfer-multiple`.
    Timeline,
    /// An album: the photos are *added* through `add-multiple` and stay where
    /// they are.
    Album,
}

/// The node photos are brought into — the timeline root or an album — and the
/// keys they are re-encrypted for on their way (C#
/// `PhotoOperations.PhotoTransferTarget`).
pub(super) struct PhotoTransferTarget {
    pub(super) uid: NodeUid,
    pub(super) kind: PhotoTransferKind,
    pub(super) key: PrivateKey,
    pub(super) hash_key: Vec<u8>,
    /// The photos share membership address: what signs the re-encrypted names.
    pub(super) email: String,
    pub(super) signing_key: PrivateKey,
}

/// What a run of favorites shares; see `prepare_favorites`.
pub(super) struct Favorites {
    /// The timeline root.
    target: PhotoTransferTarget,
    /// The photos of the run that are in it.
    in_timeline: HashSet<LinkId>,
}

/// One photo re-encrypted for a target node, plus its related photos (C#
/// `TransferEncryptedPhotoPayload`). Feeds the album `add-multiple` entries, the
/// timeline transfer/copy requests and the favorite request, which all want the same ciphertext
/// and hashes in slightly different wire shapes.
#[derive(Debug, Clone)]
struct PhotoTargetPayload {
    uid: NodeUid,
    /// Where the photo lives now — the timeline path rejects a photo already
    /// parented to the target.
    parent_uid: Option<NodeUid>,
    /// The photo's name hash under its *current* parent's hash key, straight
    /// from the link. Only the transfer endpoint needs it.
    original_name_hash: Option<String>,
    name_hash: String,
    name: String,
    name_signature_email: String,
    passphrase: String,
    /// Only for an anonymously signed photo, whose passphrase we then sign.
    passphrase_signature: Option<String>,
    content_hash: String,
    /// Live-photo video and burst siblings, re-encrypted the same way. The
    /// server refuses a photo whose group is incomplete.
    related: Vec<PhotoTargetPayload>,
}

impl ProtonDriveClient {
    /// Re-encrypt one photo's name, passphrase and hashes for a target node —
    /// an album or the timeline root (C# `PhotosCrypto.EncryptPhotoForTarget`
    /// via `PhotoTransferPayloadBuilder`, TS `preparePhotoPayload`).
    ///
    /// The passphrase is *rewrapped*, not re-encrypted from plaintext: only its
    /// key packet changes recipient, so the locked node key still unlocks and
    /// the original `NodePassphraseSignature` stays valid. Only a photo whose
    /// key author is anonymous gets a signature of ours, as in both upstreams.
    /// The name keeps its session key too, so members of a share on the photo
    /// can still read it.
    async fn photo_target_payload(
        &self,
        uid: &NodeUid,
        target_key: &PrivateKey,
        target_hash_key: &[u8],
        email: &str,
        signing_key: &PrivateKey,
    ) -> Result<PhotoTargetPayload> {
        let node = self
            .get_photos_node(uid)
            .await?
            .ok_or_else(|| ProtonError::invalid_operation(format!("photo {uid} not found")))?;
        let NodeKind::File { content_sha1, .. } = &node.kind else {
            return Err(ProtonError::invalid_operation(format!(
                "{uid} is not a photo file"
            )));
        };
        let sha1 = content_sha1.clone().ok_or_else(|| {
            ProtonError::invalid_operation(format!(
                "photo {uid} has no content digest; it cannot be re-encrypted for another node"
            ))
        })?;

        let details = self
            .get_link_details_ctx(&uid.volume_id, std::slice::from_ref(&uid.link_id), true)
            .await?;
        let link = &details
            .links
            .first()
            .ok_or_else(|| ProtonError::invalid_operation(format!("photo {uid} not found")))?
            .link;

        let parent_key = self
            .resolve_parent_key_ctx(&uid.volume_id, link, true)
            .await?;
        let passphrase = parent_key.rewrap_message_to(&link.passphrase, target_key)?;
        let passphrase_signature = anonymous_passphrase_signature(link, &parent_key, signing_key)?;

        Ok(PhotoTargetPayload {
            uid: uid.clone(),
            parent_uid: link
                .parent_id
                .clone()
                .map(|parent_id| NodeUid::new(uid.volume_id.clone(), parent_id)),
            original_name_hash: link.name_hash.clone(),
            name_hash: hex::encode(hmac_sha256(target_hash_key, node.name.as_bytes())),
            name: reencrypt_name(
                &parent_key,
                &link.name,
                target_key,
                signing_key,
                node.name.as_bytes(),
            )?,
            name_signature_email: email.to_string(),
            passphrase,
            passphrase_signature,
            content_hash: hex::encode(hmac_sha256(
                target_hash_key,
                sha1.to_ascii_lowercase().as_bytes(),
            )),
            related: Vec::new(),
        })
    }

    /// Copy photos into this account's own timeline, keeping them even after
    /// the originals stop being shared. One outcome per input photo.
    ///
    /// Mirrors C# `PhotoOperations.SavePhotosToTimelineAsync` (itself the JS
    /// `saveToTimeline`): a photo already on our photos volume is *moved* into
    /// the timeline root via `PUT photos/volumes/{vid}/links/transfer-multiple`,
    /// batched so no request carries more than ten links; a photo on another
    /// volume — one from a shared-with-me album — is *copied* through
    /// `POST volumes/{vid}/links/{lid}/copy`, one request each. Both re-encrypt
    /// the photo's name and passphrase for the timeline root, related photos
    /// included.
    ///
    /// When the server answers that the photo's group is incomplete it names
    /// the related photos it wants; that photo is re-queued **once** with them
    /// and only its second answer becomes an outcome. A photo already parented
    /// to the timeline root fails its own outcome, as upstream reports it.
    /// Outcome order therefore follows completion, not input.
    pub(crate) async fn save_photos_to_timeline(
        &self,
        photo_uids: &[NodeUid],
    ) -> Result<Vec<(NodeUid, Result<()>)>> {
        let mut timer = self.telemetry.start("save_photos_to_timeline");
        timer.attr("photo_count", photo_uids.len());
        if photo_uids.is_empty() {
            timer.success();
            return Ok(Vec::new());
        }

        // The timeline root is the target for every photo, so a missing photos
        // volume fails the whole call rather than each photo in turn.
        if !self.ensure_photos().await? {
            return Err(ProtonError::invalid_operation(
                "this account has no photos volume to save photos to",
            ));
        }
        let target = self.timeline_target().await?;

        let outcomes = self.transfer_photos(&target, photo_uids).await?;
        timer.success();
        Ok(outcomes)
    }

    /// The timeline root as a transfer target. The photos volume has to be
    /// resolved already.
    async fn timeline_target(&self) -> Result<PhotoTransferTarget> {
        let uid = self
            .cache
            .lock()
            .await
            .photos_root
            .clone()
            .ok_or_else(|| ProtonError::invalid_operation("account has no photos volume"))?;
        let key = self.folder_node_key(&uid).await?;
        let hash_key = self.parent_hash_key_ctx(&uid, &key, true).await?;
        let (_address_id, email, signing_key) = self.photos_membership_address().await?;
        Ok(PhotoTransferTarget {
            uid,
            kind: PhotoTransferKind::Timeline,
            key,
            hash_key,
            email,
            signing_key,
        })
    }

    /// What favoriting `updates` takes, or `None` when none of them favorites
    /// anything (C# `EnumerateNodeUidsWithFavoritePayloadsAsync`). A favorite
    /// lives in our timeline, so an account without a photos volume gets one.
    pub(super) async fn prepare_favorites(
        &self,
        updates: &[PhotoTagsUpdate],
    ) -> Result<Option<Favorites>> {
        let uids: Vec<NodeUid> = updates
            .iter()
            .filter(|update| update.tags_to_add.contains(&PhotoTag::Favorite))
            .map(|update| update.node_uid.clone())
            .collect();
        if uids.is_empty() {
            return Ok(None);
        }
        self.ensure_or_create_photos().await?;
        let target = self.timeline_target().await?;

        // Only the parent tells a timeline photo from one that is just in an
        // album, and only our own volume holds our timeline.
        let link_ids: Vec<LinkId> = uids
            .into_iter()
            .filter(|uid| uid.volume_id == target.uid.volume_id)
            .map(|uid| uid.link_id)
            .collect();
        let mut in_timeline = HashSet::new();
        for chunk in link_ids.chunks(MAX_BATCH_COUNT) {
            let details = self
                .get_link_details_ctx(&target.uid.volume_id, chunk, true)
                .await?;
            in_timeline.extend(
                details
                    .links
                    .into_iter()
                    .filter(|details| details.link.parent_id.as_ref() == Some(&target.uid.link_id))
                    .map(|details| details.link.id),
            );
        }
        Ok(Some(Favorites {
            target,
            in_timeline,
        }))
    }

    /// Mark one photo a favorite. A photo in our timeline root only needs the
    /// request; any other, on someone else's volume or only in an album of
    /// ours, is sent along re-encrypted for that root, related photos included.
    pub(super) async fn favorite_photo(&self, uid: &NodeUid, favorites: &Favorites) -> Result<()> {
        let NodeUid { volume_id, link_id } = uid;
        let path = format!("photos/volumes/{volume_id}/links/{link_id}/favorite");
        let target = &favorites.target;
        let _: proton_sdk::api::ApiResponse =
            if *volume_id == target.uid.volume_id && favorites.in_timeline.contains(link_id) {
                // An empty object, not `()`: serde renders the unit type as
                // `null`, which the API rejects.
                self.http.post(&path, &serde_json::json!({})).await?
            } else {
                let payload = self.transfer_photo_payload(uid, &[], target).await?;
                self.http.post(&path, &favorite_request(payload)).await?
            };
        Ok(())
    }

    /// Bring photos into `target`, the timeline root or an album, with one
    /// outcome per photo in completion order (C#
    /// `PhotoOperations.TransferPhotosToTargetAsync`).
    ///
    /// Photos on the target's volume go in batches through the target's own
    /// endpoint (see [`PhotoTransferKind`]); photos on another volume are
    /// copied one at a time. A photo whose group the server reports
    /// incomplete is re-queued once with the related photos it named, and only
    /// its second answer becomes an outcome.
    pub(super) async fn transfer_photos(
        &self,
        target: &PhotoTransferTarget,
        photo_uids: &[NodeUid],
    ) -> Result<Vec<(NodeUid, Result<()>)>> {
        /// Photos whose payloads are built before a round of requests goes out
        /// (C# `PhotoTransferLoadBatchSize`).
        const LOAD_BATCH: usize = 20;
        /// Links — main photos plus related ones — per same-volume request
        /// (C# `MaxLinksPerTransferBatch`).
        const MAX_LINKS_PER_TRANSFER: usize = 10;

        let mut outcomes: Vec<(NodeUid, Result<()>)> = Vec::with_capacity(photo_uids.len());
        // Each entry is a photo plus the related photos the server asked for on
        // a previous attempt; `retried` is what keeps that a single retry.
        let mut queue: VecDeque<(NodeUid, Vec<NodeUid>)> = photo_uids
            .iter()
            .cloned()
            .map(|uid| (uid, Vec::new()))
            .collect();
        let mut retried: HashSet<NodeUid> = HashSet::new();

        while !queue.is_empty() {
            let mut same_volume: Vec<PhotoTargetPayload> = Vec::new();
            let mut cross_volume: Vec<PhotoTargetPayload> = Vec::new();
            for _ in 0..LOAD_BATCH {
                let Some((uid, extra_related)) = queue.pop_front() else {
                    break;
                };
                match self
                    .transfer_photo_payload(&uid, &extra_related, target)
                    .await
                {
                    Ok(payload) if payload.uid.volume_id == target.uid.volume_id => {
                        same_volume.push(payload)
                    }
                    Ok(payload) => cross_volume.push(payload),
                    Err(error) => outcomes.push((uid, Err(error))),
                }
            }

            // A photo and its related photos must not be split across requests,
            // so the batch closes before the one that would overflow it.
            let mut batch: Vec<PhotoTargetPayload> = Vec::new();
            let mut links = 0usize;
            for payload in same_volume {
                let count = 1 + payload.related.len();
                if !batch.is_empty() && links + count > MAX_LINKS_PER_TRANSFER {
                    self.transfer_photo_batch(
                        target,
                        &batch,
                        &mut queue,
                        &mut retried,
                        &mut outcomes,
                    )
                    .await?;
                    batch.clear();
                    links = 0;
                }
                links += count;
                batch.push(payload);
            }
            if !batch.is_empty() {
                self.transfer_photo_batch(target, &batch, &mut queue, &mut retried, &mut outcomes)
                    .await?;
            }

            for payload in cross_volume {
                self.copy_photo_to_target(
                    target,
                    &payload,
                    &mut queue,
                    &mut retried,
                    &mut outcomes,
                )
                .await;
            }
        }
        Ok(outcomes)
    }

    /// One photo's transfer payload: the photo itself plus its related photos,
    /// re-encrypted for `target` (C#
    /// `PhotoTransferPayloadBuilder.BuildPayloadsAsync`).
    ///
    /// `extra_related` are the ones the server demanded on a previous attempt,
    /// merged with what the photo itself declares. A related photo that cannot
    /// be built is skipped rather than failing its main photo, as upstream does.
    async fn transfer_photo_payload(
        &self,
        uid: &NodeUid,
        extra_related: &[NodeUid],
        target: &PhotoTransferTarget,
    ) -> Result<PhotoTargetPayload> {
        let mut payload = self
            .photo_target_payload(
                uid,
                &target.key,
                &target.hash_key,
                &target.email,
                &target.signing_key,
            )
            .await?;
        // Album membership is not parentage, so only the timeline can tell here;
        // the album endpoint reports a photo already in it per link.
        if payload.parent_uid.as_ref() == Some(&target.uid) {
            return Err(ProtonError::invalid_operation(format!(
                "photo {uid} is already in the timeline"
            )));
        }

        let node = self
            .get_photos_node(uid)
            .await?
            .ok_or_else(|| ProtonError::invalid_operation(format!("photo {uid} not found")))?;
        let mut related: Vec<NodeUid> = node
            .photo
            .as_ref()
            .map(|photo| photo.related_photo_uids.clone())
            .unwrap_or_default();
        for extra in extra_related {
            if !related.contains(extra) {
                related.push(extra.clone());
            }
        }

        for related_uid in related {
            if let Ok(related_payload) = self
                .photo_target_payload(
                    &related_uid,
                    &target.key,
                    &target.hash_key,
                    &target.email,
                    &target.signing_key,
                )
                .await
            {
                payload.related.push(related_payload);
            }
        }
        Ok(payload)
    }

    /// Post one same-volume batch — `transfer-multiple` into the timeline,
    /// `add-multiple` into an album — and record an outcome for each of its main
    /// photos (C# `TransferSameVolumeBatchAsync` / `AddToAlbumSameVolumeBatchAsync`
    /// + `RecordTransferOutcomes`).
    async fn transfer_photo_batch(
        &self,
        target: &PhotoTransferTarget,
        payloads: &[PhotoTargetPayload],
        queue: &mut VecDeque<(NodeUid, Vec<NodeUid>)>,
        retried: &mut HashSet<NodeUid>,
        outcomes: &mut Vec<(NodeUid, Result<()>)>,
    ) -> Result<()> {
        let response: TransferPhotosResponse = match target.kind {
            PhotoTransferKind::Timeline => {
                let mut links: Vec<TransferPhotoLinkItem> = Vec::new();
                let mut sent: Vec<&PhotoTargetPayload> = Vec::new();
                for payload in payloads {
                    // The endpoint matches each link on the hash it currently has,
                    // so a photo whose link carries none cannot be moved.
                    let items: Option<Vec<TransferPhotoLinkItem>> = std::iter::once(payload)
                        .chain(payload.related.iter())
                        .map(transfer_link_item)
                        .collect();
                    match items {
                        Some(items) => {
                            links.extend(items);
                            sent.push(payload);
                        }
                        None => outcomes.push((
                            payload.uid.clone(),
                            Err(ProtonError::invalid_operation(format!(
                                "photo {} has no name hash on its current parent; it cannot be moved",
                                payload.uid
                            ))),
                        )),
                    }
                }
                if links.is_empty() {
                    return Ok(());
                }
                let path = format!(
                    "photos/volumes/{}/links/transfer-multiple",
                    target.uid.volume_id
                );
                let response = self
                    .http
                    .put(
                        &path,
                        &TransferPhotosRequest {
                            parent_link_id: target.uid.link_id.clone(),
                            links,
                            name_signature_email: target.email.clone(),
                            signature_email: None,
                        },
                    )
                    .await?;
                return self
                    .record_transfer_outcomes(target, response, sent, queue, retried, outcomes);
            }
            PhotoTransferKind::Album => {
                let album_data: Vec<AddPhotoToAlbumEntry> = payloads
                    .iter()
                    .flat_map(|payload| std::iter::once(payload).chain(payload.related.iter()))
                    .map(album_entry)
                    .collect();
                let path = format!(
                    "photos/volumes/{}/albums/{}/add-multiple",
                    target.uid.volume_id, target.uid.link_id
                );
                self.http
                    .post(&path, &AddPhotosToAlbumRequest { album_data })
                    .await?
            }
        };
        self.record_transfer_outcomes(
            target,
            response,
            payloads.iter().collect(),
            queue,
            retried,
            outcomes,
        )
    }

    /// Map one same-volume batch's per-link answers onto the main photos `sent`.
    fn record_transfer_outcomes(
        &self,
        target: &PhotoTransferTarget,
        response: TransferPhotosResponse,
        sent: Vec<&PhotoTargetPayload>,
        queue: &mut VecDeque<(NodeUid, Vec<NodeUid>)>,
        retried: &mut HashSet<NodeUid>,
        outcomes: &mut Vec<(NodeUid, Result<()>)>,
    ) -> Result<()> {
        /// `ResponseCode::Success` as it arrives inside a per-link sub-response.
        const SUCCESS_CODE: i32 = 1000;

        // Only the links the server reports on failed; a main photo without an
        // entry succeeded, and a related photo's own failure is not reported
        // (the incomplete-group case is keyed on the main link), exactly as C#
        // and JS map it.
        let mut failures: HashMap<String, (Vec<NodeUid>, ProtonError)> = HashMap::new();
        for outcome in response.responses {
            let body = &outcome.response;
            if body.code == SUCCESS_CODE && body.error.is_none() {
                continue;
            }
            let missing: Vec<NodeUid> = body
                .details
                .as_ref()
                .map(|details| details.missing.as_slice())
                .unwrap_or_default()
                .iter()
                .map(|link_id| NodeUid::new(target.uid.volume_id.clone(), link_id.clone()))
                .collect();
            let error = if missing.is_empty() {
                ProtonError::invalid_operation(
                    body.error
                        .clone()
                        .unwrap_or_else(|| format!("transfer failed with code {}", body.code)),
                )
            } else {
                missing_related_photos_error(&missing)
            };
            failures.insert(outcome.link_id.to_string(), (missing, error));
        }

        for payload in sent {
            let failure = failures.remove(&payload.uid.link_id.to_string());
            record_transfer_outcome(payload.uid.clone(), failure, queue, retried, outcomes);
        }
        Ok(())
    }

    /// Copy one photo that lives on another volume into `target`, the timeline
    /// root or an album (C# `CopyCrossVolumePhotoAsync`, JS `copyPhoto`).
    async fn copy_photo_to_target(
        &self,
        target: &PhotoTransferTarget,
        payload: &PhotoTargetPayload,
        queue: &mut VecDeque<(NodeUid, Vec<NodeUid>)>,
        retried: &mut HashSet<NodeUid>,
        outcomes: &mut Vec<(NodeUid, Result<()>)>,
    ) {
        let path = format!(
            "volumes/{}/links/{}/copy",
            payload.uid.volume_id, payload.uid.link_id
        );
        let request = CopyPhotoRequest {
            target_volume_id: target.uid.volume_id.clone(),
            target_parent_link_id: target.uid.link_id.clone(),
            name_hash: payload.name_hash.clone(),
            name: payload.name.clone(),
            name_signature_email: payload.name_signature_email.clone(),
            passphrase: payload.passphrase.clone(),
            passphrase_signature: payload.passphrase_signature.clone(),
            signature_email: signature_email(payload),
            photos: CopyPhotoContent {
                content_hash: payload.content_hash.clone(),
                related_photos: payload
                    .related
                    .iter()
                    .map(|related| CopyPhotoRelatedItem {
                        link_id: related.uid.link_id.clone(),
                        name_hash: related.name_hash.clone(),
                        name: related.name.clone(),
                        passphrase: related.passphrase.clone(),
                        content_hash: related.content_hash.clone(),
                    })
                    .collect(),
            },
        };

        let failure = match self.http.post::<_, CopyLinkResponse>(&path, &request).await {
            Ok(_) => None,
            // The incomplete-group answer arrives as an ordinary API error whose
            // `Details.Missing` names the related photos on the *source* volume.
            Err(ProtonError::Api(error)) => {
                let missing = missing_related_links(&error, &payload.uid.volume_id);
                let error = if missing.is_empty() {
                    ProtonError::Api(error)
                } else {
                    missing_related_photos_error(&missing)
                };
                Some((missing, error))
            }
            Err(error) => Some((Vec::new(), error)),
        };
        record_transfer_outcome(payload.uid.clone(), failure, queue, retried, outcomes);
    }
}

/// One `add-multiple` entry. It never carries a passphrase signature, not even
/// for an anonymously signed photo: the endpoint rejects the field (C#
/// `ToAlbumPhotoLinkItem`).
fn album_entry(payload: &PhotoTargetPayload) -> AddPhotoToAlbumEntry {
    AddPhotoToAlbumEntry {
        link_id: payload.uid.link_id.clone(),
        name_hash: payload.name_hash.clone(),
        name: payload.name.clone(),
        name_signature_email: payload.name_signature_email.clone(),
        passphrase: payload.passphrase.clone(),
        content_hash: payload.content_hash.clone(),
    }
}

/// Who signed the passphrase, for a photo we had to sign: the API wants the
/// address only together with the signature.
fn signature_email(payload: &PhotoTargetPayload) -> Option<String> {
    payload
        .passphrase_signature
        .as_ref()
        .map(|_| payload.name_signature_email.clone())
}

/// The body that favorites a photo from outside the timeline root (C#
/// `ToFavoritePhotoData`).
fn favorite_request(mut payload: PhotoTargetPayload) -> FavoritePhotoRequest {
    let related_photos = std::mem::take(&mut payload.related)
        .into_iter()
        .map(|related| FavoriteRelatedPhoto {
            link_id: related.uid.link_id.clone(),
            link: favorite_link(related),
        })
        .collect();
    FavoritePhotoRequest {
        photo_data: FavoritePhotoData {
            link: favorite_link(payload),
            related_photos,
        },
    }
}

fn favorite_link(payload: PhotoTargetPayload) -> FavoritePhotoLink {
    FavoritePhotoLink {
        signature_email: signature_email(&payload),
        name_hash: payload.name_hash,
        name: payload.name,
        name_signature_email: payload.name_signature_email,
        passphrase: payload.passphrase,
        content_hash: payload.content_hash,
        passphrase_signature: payload.passphrase_signature,
    }
}

/// One `transfer-multiple` link item, or `None` when the photo's link carries
/// no name hash for the parent it is leaving — the endpoint needs it to match.
/// It never carries a passphrase signature, as in both upstreams.
fn transfer_link_item(payload: &PhotoTargetPayload) -> Option<TransferPhotoLinkItem> {
    Some(TransferPhotoLinkItem {
        link_id: payload.uid.link_id.clone(),
        name_hash: payload.name_hash.clone(),
        original_name_hash: payload.original_name_hash.clone()?,
        name: payload.name.clone(),
        passphrase: payload.passphrase.clone(),
        content_hash: payload.content_hash.clone(),
        passphrase_signature: None,
    })
}

/// The photos an album delete was refused for, from the error envelope's
/// `Details.ChildLinkIDs` (C# `DeleteAlbumFailureDetails`), on the album's
/// volume.
pub(super) fn photos_only_in_album(error: &ProtonApiError, volume_id: &VolumeId) -> Vec<NodeUid> {
    error
        .details
        .as_ref()
        .and_then(|details| details.get("ChildLinkIDs"))
        .and_then(|links| links.as_array())
        .map(|links| {
            links
                .iter()
                .filter_map(|link_id| link_id.as_str())
                .map(|link_id| NodeUid::new(volume_id.clone(), LinkId::from(link_id.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// The related photos an error envelope's `Details.Missing` names, on the volume
/// the failing photo lives on (C# `MissingRelatedPhotosException`).
fn missing_related_links(error: &ProtonApiError, volume_id: &VolumeId) -> Vec<NodeUid> {
    error
        .details
        .as_ref()
        .and_then(|details| details.get("Missing"))
        .and_then(|missing| missing.as_array())
        .map(|missing| {
            missing
                .iter()
                .filter_map(|link_id| link_id.as_str())
                .map(|link_id| NodeUid::new(volume_id.clone(), LinkId::from(link_id.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn missing_related_photos_error(missing: &[NodeUid]) -> ProtonError {
    let missing: Vec<String> = missing.iter().map(|uid| uid.to_string()).collect();
    ProtonError::invalid_operation(format!(
        "server wants related photos sent with it: {}",
        missing.join(", ")
    ))
}

/// Turn one photo's answer into an outcome, or re-queue it once when the server
/// asked for its related photos (C# `PhotoOperations.RecordOutcome`). `failure`
/// carries the related photos the server named, when it named any.
fn record_transfer_outcome(
    uid: NodeUid,
    failure: Option<(Vec<NodeUid>, ProtonError)>,
    queue: &mut VecDeque<(NodeUid, Vec<NodeUid>)>,
    retried: &mut HashSet<NodeUid>,
    outcomes: &mut Vec<(NodeUid, Result<()>)>,
) {
    match failure {
        None => outcomes.push((uid, Ok(()))),
        // `insert` is false once this photo has already been re-queued, which is
        // what stops a server that keeps asking from looping forever.
        Some((missing, _error)) if !missing.is_empty() && retried.insert(uid.clone()) => {
            queue.push_back((uid, missing));
        }
        Some((_, error)) => outcomes.push((uid, Err(error))),
    }
}

#[cfg(test)]
mod tests {
    use super::{missing_related_links, photos_only_in_album, record_transfer_outcome};
    use proton_sdk::api::ResponseCode;
    use proton_sdk::error::{ProtonApiError, ProtonError};
    use proton_sdk::ids::{LinkId, NodeUid, VolumeId};

    #[test]
    fn a_photo_the_server_wants_related_photos_for_is_requeued_once() {
        let uid = NodeUid::new(VolumeId::new("vol"), LinkId::new("photo"));
        let related = NodeUid::new(VolumeId::new("vol"), LinkId::new("related"));
        let mut queue = std::collections::VecDeque::new();
        let mut retried = std::collections::HashSet::new();
        let mut outcomes = Vec::new();

        let failure = || {
            Some((
                vec![related.clone()],
                ProtonError::invalid_operation("missing"),
            ))
        };

        // First answer: re-queued with the related photo, no outcome yet.
        record_transfer_outcome(
            uid.clone(),
            failure(),
            &mut queue,
            &mut retried,
            &mut outcomes,
        );
        assert_eq!(
            queue.pop_front(),
            Some((uid.clone(), vec![related.clone()]))
        );
        assert!(outcomes.is_empty());

        // Second: the retry is spent, so it becomes a failed outcome instead of
        // going round again.
        record_transfer_outcome(
            uid.clone(),
            failure(),
            &mut queue,
            &mut retried,
            &mut outcomes,
        );
        assert!(queue.is_empty());
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].1.is_err());
    }

    #[test]
    fn a_photo_that_succeeds_records_one_successful_outcome() {
        let uid = NodeUid::new(VolumeId::new("vol"), LinkId::new("photo"));
        let mut queue = std::collections::VecDeque::new();
        let mut retried = std::collections::HashSet::new();
        let mut outcomes = Vec::new();

        record_transfer_outcome(uid.clone(), None, &mut queue, &mut retried, &mut outcomes);

        assert!(queue.is_empty());
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].1.is_ok());
    }

    #[test]
    fn photos_only_in_album_reads_the_error_details() {
        let volume_id = VolumeId::new("vol");
        let error = ProtonApiError {
            code: ResponseCode::from_raw(200_302),
            http_status: 422,
            message: "Album contains photos not in timeline".into(),
            details: Some(serde_json::json!({ "ChildLinkIDs": ["a", "b"] })),
        };
        assert_eq!(error.code, ResponseCode::AlbumContainsPhotosNotInTimeline);
        assert_eq!(
            photos_only_in_album(&error, &volume_id),
            vec![
                NodeUid::new(volume_id.clone(), LinkId::new("a")),
                NodeUid::new(volume_id.clone(), LinkId::new("b")),
            ]
        );
    }

    #[test]
    fn missing_related_links_reads_the_error_details() {
        let volume_id = VolumeId::new("vol");
        let error = ProtonApiError {
            code: ResponseCode::InvalidRequirements,
            http_status: 422,
            message: "missing related photos".into(),
            details: Some(serde_json::json!({ "Missing": ["a", "b"] })),
        };

        assert_eq!(
            missing_related_links(&error, &volume_id),
            vec![
                NodeUid::new(volume_id.clone(), LinkId::new("a")),
                NodeUid::new(volume_id.clone(), LinkId::new("b")),
            ]
        );

        // An error that names nothing is an ordinary failure, not a retry.
        let plain = ProtonApiError {
            details: None,
            ..error
        };
        assert!(missing_related_links(&plain, &volume_id).is_empty());
    }
}
