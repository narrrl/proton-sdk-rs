//! Photo albums.

use std::collections::HashMap;

use proton_sdk::api::ResponseCode;
use proton_sdk::crypto::{generate_node_hash_key, generate_node_key};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{LinkId, NodeUid};
use proton_sdk::telemetry::TelemetryExt;

use super::nodes::validate_node_name;
use super::photo_transfers::{PhotoTransferKind, PhotoTransferTarget, photos_only_in_album};
use super::{ProtonDriveClient, hmac_sha256};
use crate::dtos::{
    AlbumCreationLink, AlbumCreationRequest, AlbumCreationResponse, AlbumItemListResponse,
    AlbumListResponse, AlbumUpdateLink, AlbumUpdateRequest, RemovePhotosFromAlbumRequest,
    SharedAlbumsResponse,
};
use crate::photos::AlbumItem;

impl ProtonDriveClient {
    /// Create an album named `name` on the account's photos volume.
    ///
    /// Ported from the TypeScript SDK (`AlbumsManager.createAlbum` +
    /// `AlbumsCryptoService.createAlbum`); C# exposes no album write API. An
    /// album is a folder node parented to the photos root, so the crypto is the
    /// folder create: a generated node key locked to a fresh passphrase that is
    /// encrypted to the photos root key and signed by the photos share's
    /// membership address, plus the album's own child-name hash key.
    pub(crate) async fn create_album(&self, name: &str) -> Result<NodeUid> {
        let mut timer = self.telemetry.start("create_album");
        validate_node_name(name)?;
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
        let root_hash_key = self
            .parent_hash_key_ctx(&photos_root, &root_key, true)
            .await?;
        let (_address_id, email, signing_key) = self.photos_membership_address().await?;

        let node = generate_node_key()?;
        let node_hash_key = generate_node_hash_key(&node.key)?;

        let request = AlbumCreationRequest {
            locked: false,
            link: AlbumCreationLink {
                name: root_key.encrypt_and_sign(&signing_key, name.as_bytes(), true, false)?,
                name_hash: hex::encode(hmac_sha256(&root_hash_key, name.as_bytes())),
                key: node.locked_armored,
                passphrase: root_key.encrypt(&node.passphrase)?,
                passphrase_signature: signing_key.sign_detached(&node.passphrase)?,
                signature_email: email,
                node_hash_key,
                extended_attributes: None,
            },
        };

        let path = format!("photos/volumes/{}/albums", photos_root.volume_id);
        let created: AlbumCreationResponse = self.http.post(&path, &request).await?;

        timer.success();
        Ok(NodeUid::new(
            photos_root.volume_id,
            created.album.link.link_id,
        ))
    }

    /// Add photos to `album_uid`, returning one outcome per input photo in
    /// input order. The photos stay where they are, timeline included.
    ///
    /// Mirrors C# `PhotoOperations.AddPhotosToAlbumAsync` (itself the TS
    /// `AddToAlbumProcess`). A photo on the album's volume is added through
    /// `POST photos/volumes/{vid}/albums/{lid}/add-multiple`; one on another
    /// volume — from an album shared with us — is copied into the album
    /// through `POST volumes/{vid}/links/{lid}/copy`. Each photo's name and node
    /// passphrase are re-encrypted to the album key and its name/content hashes
    /// recomputed under the album's hash key; the photo itself is not
    /// re-uploaded. A main photo's related photos (live-photo video, burst
    /// siblings) travel with it, and when the server names related photos it
    /// still wants, the photo is sent once more with them, as in
    /// [`save_photos_to_timeline`](Self::save_photos_to_timeline). A photo
    /// already in the album fails its own outcome.
    pub(crate) async fn add_photos_to_album(
        &self,
        album_uid: &NodeUid,
        photo_uids: &[NodeUid],
    ) -> Result<Vec<(NodeUid, Result<()>)>> {
        let mut timer = self.telemetry.start("add_photos_to_album");
        timer.attr("photo_count", photo_uids.len());
        if photo_uids.is_empty() {
            timer.success();
            return Ok(Vec::new());
        }

        let key = self.folder_node_key(album_uid).await?;
        let hash_key = self.parent_hash_key_ctx(album_uid, &key, true).await?;
        let (_address_id, email, signing_key) = self.photos_membership_address().await?;
        let target = PhotoTransferTarget {
            uid: album_uid.clone(),
            kind: PhotoTransferKind::Album,
            key,
            hash_key,
            email,
            signing_key,
        };
        let mut outcomes = self.transfer_photos(&target, photo_uids).await?;

        // The transfer reports in completion order; this call has always
        // answered in input order.
        let position: HashMap<&NodeUid, usize> = photo_uids
            .iter()
            .enumerate()
            .rev()
            .map(|(index, uid)| (uid, index))
            .collect();
        outcomes.sort_by_key(|(uid, _)| position.get(uid).copied().unwrap_or(usize::MAX));
        timer.success();
        Ok(outcomes)
    }

    /// Rename the album `album_uid` to `name`.
    ///
    /// Ported from the TypeScript SDK (`AlbumsManager.updateAlbum` +
    /// `AlbumsCryptoService.renameAlbum`). An album's name is encrypted to the
    /// photos root like any child name, so this is a rename sent to the album
    /// endpoint: the new name encrypted and signed by the photos share's
    /// membership address, its hash under the root's hash key, and the current
    /// hash as `OriginalHash`. The cover photo is left alone.
    pub(crate) async fn rename_album(&self, album_uid: &NodeUid, name: &str) -> Result<()> {
        let mut timer = self.telemetry.start("rename_album");
        validate_node_name(name)?;
        let details = self
            .get_link_details_ctx(
                &album_uid.volume_id,
                std::slice::from_ref(&album_uid.link_id),
                true,
            )
            .await?;
        let link = details
            .links
            .into_iter()
            .next()
            .ok_or_else(|| ProtonError::invalid_operation(format!("album {album_uid} not found")))?
            .link;
        let parent_id = link
            .parent_id
            .clone()
            .ok_or_else(|| ProtonError::invalid_operation("an album has a parent"))?;
        let parent_uid = NodeUid::new(album_uid.volume_id.clone(), parent_id);

        let parent_key = self.folder_node_key(&parent_uid).await?;
        let parent_hash_key = self
            .parent_hash_key_ctx(&parent_uid, &parent_key, true)
            .await?;
        let (_address_id, email, signing_key) = self.photos_membership_address().await?;
        let original_hash = self
            .original_name_hash(album_uid, &link, &parent_key, &parent_hash_key)
            .await?;

        let request = AlbumUpdateRequest {
            cover_link_id: None,
            link: Some(AlbumUpdateLink {
                name: parent_key.encrypt_and_sign(&signing_key, name.as_bytes(), true, false)?,
                name_hash: hex::encode(hmac_sha256(&parent_hash_key, name.as_bytes())),
                original_hash,
                name_signature_email: email,
            }),
        };
        let path = format!(
            "photos/volumes/{}/albums/{}",
            album_uid.volume_id, album_uid.link_id
        );
        let _: proton_sdk::api::ApiResponse = self.http.put(&path, &request).await?;
        timer.success();
        Ok(())
    }

    /// Set the cover photo of the album `album_uid`.
    ///
    /// Mirrors the cover half of C# `PhotoOperations.UpdateAlbumAsync`
    /// (`PUT photos/volumes/{vid}/albums/{lid}` with only `CoverLinkID`). The
    /// cover must be on the album's volume; upstream refuses anything else
    /// before sending.
    pub(crate) async fn set_album_cover(
        &self,
        album_uid: &NodeUid,
        cover_uid: &NodeUid,
    ) -> Result<()> {
        let mut timer = self.telemetry.start("set_album_cover");
        if cover_uid.volume_id != album_uid.volume_id {
            return Err(ProtonError::invalid_operation(
                "the cover photo must be on the same volume as the album",
            ));
        }
        let request = AlbumUpdateRequest {
            cover_link_id: Some(cover_uid.link_id.clone()),
            link: None,
        };
        let path = format!(
            "photos/volumes/{}/albums/{}",
            album_uid.volume_id, album_uid.link_id
        );
        let _: proton_sdk::api::ApiResponse = self.http.put(&path, &request).await?;
        timer.success();
        Ok(())
    }

    /// Delete the album `album_uid`.
    ///
    /// Ported from the TypeScript SDK (`PhotosAPIService.deleteAlbum`). With
    /// `delete_photos` false the photos stay in the timeline, and the server
    /// refuses with [`ResponseCode::AlbumContainsPhotosNotInTimeline`] when the
    /// album holds photos that exist only in it, such as ones saved from a
    /// shared album; with it true those are deleted together with the album.
    pub(crate) async fn delete_album(
        &self,
        album_uid: &NodeUid,
        delete_photos: bool,
    ) -> Result<()> {
        let mut timer = self.telemetry.start("delete_album");
        let path = format!(
            "photos/volumes/{}/albums/{}?DeleteAlbumPhotos={}",
            album_uid.volume_id,
            album_uid.link_id,
            u8::from(delete_photos)
        );
        let _: proton_sdk::api::ApiResponse = self.http.delete(&path).await?;
        timer.success();
        Ok(())
    }

    /// Delete the album `album_uid`, first saving to the timeline the photos
    /// that exist only in it, so no photo is lost.
    ///
    /// Mirrors C# `PhotoOperations.DeleteAlbumAsync` with `saveToTimeline`: the
    /// delete is tried as is; when the server refuses with
    /// [`ResponseCode::AlbumContainsPhotosNotInTimeline`], the photos it names
    /// are saved through [`save_photos_to_timeline`](Self::save_photos_to_timeline)
    /// and the delete is sent once more. The first photo that cannot be saved
    /// fails the call, and the album stays.
    pub(crate) async fn delete_album_saving_photos(&self, album_uid: &NodeUid) -> Result<()> {
        let only_in_album = match self.delete_album(album_uid, false).await {
            Err(ProtonError::Api(error))
                if error.code == ResponseCode::AlbumContainsPhotosNotInTimeline =>
            {
                let photos = photos_only_in_album(&error, &album_uid.volume_id);
                if photos.is_empty() {
                    return Err(ProtonError::Api(error));
                }
                photos
            }
            done => return done,
        };
        for (_, outcome) in self.save_photos_to_timeline(&only_in_album).await? {
            outcome?;
        }
        self.delete_album(album_uid, false).await
    }

    /// Take photos out of `album_uid`, one outcome per input photo in input
    /// order. The photos stay in the timeline.
    ///
    /// Ported from the TypeScript SDK (`PhotosAPIService.removePhotosFromAlbum`):
    /// batches of ten, and since the server reports no per-photo result, a
    /// failed batch fails every photo in it.
    pub(crate) async fn remove_photos_from_album(
        &self,
        album_uid: &NodeUid,
        photo_uids: &[NodeUid],
    ) -> Result<Vec<(NodeUid, Result<()>)>> {
        /// Photos per `remove-multiple` request (TS `batchSize`).
        const REMOVE_BATCH: usize = 10;

        let mut timer = self.telemetry.start("remove_photos_from_album");
        let path = format!(
            "photos/volumes/{}/albums/{}/remove-multiple",
            album_uid.volume_id, album_uid.link_id
        );
        // A photo on another volume cannot be in this album's request; it fails
        // its own outcome without being sent, as upstream does.
        let mut results: Vec<Option<Result<()>>> = photo_uids
            .iter()
            .map(|uid| {
                (uid.volume_id != album_uid.volume_id).then(|| {
                    Err(ProtonError::invalid_operation(
                        "the photo must be on the same volume as the album",
                    ))
                })
            })
            .collect();
        let sendable: Vec<usize> = (0..photo_uids.len())
            .filter(|&index| results[index].is_none())
            .collect();
        for batch in sendable.chunks(REMOVE_BATCH) {
            let request = RemovePhotosFromAlbumRequest {
                link_ids: batch
                    .iter()
                    .map(|&index| photo_uids[index].link_id.clone())
                    .collect(),
            };
            let result: Result<proton_sdk::api::ApiResponse> =
                self.http.post(&path, &request).await;
            let message = result.err().map(|error| error.to_string());
            for &index in batch {
                results[index] = Some(match &message {
                    None => Ok(()),
                    Some(message) => Err(ProtonError::invalid_operation(message.clone())),
                });
            }
        }
        let outcomes: Vec<(NodeUid, Result<()>)> = photo_uids
            .iter()
            .cloned()
            .zip(
                results
                    .into_iter()
                    .map(|result| result.expect("every photo is either refused or sent")),
            )
            .collect();
        timer.success();
        Ok(outcomes)
    }

    /// Page the albums on the account's photos volume.
    ///
    /// Mirrors C# `PhotosNodeOperations.EnumerateAlbumNodeUidsAsync`:
    /// `GET photos/volumes/{vid}/albums`, paged on `AnchorID`. Empty when the
    /// account has no photos volume (C# yields nothing rather than erroring).
    pub(crate) async fn enumerate_album_node_uids(&self) -> Result<Vec<NodeUid>> {
        let mut timer = self.telemetry.start("enumerate_album_node_uids");
        if !self.ensure_photos().await? {
            timer.success();
            return Ok(Vec::new());
        }
        let volume_id = self
            .cache
            .lock()
            .await
            .photos_root
            .clone()
            .expect("ensure_photos populated the photos root")
            .volume_id;

        let mut uids = Vec::new();
        let mut anchor: Option<LinkId> = None;
        loop {
            let path = match &anchor {
                Some(anchor_id) => {
                    format!("photos/volumes/{volume_id}/albums?AnchorID={anchor_id}")
                }
                None => format!("photos/volumes/{volume_id}/albums"),
            };
            let page: AlbumListResponse = self.http.get(&path).await?;

            for album in &page.albums {
                uids.push(NodeUid::new(volume_id.clone(), album.id.clone()));
            }

            anchor = page.anchor_id.filter(|id| !id.as_str().is_empty());
            if !page.more || anchor.is_none() {
                break;
            }
        }
        timer.success();
        Ok(uids)
    }

    /// Page one album's photos, newest capture first.
    ///
    /// Mirrors C# `PhotosNodeOperations.EnumerateAlbumAsync`:
    /// `GET photos/volumes/{vid}/albums/{lid}/children?Sort=Captured&Desc=1`,
    /// paged on `AnchorID`. The album's own volume is used, so an album shared
    /// with us (on the sharer's photos volume) enumerates the same way.
    pub(crate) async fn enumerate_album(&self, album_uid: &NodeUid) -> Result<Vec<AlbumItem>> {
        let mut timer = self.telemetry.start("enumerate_album");
        let mut items = Vec::new();
        let mut anchor: Option<LinkId> = None;
        loop {
            let base = format!(
                "photos/volumes/{}/albums/{}/children?Sort=Captured&Desc=1",
                album_uid.volume_id, album_uid.link_id
            );
            let path = match &anchor {
                Some(anchor_id) => format!("{base}&AnchorID={anchor_id}"),
                None => base,
            };
            let page: AlbumItemListResponse = self.http.get(&path).await?;

            for photo in &page.photos {
                items.push(AlbumItem {
                    uid: NodeUid::new(album_uid.volume_id.clone(), photo.id.clone()),
                    capture_time: photo.capture_time,
                    active_revision_id: photo.revision_id.clone(),
                });
            }

            anchor = page.anchor_id.filter(|id| !id.as_str().is_empty());
            if !page.more || anchor.is_none() {
                break;
            }
        }
        timer.success();
        Ok(items)
    }

    /// Page the albums other users share with us.
    ///
    /// Mirrors C# `PhotoOperations.EnumerateSharedWithMeAlbumUidsAsync`:
    /// `GET photos/albums/shared-with-me`, paged on `AnchorID`. Unlike
    /// `v2/sharedwithme` each row carries its own `VolumeID` — a shared album
    /// lives on the sharer's photos volume — and the listing is account-wide, so
    /// it works even when *we* have no photos volume.
    pub(crate) async fn enumerate_shared_with_me_album_uids(&self) -> Result<Vec<NodeUid>> {
        let mut timer = self.telemetry.start("enumerate_shared_with_me_album_uids");
        let mut uids = Vec::new();
        let mut anchor: Option<LinkId> = None;
        loop {
            let path = match &anchor {
                Some(anchor_id) => format!("photos/albums/shared-with-me?AnchorID={anchor_id}"),
                None => "photos/albums/shared-with-me".to_string(),
            };
            let page: SharedAlbumsResponse = self.http.get(&path).await?;

            for album in &page.albums {
                uids.push(NodeUid::new(album.volume_id.clone(), album.link_id.clone()));
            }

            anchor = page.anchor_id.filter(|id| !id.as_str().is_empty());
            if !page.more || anchor.is_none() {
                break;
            }
        }
        timer.success();
        Ok(uids)
    }
}
