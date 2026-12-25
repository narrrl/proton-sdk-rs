//! The My Files and Photos volumes, found or created on first use.

use proton_sdk::crypto::{PrivateKey, build_volume_creation_material};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{LinkId, NodeUid, ShareId, VolumeId};
use proton_sdk::telemetry::TelemetryExt;

use super::{ProtonDriveClient, ShareKey, is_not_found};
use crate::crypto::{decrypt_link_blocking, decrypt_share_key};
use crate::dtos::{
    MyFilesShareResponse, PhotosVolumeCreationRequest, PhotosVolumeLinkCreation,
    PhotosVolumeShareCreation, VolumeCreationRequest, VolumeListResponse,
};
use crate::node::Node;

impl ProtonDriveClient {
    /// The main volume id, resolved via My Files.
    pub async fn main_volume_id(&self) -> Result<VolumeId> {
        self.ensure_my_files().await?;
        Ok(self
            .cache
            .lock()
            .await
            .main_volume_id
            .clone()
            .expect("ensure_my_files populates the volume id"))
    }

    pub(super) async fn ensure_my_files(&self) -> Result<()> {
        if self.cache.lock().await.my_files_share.is_some() {
            return Ok(());
        }

        // Only one of a burst of first calls does the bootstrap; the rest wait
        // here and take the second check below. On failure the guard is dropped
        // with nothing cached, so the next caller retries rather than inheriting
        // the error.
        let _guard = self.bootstrap.my_files.lock().await;
        if self.cache.lock().await.my_files_share.is_some() {
            return Ok(());
        }

        // Mirrors C# `NodeOperations.GetOrCreateMyFilesFolderAsync`: a brand-new
        // account has no My Files volume yet, so the share lookup fails. Create
        // the volume, then re-read it through the normal path to populate caches.
        let mut response: MyFilesShareResponse = match self.http.get("v2/shares/my-files").await {
            Ok(response) => response,
            Err(e) if is_not_found(&e) => {
                self.create_volume().await?;
                self.http.get("v2/shares/my-files").await?
            }
            Err(e) => return Err(e),
        };

        // A password reset replaces the account's keys and locks the volume
        // whose share was encrypted to the old ones; its key then fails with
        // "missing key" on every call. The web client answers a missing
        // *active* regular volume by creating a fresh one (the locked one stays
        // restorable from the web), so do the same, but only once the server
        // confirms no active regular volume is left, never on a guess.
        let share_key = match decrypt_share_key(&self.account, &response.share).await {
            Ok(key) => key,
            Err(e @ ProtonError::Crypto(_)) => {
                let volumes: VolumeListResponse = self.http.get("volumes").await?;
                if has_active_regular_volume(&volumes) {
                    return Err(e);
                }
                tracing::warn!(error = %e, "My Files volume is locked; creating a new one");
                self.create_volume().await?;
                response = self.http.get("v2/shares/my-files").await?;
                decrypt_share_key(&self.account, &response.share).await?
            }
            Err(e) => return Err(e),
        };
        let volume_id = response.volume.id.clone();
        let share_id = response.share.id.clone();

        // The My Files root link's parent key is the share key.
        let root_link = &response.link.link;
        let root_uid = NodeUid::new(volume_id.clone(), root_link.id.clone());
        let decrypted_root = decrypt_link_blocking(&share_key, root_link).await?;

        let mut cache = self.cache.lock().await;
        cache.main_volume_id = Some(volume_id);
        cache.my_files_root = Some(root_uid.clone());
        cache.folder_keys.put(root_uid, decrypted_root.node_key);
        cache.my_files_share = Some(ShareKey {
            share_id,
            address_id: response.share.address_id.clone(),
            key: share_key,
        });
        Ok(())
    }

    /// Create the account's main volume (root share + root folder).
    ///
    /// Mirrors C# `VolumeOperations.CreateVolumeAsync`: build the root share and
    /// folder crypto material against the default address's primary key and
    /// `POST volumes`. The server-side state is then read back by the caller
    /// ([`ensure_my_files`](Self::ensure_my_files)) via the normal share lookup,
    /// so no local cache priming is needed here.
    async fn create_volume(&self) -> Result<()> {
        let mut timer = self.telemetry.start("create_volume");

        let address = self.account.default_address().await?;
        let address_keys = self.account.address_private_keys(&address.id).await?;
        let address_key = address_keys
            .get(address.primary_key_index)
            .ok_or_else(|| ProtonError::invalid_operation("default address has no primary key"))?;

        let material = build_volume_creation_material(address_key, "root")?;

        let request = VolumeCreationRequest {
            address_id: address.id.clone(),
            address_key_id: address.primary_key_id.clone(),
            share_key: material.share_key_armored,
            share_passphrase: material.share_passphrase,
            share_passphrase_signature: material.share_passphrase_signature,
            folder_name: material.folder_name,
            folder_key: material.folder_key_armored,
            folder_passphrase: material.folder_passphrase,
            folder_passphrase_signature: material.folder_passphrase_signature,
            folder_hash_key: material.folder_hash_key,
        };

        let _: proton_sdk::api::ApiResponse = self.http.post("volumes", &request).await?;
        timer.success();
        Ok(())
    }

    async fn root_share_key(&self) -> Result<PrivateKey> {
        self.ensure_my_files().await?;
        Ok(self
            .cache
            .lock()
            .await
            .my_files_share
            .as_ref()
            .expect("ensure_my_files populates the share key")
            .key
            .clone())
    }

    /// The share key that unlocks a volume-*root* link. Normally that's the My
    /// Files root (backed by the main share key), but a registered device's
    /// root folder is also parentless and lives on the same volume while being
    /// wrapped to that device's *own* share key, and a node another user shares
    /// with us is parentless on *their* volume, wrapped to the membership share
    /// we were granted. Match the root link id against the device set, then the
    /// shared-with-me set, unlocking whichever share owns it; fall back to the
    /// My Files share for anything unrecognised.
    pub(super) async fn root_link_share_key(
        &self,
        volume_id: &VolumeId,
        root_id: &LinkId,
        share_id: Option<&ShareId>,
    ) -> Result<PrivateKey> {
        self.ensure_my_files().await?;
        if self
            .cache
            .lock()
            .await
            .my_files_root
            .as_ref()
            .is_some_and(|uid| &uid.link_id == root_id)
        {
            return self.root_share_key().await;
        }
        if let Ok(devices) = self.device_metadata().await
            && let Some(device) = devices.into_iter().find(|d| {
                &d.root_folder_uid.link_id == root_id && &d.root_folder_uid.volume_id == volume_id
            })
        {
            let (key, _address_id) = self.share_key_by_id(&device.share_id).await?;
            return Ok(key);
        }

        let root_uid = NodeUid::new(volume_id.clone(), root_id.clone());
        if let Some(key) = self.shared_with_me_share_key(&root_uid, share_id).await? {
            return Ok(key);
        }

        self.root_share_key().await
    }

    /// The share key that unlocks a parentless link reached through the photos
    /// endpoints: the Photos share for our own photos root, or the membership
    /// share for an album or photo another user shares with us (it is
    /// parentless on *their* volume). Anything else falls back to the Photos
    /// share, as before shared albums were resolved.
    pub(super) async fn photos_root_share_key(
        &self,
        volume_id: &VolumeId,
        root_id: &LinkId,
        share_id: Option<&ShareId>,
    ) -> Result<PrivateKey> {
        let has_photos = self.ensure_photos().await?;
        let own_root = has_photos
            && self
                .cache
                .lock()
                .await
                .photos_root
                .as_ref()
                .is_some_and(|uid| &uid.link_id == root_id && &uid.volume_id == volume_id);
        if own_root {
            return self.photos_share_key().await;
        }

        let root_uid = NodeUid::new(volume_id.clone(), root_id.clone());
        if let Some(key) = self.shared_with_me_share_key(&root_uid, share_id).await? {
            return Ok(key);
        }

        self.photos_share_key().await
    }

    /// The membership share key for a node shared with us, or `None` when the
    /// node is not one. `share_id` is what the node's own details name, which is
    /// all C# goes by; the listing, which leaves out shared albums, is only for
    /// details that name none. A cached listing that misses is re-paged once, so a
    /// share joined since the last listing still resolves.
    async fn shared_with_me_share_key(
        &self,
        uid: &NodeUid,
        share_id: Option<&ShareId>,
    ) -> Result<Option<PrivateKey>> {
        if let Some(share_id) = share_id {
            let (key, _address_id) = self.share_key_by_id(share_id).await?;
            return Ok(Some(key));
        }
        let was_cached = self.cache.lock().await.shared_with_me_shares.is_some();
        let mut share_id = self.shared_with_me_shares(false).await?.get(uid).cloned();
        if share_id.is_none() && was_cached {
            share_id = self.shared_with_me_shares(true).await?.get(uid).cloned();
        }
        match share_id {
            Some(share_id) => {
                let (key, _address_id) = self.share_key_by_id(&share_id).await?;
                Ok(Some(key))
            }
            None => Ok(None),
        }
    }

    /// Resolve the Photos share + root folder, caching them.
    ///
    /// Mirrors C# `PhotosNodeOperations.GetFreshExistingPhotosFolderAsync`:
    /// `GET v2/shares/photos`, decrypt the share key, decrypt the root link.
    /// Returns `false` (and records the absence) when the account has no photos
    /// volume — the API answers [`ResponseCode::DoesNotExist`], which C# catches
    /// the same way. Read-only: it does not create a photos volume.
    pub(super) async fn ensure_photos(&self) -> Result<bool> {
        {
            let cache = self.cache.lock().await;
            if let Some(exists) = cache.photos_volume_exists {
                return Ok(exists);
            }
        }

        // Single-flighted for the same reason as `ensure_my_files`: a burst of
        // first photos calls (a gallery opening pages several at once) would
        // otherwise each fetch and decrypt the share.
        let _guard = self.bootstrap.photos.lock().await;
        {
            let cache = self.cache.lock().await;
            if let Some(exists) = cache.photos_volume_exists {
                return Ok(exists);
            }
        }

        let response: MyFilesShareResponse = match self.http.get("v2/shares/photos").await {
            Ok(response) => response,
            Err(ProtonError::Api(e)) if e.code == proton_sdk::api::ResponseCode::DoesNotExist => {
                self.cache.lock().await.photos_volume_exists = Some(false);
                return Ok(false);
            }
            Err(e) => return Err(e),
        };

        let volume_id = response.volume.id.clone();
        let share_id = response.share.id.clone();
        let share_key = decrypt_share_key(&self.account, &response.share).await?;

        let root_link = &response.link.link;
        let root_uid = NodeUid::new(volume_id.clone(), root_link.id.clone());
        let decrypted_root = decrypt_link_blocking(&share_key, root_link).await?;

        let mut cache = self.cache.lock().await;
        cache.photos_root = Some(root_uid.clone());
        cache.folder_keys.put(root_uid, decrypted_root.node_key);
        cache.photos_share = Some(ShareKey {
            share_id,
            address_id: response.share.address_id.clone(),
            key: share_key,
        });
        cache.photos_volume_exists = Some(true);
        Ok(true)
    }

    /// As [`ensure_photos`](Self::ensure_photos), but an account without a
    /// photos volume gets one. Mirrors C#
    /// `PhotosNodeOperations.GetOrCreatePhotosFolderAsync`.
    pub(crate) async fn ensure_or_create_photos(&self) -> Result<()> {
        if self.ensure_photos().await? {
            return Ok(());
        }
        {
            // A concurrent caller may have created it while this one waited.
            let _guard = self.bootstrap.photos.lock().await;
            if self.cache.lock().await.photos_volume_exists != Some(true) {
                match self.create_photos_volume().await {
                    Ok(()) => {}
                    // Another client of the account got there first.
                    Err(ProtonError::Api(e))
                        if e.code == proton_sdk::api::ResponseCode::AlreadyExists => {}
                    Err(e) => return Err(e),
                }
                self.cache.lock().await.photos_volume_exists = None;
            }
        }
        if self.ensure_photos().await? {
            Ok(())
        } else {
            Err(ProtonError::invalid_operation(
                "the photos volume was created but cannot be read back",
            ))
        }
    }

    /// Create the account's photos volume (photos share and root folder).
    ///
    /// Mirrors C# `VolumeOperations.CreatePhotosVolumeAsync`: the same key
    /// material as My Files, built against the default address's primary key,
    /// sent to `POST photos/volumes`. The caller reads it back through
    /// [`ensure_photos`](Self::ensure_photos).
    async fn create_photos_volume(&self) -> Result<()> {
        let mut timer = self.telemetry.start("create_photos_volume");

        let address = self.account.default_address().await?;
        let address_keys = self.account.address_private_keys(&address.id).await?;
        let address_key = address_keys
            .get(address.primary_key_index)
            .ok_or_else(|| ProtonError::invalid_operation("default address has no primary key"))?;

        let material = build_volume_creation_material(address_key, "root")?;
        let request = PhotosVolumeCreationRequest {
            share: PhotosVolumeShareCreation {
                address_id: address.id.clone(),
                address_key_id: address.primary_key_id.clone(),
                key: material.share_key_armored,
                passphrase: material.share_passphrase,
                passphrase_signature: material.share_passphrase_signature,
            },
            link: PhotosVolumeLinkCreation {
                name: material.folder_name,
                node_key: material.folder_key_armored,
                node_passphrase: material.folder_passphrase,
                node_passphrase_signature: material.folder_passphrase_signature,
                node_hash_key: material.folder_hash_key,
            },
        };

        let _: proton_sdk::api::ApiResponse = self.http.post("photos/volumes", &request).await?;
        timer.success();
        Ok(())
    }

    async fn photos_share_key(&self) -> Result<PrivateKey> {
        if !self.ensure_photos().await? {
            return Err(ProtonError::invalid_operation(
                "account has no photos volume",
            ));
        }
        Ok(self
            .cache
            .lock()
            .await
            .photos_share
            .as_ref()
            .expect("ensure_photos populated the photos share")
            .key
            .clone())
    }

    /// The resolved Photos share id, if Photos has been resolved.
    pub(super) async fn photos_share_id(&self) -> Option<ShareId> {
        self.cache
            .lock()
            .await
            .photos_share
            .as_ref()
            .map(|share| share.share_id.clone())
    }

    /// The Photos root folder, creating the photos volume when the account has
    /// none. C# `PhotosNodeOperations.GetOrCreatePhotosFolderAsync`.
    pub(crate) async fn get_or_create_photos_root(&self) -> Result<Node> {
        self.ensure_or_create_photos().await?;
        self.get_photos_root()
            .await?
            .ok_or_else(|| ProtonError::invalid_operation("the photos root folder cannot be read"))
    }

    /// The Photos root folder, or `None` if the account has no photos volume.
    /// C# `PhotosNodeOperations.TryGetExistingPhotosFolderAsync` (read-only:
    /// does not create one).
    pub(crate) async fn get_photos_root(&self) -> Result<Option<Node>> {
        if !self.ensure_photos().await? {
            return Ok(None);
        }
        let root_uid = self
            .cache
            .lock()
            .await
            .photos_root
            .clone()
            .expect("ensure_photos populated the photos root");
        self.get_photos_node(&root_uid).await
    }

    /// The resolved My Files share id, if My Files has been resolved.
    pub(super) async fn my_files_share_id(&self) -> Option<ShareId> {
        self.cache
            .lock()
            .await
            .my_files_share
            .as_ref()
            .map(|share| share.share_id.clone())
    }

    /// Whether `volume_id` is our main or photos volume (C#
    /// `VolumeOperations.IsOwnVolumeAsync`). Both ids are cached after the first
    /// lookup; a lookup that fails counts as "not ours", which only costs a node
    /// its [`MemberRole::Admin`] and never fails the read.
    pub(super) async fn is_own_volume(&self, volume_id: &VolumeId) -> bool {
        if self
            .main_volume_id()
            .await
            .is_ok_and(|main| &main == volume_id)
        {
            return true;
        }
        if !self.ensure_photos().await.unwrap_or(false) {
            return false;
        }
        self.cache
            .lock()
            .await
            .photos_root
            .as_ref()
            .is_some_and(|root| &root.volume_id == volume_id)
    }
}

/// Whether the user still has an active regular (My Files) volume. Mirrors the
/// web client's check before it creates a replacement for a locked one: `Type`
/// 1 is regular, `State` 1 is active. A volume without a `Type` counts as
/// regular, since older responses omit it and Photos volumes always carry it.
fn has_active_regular_volume(response: &VolumeListResponse) -> bool {
    response
        .volumes
        .iter()
        .any(|v| v.state == 1 && v.volume_type.unwrap_or(1) == 1)
}

#[cfg(test)]
mod tests {
    use super::has_active_regular_volume;
    use crate::dtos::VolumeListResponse;

    fn volumes(json: &str) -> VolumeListResponse {
        serde_json::from_str(json).expect("volume list parses")
    }

    #[test]
    fn a_locked_main_volume_is_not_an_active_regular_one() {
        // After a password reset: the old regular volume is locked (3), and
        // an active Photos volume (2) does not stand in for My Files.
        let locked = volumes(
            r#"{"Code":1000,"Volumes":[
                {"VolumeID":"v1","State":3,"Type":1},
                {"VolumeID":"v2","State":1,"Type":2}
            ]}"#,
        );
        assert!(!has_active_regular_volume(&locked));
        assert!(!has_active_regular_volume(&volumes(r#"{"Volumes":[]}"#)));
    }

    #[test]
    fn an_active_regular_volume_is_found_with_or_without_a_type() {
        let typed = volumes(
            r#"{"Volumes":[
                {"VolumeID":"v1","State":3,"Type":1},
                {"VolumeID":"v3","State":1,"Type":1}
            ]}"#,
        );
        assert!(has_active_regular_volume(&typed));
        assert!(has_active_regular_volume(&volumes(
            r#"{"Volumes":[{"VolumeID":"v1","State":1}]}"#
        )));
    }
}
