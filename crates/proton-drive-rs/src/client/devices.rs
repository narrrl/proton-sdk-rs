//! Devices and their sync folders.

use proton_sdk::crypto::build_volume_creation_material;
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{DeviceUid, NodeUid};
use proton_sdk::telemetry::TelemetryExt;

use super::{ProtonDriveClient, now_epoch_seconds};
use crate::crypto::decrypt_link_blocking;
use crate::devices::{Device, DeviceMetadata, DeviceType};
use crate::dtos::{
    DeviceCreationDeviceDto, DeviceCreationLinkDto, DeviceCreationRequest, DeviceCreationResponse,
    DeviceCreationShareDto, DeviceListResponse, DeviceUpdateRequest, DeviceUpdateShareDto,
    RenameLinkRequest,
};

impl ProtonDriveClient {
    /// The account's registered devices, with their root-folder names decrypted.
    ///
    /// Mirrors C# `DeviceOperations.EnumerateDevicesAsync` (`GET devices` then
    /// resolve each root folder's name). A device's root folder lives in its own
    /// share, so the name is decrypted with that share's key rather than the My
    /// Files one; a per-device name failure is carried in [`Device::name`] rather
    /// than failing the enumeration. Each resolved root-folder key is cached, so
    /// enumerating a device's children works straight afterwards.
    pub async fn enumerate_devices(&self) -> Result<Vec<Device>> {
        let mut timer = self.telemetry.start("enumerate_devices");
        let metadata = self.device_metadata().await?;

        let mut devices = Vec::with_capacity(metadata.len());
        for device in metadata {
            let name = self.device_root_folder_name(&device).await;
            devices.push(device.into_device(name));
        }

        timer.success();
        Ok(devices)
    }

    /// Register a new device with its own share and root folder.
    ///
    /// Mirrors C# `DeviceOperations.CreateDeviceAsync` / `DeviceCrypto`: generate
    /// a share key and a root-folder key, wrap the share passphrase to the My
    /// Files membership address key, the folder passphrase to the share key, and
    /// the folder name + hash key to the share/folder keys, then `POST devices`.
    /// The crypto material is exactly a volume's root share + root folder, so it
    /// is built by the same `build_volume_creation_material` — with the device
    /// name in place of the root folder name. Live validation pending.
    pub async fn create_device(&self, name: &str, device_type: DeviceType) -> Result<Device> {
        let mut timer = self.telemetry.start("create_device");
        let root = self.get_my_files_folder().await?;
        let volume_id = root.uid.volume_id.clone();

        let (address_id, _email, address_key) = self.membership_address_for(&root.uid).await?;
        let address_key_id = self.address_primary_key_id(&address_id).await?;

        let material = build_volume_creation_material(&address_key, name)?;

        let request = DeviceCreationRequest {
            device: DeviceCreationDeviceDto {
                device_type: device_type.as_i32(),
                sync_state: 0,
            },
            share: DeviceCreationShareDto {
                address_id,
                address_key_id,
                key: material.share_key_armored,
                passphrase: material.share_passphrase,
                passphrase_signature: material.share_passphrase_signature,
            },
            link: DeviceCreationLinkDto {
                name: material.folder_name,
                key: material.folder_key_armored,
                passphrase: material.folder_passphrase,
                passphrase_signature: material.folder_passphrase_signature,
                node_hash_key: material.folder_hash_key,
            },
        };

        let created: DeviceCreationResponse = self.http.post("devices", &request).await?;

        timer.success();
        Ok(Device {
            uid: created.device.id,
            device_type,
            name: Ok(name.to_string()),
            root_folder_uid: NodeUid::new(volume_id, created.device.root_link_id),
            creation_time: now_epoch_seconds(),
            last_sync_time: None,
            share_id: created.device.share_id,
        })
    }

    /// Rename a device, i.e. rename its root folder.
    ///
    /// Mirrors C# `DeviceOperations.RenameDeviceAsync`. A root node has no parent
    /// and no siblings, so — unlike [`rename_node`](Self::rename_node) — the name
    /// is encrypted to the device's *share* key and carries no name hash. Devices
    /// registered before the name moved onto the root folder also keep a copy on
    /// the share; that copy is cleared first (best-effort, as in C#).
    pub async fn rename_device(&self, device_uid: &DeviceUid, name: &str) -> Result<Device> {
        let mut timer = self.telemetry.start("rename_device");
        let device = self.device_metadata_by_uid(device_uid).await?;

        if device.has_deprecated_name {
            let request = DeviceUpdateRequest {
                share: DeviceUpdateShareDto {
                    name: String::new(),
                },
            };
            let path = format!("devices/{device_uid}");
            let removed: Result<proton_sdk::api::ApiResponse> =
                self.http.put(&path, &request).await;
            if let Err(e) = removed {
                tracing::warn!(device_uid = %device_uid, error = %e, "failed to remove deprecated device name");
            }
        }

        let (share_key, membership_address_id) = self.share_key_by_id(&device.share_id).await?;
        let (_address_id, email, signing_key) = self
            .resolve_membership_address(membership_address_id)
            .await?;

        // Proton's rename endpoint keeps the link's existing name *key packet* and
        // replaces only the *data packet*, so the new name must be encrypted under
        // the **same** session key as the current name (otherwise the retained key
        // packet no longer decrypts the data packet). Recover that session key from
        // the current root-folder name and reuse it. Mirrors C#
        // `DeviceOperations.RenameRootFolderAsync` (`GetNodeMetadata` →
        // `NameSessionKey` → `DeviceCrypto.GetRenameRequest`).
        let uid = &device.root_folder_uid;
        let details = self
            .get_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        let current_name = details
            .links
            .into_iter()
            .find(|detail| detail.link.id == uid.link_id)
            .map(|detail| detail.link.name)
            .ok_or_else(|| {
                ProtonError::invalid_operation(format!("device root folder {uid} not found"))
            })?;
        let name_session_key = share_key.recover_message_session_key(&current_name)?;
        let encrypted_name =
            name_session_key.encrypt_and_sign_text_to(&share_key, &signing_key, name.as_bytes())?;
        let request = RenameLinkRequest {
            name: encrypted_name,
            name_hash: String::new(),
            name_signature_email: Some(email),
            media_type: None,
            original_hash: String::new(),
        };
        let path = format!(
            "v2/volumes/{}/links/{}/rename",
            device.root_folder_uid.volume_id, device.root_folder_uid.link_id
        );
        let _: proton_sdk::api::ApiResponse = self.http.put(&path, &request).await?;

        timer.success();
        Ok(device.into_device(Ok(name.to_string())))
    }

    /// Delete a device and its root folder (`DELETE devices/{uid}`).
    /// Mirrors C# `DeviceOperations.DeleteDeviceAsync`.
    pub async fn delete_device(&self, device_uid: &DeviceUid) -> Result<()> {
        let mut timer = self.telemetry.start("delete_device");
        let path = format!("devices/{device_uid}");
        let _: proton_sdk::api::ApiResponse = self.http.delete(&path).await?;
        timer.success();
        Ok(())
    }

    /// All registered devices, without their (decrypted) names.
    /// C# `DeviceOperations.GetDeviceMetadataAsync`.
    pub(super) async fn device_metadata(&self) -> Result<Vec<DeviceMetadata>> {
        let response: DeviceListResponse = self.http.get("devices").await?;

        let mut devices = Vec::with_capacity(response.devices.len());
        for item in response.devices {
            devices.push(DeviceMetadata {
                uid: item.device.id,
                device_type: DeviceType::from_raw(item.device.device_type)?,
                root_folder_uid: NodeUid::new(item.device.volume_id, item.share.root_link_id),
                creation_time: item.device.creation_time,
                last_sync_time: item.device.last_sync_time,
                has_deprecated_name: item.share.name.is_some_and(|name| !name.is_empty()),
                share_id: item.share.id,
            });
        }
        Ok(devices)
    }

    async fn device_metadata_by_uid(&self, device_uid: &DeviceUid) -> Result<DeviceMetadata> {
        self.device_metadata()
            .await?
            .into_iter()
            .find(|device| &device.uid == device_uid)
            .ok_or_else(|| ProtonError::invalid_operation(format!("device {device_uid} not found")))
    }

    /// Decrypt a device's name: the name of its root folder, which is encrypted
    /// to the device's own share key. Caches the root-folder key so the device's
    /// children can be enumerated without re-resolving the share.
    async fn device_root_folder_name(&self, device: &DeviceMetadata) -> Result<String> {
        let (share_key, _address_id) = self.share_key_by_id(&device.share_id).await?;

        let uid = &device.root_folder_uid;
        let details = self
            .get_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        let link = &details
            .links
            .first()
            .ok_or_else(|| {
                ProtonError::invalid_operation(format!("device root folder {uid} not found"))
            })?
            .link;

        let decrypted = decrypt_link_blocking(&share_key, link).await?;
        self.cache
            .lock()
            .await
            .folder_keys
            .put(uid.clone(), decrypted.node_key);
        Ok(decrypted.name)
    }
}
