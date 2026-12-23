//! Saved public links of other people.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use proton_sdk::crypto::{
    PrivateKey, decrypt_armored_with_keys, decrypt_armored_with_password, derive_key_passphrase,
};
use proton_sdk::error::Result;
use proton_sdk::telemetry::TelemetryExt;

use super::ProtonDriveClient;
use super::nodes::validate_node_name;
use super::public_links::{parse_public_link_url, split_link_password};
use crate::dtos::{
    BookmarkShareUrlDto, BookmarkTokenDto, BookmarksResponse, CreateBookmarkRequest,
};
use crate::sharing::Bookmark;

impl ProtonDriveClient {
    /// List the public links the user has saved to their account
    /// (`GET v2/shared-bookmarks`). A bookmark whose stored password cannot be
    /// decrypted is skipped; the item name is `None` when the share key it is
    /// encrypted to cannot be unlocked or the name is not valid.
    pub async fn list_bookmarks(&self) -> Result<Vec<Bookmark>> {
        let mut timer = self.telemetry.start("list_bookmarks");
        let response: BookmarksResponse = self.http.get("v2/shared-bookmarks").await?;

        // Bookmark URL passwords are encrypted to our My Files share address key.
        let (_, email, _) = self.membership_address().await?;
        let (address_keys, _) = self.own_address_keys(&email).await?;

        let mut bookmarks = Vec::with_capacity(response.bookmarks.len());
        for dto in response.bookmarks {
            let Some(enc) = dto.encrypted_url_password.as_deref() else {
                continue;
            };
            let Ok(bytes) = decrypt_armored_with_keys(enc, &address_keys) else {
                continue;
            };
            // The stored secret is the generated URL password with any custom
            // password appended (TS `splitGeneratedAndCustomPassword`). The URL
            // fragment is the generated part; the share key is locked with the
            // whole string.
            let password = String::from_utf8_lossy(&bytes).into_owned();
            let (url_password, custom_password) = split_link_password(&password);
            let url = self.public_link_url(&dto.token.token, url_password);
            let custom_password = custom_password.map(str::to_owned);
            let node_name = decrypt_bookmark_name(password, &dto.token).await;

            bookmarks.push(Bookmark {
                url,
                token: dto.token.token,
                custom_password,
                node_name,
                is_folder: dto.token.link_type == 1,
                creation_time: dto.create_time,
            });
        }
        timer.success();
        Ok(bookmarks)
    }

    /// Save a public link to the account as a bookmark
    /// (`POST v2/urls/{token}/bookmark`). `url` is the full public URL including
    /// the `#password` fragment; `custom_password` is required only when the link
    /// is additionally password-protected.
    pub async fn create_bookmark(&self, url: &str, custom_password: Option<&str>) -> Result<()> {
        let mut timer = self.telemetry.start("create_bookmark");
        let (token, url_password) = parse_public_link_url(url)?;

        let (address_id, email, _) = self.membership_address().await?;
        let (_, address_key) = self.own_address_keys(&email).await?;
        let address_key_id = self.address_primary_key_id(&address_id).await?;

        // The stored secret is the URL password concatenated with any custom
        // password, encrypted + signed to our own address key.
        let concatenated = format!("{url_password}{}", custom_password.unwrap_or(""));
        let encrypted_url_password =
            address_key.encrypt_and_sign(&address_key, concatenated.as_bytes(), false, false)?;

        let request = CreateBookmarkRequest {
            bookmark_share_url: BookmarkShareUrlDto {
                encrypted_url_password,
                address_id,
                address_key_id,
            },
        };
        let path = format!("v2/urls/{token}/bookmark");
        let _: proton_sdk::api::ApiResponse = self.http.post(&path, &request).await?;
        timer.success();
        Ok(())
    }

    /// Remove a saved bookmark (`DELETE v2/urls/{token}/bookmark`).
    pub async fn delete_bookmark(&self, token: &str) -> Result<()> {
        let path = format!("v2/urls/{token}/bookmark");
        let _: proton_sdk::api::ApiResponse = self.http.delete(&path).await?;
        Ok(())
    }
}

/// Decrypt a bookmarked item's name (TS `SharingCryptoService.decryptBookmark`).
///
/// The share key is locked the way a visitor unlocks it: the whole stored
/// password, bcrypt-derived with `SharePasswordSalt`, opens `SharePassphrase`.
/// The name is encrypted to the share key. Signatures are not checked, as in
/// TS. Any failure, or a name that would not pass validation, yields `None`:
/// the URL still opens the link.
///
/// Runs on the blocking pool: the bcrypt derivation and the share key's S2K
/// are each tens of milliseconds of CPU, once per bookmark.
async fn decrypt_bookmark_name(password: String, token: &BookmarkTokenDto) -> Option<String> {
    let salt = BASE64.decode(&token.share_password_salt).ok()?;
    let armored_passphrase = token.share_passphrase.clone();
    let armored_share_key = token.share_key.clone();
    let armored_name = token.name.clone();
    tokio::task::spawn_blocking(move || {
        let key_password = derive_key_passphrase(password.as_bytes(), &salt).ok()?;
        let passphrase = decrypt_armored_with_password(&armored_passphrase, &key_password).ok()?;
        let share_key = PrivateKey::from_armored(&armored_share_key, &passphrase).ok()?;
        let name_bytes = share_key.decrypt_armored_message(&armored_name).ok()?;
        let name = String::from_utf8(name_bytes).ok()?;
        validate_node_name(&name).ok().map(|()| name)
    })
    .await
    .ok()?
}
