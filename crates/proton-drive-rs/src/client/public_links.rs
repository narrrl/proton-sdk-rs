//! Public links on a node.

use proton_sdk::crypto::{
    ContentKey, DEFAULT_BIT_LENGTH, PrivateKey, decrypt_armored_with_keys, derive_key_passphrase,
    generate_verifier_trusting,
};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::NodeUid;
use proton_sdk::telemetry::TelemetryExt;

use super::{ProtonDriveClient, base64_encode, now_epoch_seconds};
use crate::dtos::{
    CreatePublicLinkRequest, CreatePublicLinkResponse, ModulusResponse, PublicLinkSettingsDto,
    ShareUrlDto, ShareUrlsResponse, UpdatePublicLinkRequest,
};
use crate::sharing::{MemberRole, PublicLink};

/// The alphabet for generated public-link passwords (JS `generatePublicLinkPassword`).
const PUBLIC_LINK_PASSWORD_CHARSET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/// Generated public-link password length (JS `PUBLIC_LINK_GENERATED_PASSWORD_LENGTH`).
const PUBLIC_LINK_PASSWORD_LEN: usize = 12;

impl ProtonDriveClient {
    /// Create a public share link on a node, returning the shareable URL.
    ///
    /// Ported from the TypeScript SDK's public-link flow: a random 12-character
    /// link password (optionally suffixed with `custom_password`) protects the
    /// share. The share session key is wrapped with the SRP-salted passphrase
    /// (`SharePassphraseKeyPacket`), the password is stored encrypted to the
    /// owner's address key, and an SRP verifier lets the server authenticate
    /// visitors without learning the password. `role` must be Viewer or Editor
    /// (public links cannot grant Admin). `expiration_time` is an optional Unix
    /// timestamp. The returned [`PublicLink::url`] carries the secret fragment.
    pub async fn create_public_link(
        &self,
        uid: &NodeUid,
        role: MemberRole,
        custom_password: Option<&str>,
        expiration_time: Option<i64>,
    ) -> Result<PublicLink> {
        let mut timer = self.telemetry.start("create_public_link");
        let permissions = public_link_permissions(role)?;

        let (share_id, share_session_key, creator_email, address_key) =
            self.ensure_node_share(uid).await?;

        // The URL fragment is the generated password; the encryption password is
        // the generated password with any custom password appended.
        let generated = generate_public_link_password();
        let settings = self
            .seal_public_link_settings(
                permissions,
                &generated,
                custom_password,
                share_session_key,
                address_key,
            )
            .await?;
        let has_custom_password = settings.flags == 3;

        let request = CreatePublicLinkRequest {
            creator_email,
            expiration_time,
            settings,
        };

        let path = format!("shares/{share_id}/urls");
        let response: CreatePublicLinkResponse = self.http.post(&path, &request).await?;

        self.forget_shared_node(uid).await;
        timer.success();
        Ok(PublicLink {
            share_id,
            public_link_id: response.share_url.share_url_id,
            url: Some(format!("{}#{generated}", response.share_url.public_url)),
            role,
            creation_time: now_epoch_seconds(),
            expiration_time,
            has_custom_password,
            custom_password: custom_password.filter(|p| !p.is_empty()).map(str::to_owned),
        })
    }

    /// Change the options of the public link on a node: its role, its custom
    /// password and its expiry (`PUT shares/{sid}/urls/{urlID}`). Each call sets
    /// all three: `None` removes a custom password or an expiry the link had.
    ///
    /// Ported from the TypeScript SDK (`SharingManagement.updateSharedLink`). The
    /// URL does not change: the generated password in its fragment is kept, and
    /// the share key and SRP verifier are sealed again under it plus the new
    /// custom password. A legacy link, whose fragment is not a generated
    /// 12-character password, cannot be updated; remove it and create a new one.
    pub async fn update_public_link(
        &self,
        uid: &NodeUid,
        role: MemberRole,
        custom_password: Option<&str>,
        expiration_time: Option<i64>,
    ) -> Result<PublicLink> {
        let mut timer = self.telemetry.start("update_public_link");
        let permissions = public_link_permissions(role)?;

        let link = self
            .get_public_link(uid)
            .await?
            .ok_or_else(|| ProtonError::invalid_operation("the node has no public link"))?;
        let generated = link
            .url
            .as_deref()
            .and_then(|url| url.split_once('#'))
            .map(|(_, fragment)| fragment.to_owned())
            .filter(|fragment| fragment.chars().count() == PUBLIC_LINK_PASSWORD_LEN)
            .ok_or_else(|| {
                ProtonError::invalid_operation(
                    "a legacy public link cannot be updated; remove it and create a new one",
                )
            })?;

        let (_, share_session_key, _, address_key) = self.ensure_node_share(uid).await?;
        let settings = self
            .seal_public_link_settings(
                permissions,
                &generated,
                custom_password,
                share_session_key,
                address_key,
            )
            .await?;
        let has_custom_password = settings.flags == 3;

        let request = UpdatePublicLinkRequest {
            expiration_time,
            settings,
        };
        let path = format!("shares/{}/urls/{}", link.share_id, link.public_link_id);
        let _: proton_sdk::api::ApiResponse = self.http.put(&path, &request).await?;

        timer.success();
        Ok(PublicLink {
            role,
            expiration_time,
            has_custom_password,
            custom_password: custom_password.filter(|p| !p.is_empty()).map(str::to_owned),
            ..link
        })
    }

    /// Seal a public link's share key and SRP verifier under its password: the
    /// generated password, with `custom_password` appended when there is one.
    ///
    /// The share session key is wrapped with the bcrypt-salted passphrase
    /// (`SharePassphraseKeyPacket`), the password is stored encrypted to the
    /// owner's address key, and the SRP verifier lets the server authenticate
    /// visitors without learning the password.
    async fn seal_public_link_settings(
        &self,
        permissions: i32,
        generated: &str,
        custom_password: Option<&str>,
        share_session_key: ContentKey,
        address_key: PrivateKey,
    ) -> Result<PublicLinkSettingsDto> {
        let custom_password = custom_password.filter(|p| !p.is_empty());
        let full_password = format!("{generated}{}", custom_password.unwrap_or(""));

        // The modulus is fetched first so that everything CPU-bound below can go
        // to the blocking pool in one hop.
        let modulus = self.fetch_srp_modulus().await?;

        // All of that is pure CPU and none of it is cheap: `derive_key_passphrase`
        // is a deliberately slow bcrypt, and `generate_verifier` a 2048-bit modular
        // exponentiation. Inline, they stalled every other task on the reactor
        // thread for the duration — so, like the rest of the crate's PGP work, they
        // run on the blocking pool.
        let key_salt = generate_key_salt();
        let signed_modulus = modulus.modulus;
        let trusted_keys = self.http.config().trusted_modulus_keys.clone();
        let (share_passphrase_key_packet, armored_password, verifier) =
            tokio::task::spawn_blocking(move || {
                let salted_passphrase = derive_key_passphrase(full_password.as_bytes(), &key_salt)?;
                let key_packet =
                    base64_encode(share_session_key.encrypt_with_password(&salted_passphrase)?);
                let armored_password = address_key.encrypt(full_password.as_bytes())?;
                let verifier = generate_verifier_trusting(
                    full_password.as_bytes(),
                    &signed_modulus,
                    DEFAULT_BIT_LENGTH,
                    &trusted_keys,
                )?;
                Ok::<_, ProtonError>((key_packet, armored_password, verifier))
            })
            .await
            .map_err(|e| {
                ProtonError::invalid_operation(format!("public link crypto task failed: {e}"))
            })??;

        Ok(PublicLinkSettingsDto {
            permissions,
            flags: if custom_password.is_some() {
                3 // random + custom password
            } else {
                2 // random password only
            },
            share_password_salt: base64_encode(key_salt),
            share_passphrase_key_packet,
            password: armored_password,
            url_password_salt: verifier.salt,
            srp_verifier: verifier.verifier,
            srp_modulus_id: modulus.modulus_id,
            max_accesses: 0,
        })
    }

    /// The public link on a node, if one exists. The secret URL fragment is
    /// recovered by decrypting the stored link password with the owner's address
    /// key and taking the generated (non-custom) portion — the same recovery the
    /// web client does when re-displaying an existing link.
    pub async fn get_public_link(&self, uid: &NodeUid) -> Result<Option<PublicLink>> {
        let mut timer = self.telemetry.start("get_public_link");
        let link = match self.node_share_id(uid).await? {
            Some(share_id) => {
                let path = format!("shares/{share_id}/urls");
                let response: ShareUrlsResponse = self.http.get(&path).await?;
                match response.share_urls.into_iter().next() {
                    Some(dto) => {
                        let (url, custom_password) = self.recover_public_link_secret(&dto).await;
                        Some(PublicLink {
                            share_id,
                            public_link_id: dto.share_url_id,
                            url,
                            role: MemberRole::from_permissions(dto.permissions),
                            creation_time: dto.create_time,
                            expiration_time: dto.expiration_time,
                            has_custom_password: dto.flags == 3,
                            custom_password,
                        })
                    }
                    None => None,
                }
            }
            None => None,
        };
        timer.success();
        Ok(link)
    }

    /// Rebuild the full public URL (`{public_url}#{generated}`) and the custom
    /// password of an existing link by decrypting its stored `Password` with the
    /// owner's address key. The stored secret is the generated password with any
    /// custom password appended; only the leading generated portion belongs in
    /// the URL fragment (the recipient supplies the custom password separately).
    /// Both are `None` if the link carries no password or it can't be
    /// decrypted, so the caller still gets the link's metadata.
    async fn recover_public_link_secret(
        &self,
        dto: &ShareUrlDto,
    ) -> (Option<String>, Option<String>) {
        let Some(enc) = dto.password.as_deref() else {
            return (None, None);
        };
        let full = async {
            let (_, email, _) = self.membership_address().await.ok()?;
            let (address_keys, _) = self.own_address_keys(&email).await.ok()?;
            let bytes = decrypt_armored_with_keys(enc, &address_keys).ok()?;
            Some(String::from_utf8_lossy(&bytes).into_owned())
        };
        let Some(full) = full.await else {
            return (None, None);
        };
        let (generated, custom) = split_link_password(&full);
        let url = (!dto.public_url.is_empty()).then(|| format!("{}#{generated}", dto.public_url));
        (url, custom.map(str::to_owned))
    }

    /// Remove a public link, revoking access via the URL
    /// (`DELETE shares/{sid}/urls/{urlID}`).
    pub async fn remove_public_link(&self, link: &PublicLink) -> Result<()> {
        let path = format!("shares/{}/urls/{}", link.share_id, link.public_link_id);
        let _: proton_sdk::api::ApiResponse = self.http.delete(&path).await?;
        Ok(())
    }

    /// Fetch a fresh signed SRP modulus (`GET auth/v4/modulus`, root route).
    async fn fetch_srp_modulus(&self) -> Result<ModulusResponse> {
        // The modulus endpoint lives at the API root, not under `drive/`, and is
        // a GET (the server rejects POST with 405 "Allow: GET").
        let root = self.http.with_base_route("");
        root.get("auth/v4/modulus").await
    }
}

/// The permission mask a public link may grant: Viewer or Editor, never Admin.
fn public_link_permissions(role: MemberRole) -> Result<i32> {
    role.to_permissions()
        .filter(|_| matches!(role, MemberRole::Viewer | MemberRole::Editor))
        .ok_or_else(|| {
            ProtonError::invalid_operation("a public link can only grant the Viewer or Editor role")
        })
}

/// Split a public link's stored secret into the generated URL password and the
/// custom password appended to it, if any (TS `splitGeneratedAndCustomPassword`).
pub(super) fn split_link_password(password: &str) -> (&str, Option<&str>) {
    let split = password
        .char_indices()
        .nth(PUBLIC_LINK_PASSWORD_LEN)
        .map_or(password.len(), |(i, _)| i);
    let (generated, custom) = password.split_at(split);
    (generated, (!custom.is_empty()).then_some(custom))
}

/// Generate a random 12-character alphanumeric public-link password.
fn generate_public_link_password() -> String {
    let mut raw = [0u8; PUBLIC_LINK_PASSWORD_LEN];
    getrandom::fill(&mut raw).expect("system RNG");
    raw.iter()
        .map(|b| {
            PUBLIC_LINK_PASSWORD_CHARSET[*b as usize % PUBLIC_LINK_PASSWORD_CHARSET.len()] as char
        })
        .collect()
}

/// Generate a fresh 16-byte key salt (Proton `generateKeySalt`).
fn generate_key_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).expect("system RNG");
    salt
}

/// Split a public share URL into its token and secret fragment.
///
/// The format is `https://drive.proton.me/urls/{token}#{password}`
/// (TS `getTokenAndPasswordFromUrl`). Both halves are required: a URL with no
/// fragment carries no secret and opens nothing. A query string before the
/// fragment (`…/urls/{token}?ref=x#{password}`) is not part of the token.
///
/// The token is taken as the segment *after* `/urls/` rather than as the last
/// path segment, so a URL with an empty token (`…/urls/#password`) is rejected
/// instead of silently yielding the container segment `"urls"` as the token.
///
/// Public so an app can check a pasted link, or key its own records by the
/// token, before opening anything. Keep the password out of anything stored
/// in the clear.
pub fn parse_public_link_url(url: &str) -> Result<(String, String)> {
    const CONTAINER: &str = "/urls/";
    let invalid = || ProtonError::invalid_operation("invalid public link url");

    let (before_hash, password) = url.trim().split_once('#').ok_or_else(invalid)?;
    let before_query = before_hash
        .split_once('?')
        .map_or(before_hash, |(path, _)| path);
    let (_, after_container) = before_query.rsplit_once(CONTAINER).ok_or_else(invalid)?;
    let token = after_container.trim_end_matches('/');

    if token.is_empty() || token.contains('/') || password.is_empty() {
        return Err(invalid());
    }
    Ok((token.to_string(), password.to_string()))
}

#[cfg(test)]
mod tests {
    use super::split_link_password;

    #[test]
    fn a_link_password_splits_into_the_generated_part_and_the_custom_one() {
        assert_eq!(split_link_password("AbCdEf123456"), ("AbCdEf123456", None));
        assert_eq!(
            split_link_password("AbCdEf123456s3cr3t!"),
            ("AbCdEf123456", Some("s3cr3t!"))
        );
        // A custom password may hold any character; the split counts chars,
        // not bytes, and never cuts one in half.
        assert_eq!(
            split_link_password("AbCdEf123456pässwört"),
            ("AbCdEf123456", Some("pässwört"))
        );
        // A legacy password shorter than a generated one is all URL password.
        assert_eq!(split_link_password("short"), ("short", None));
    }
}
