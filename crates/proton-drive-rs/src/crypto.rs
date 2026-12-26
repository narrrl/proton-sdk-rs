//! Drive-specific decryption: shares and link (node) keys/names.
//!
//! Mirrors `ShareCrypto` and the link half of `NodeCrypto` from the C# SDK.
//! Signature verification is treated as best-effort (not enforced) for this
//! read milestone.

use proton_sdk::account::AccountClient;
use proton_sdk::crypto::{
    ContentKey, PrivateKey, PublicKey, VerificationKeyRing, VerificationStatus,
    decrypt_armored_with_keys, verify_detached,
};
use proton_sdk::error::{ProtonError, Result};

use crate::dtos::{DecryptedExtendedAttributes, LinkDto, ShareDto};
use crate::node::NodeVerification;

/// Decrypt a share key: decrypt the share passphrase with the membership
/// address keys, then unlock the share's secret key with it.
pub async fn decrypt_share_key(account: &AccountClient, share: &ShareDto) -> Result<PrivateKey> {
    let address_keys = account.address_private_keys(&share.address_id).await?;

    let passphrase = decrypt_armored_with_keys(&share.passphrase, &address_keys)?;

    let key = PrivateKey::from_armored(&share.key, &passphrase)?;
    Ok(key)
}

/// A link decrypted with its parent key.
pub struct DecryptedLink {
    /// The node's own private key (unlocked).
    pub node_key: PrivateKey,
    /// The decrypted node name.
    pub name: String,
}

/// Decrypt a link's passphrase and name using the parent node/share key, and
/// unlock the node's key.
///
/// Verification-free: used by parent-key resolution and the download path,
/// where only the unlocked node key (and name) is needed. Node-building goes
/// through [`decrypt_link_verified`] instead.
pub fn decrypt_link(parent_key: &PrivateKey, link: &LinkDto) -> Result<DecryptedLink> {
    let passphrase = parent_key.decrypt_armored_message(&link.passphrase)?;
    let node_key = PrivateKey::from_armored(&link.key, &passphrase)?;

    let name_bytes = parent_key.decrypt_armored_message(&link.name)?;
    let name = String::from_utf8(name_bytes).map_err(|e| {
        ProtonError::invalid_operation(format!("node name is not valid UTF-8: {e}"))
    })?;

    Ok(DecryptedLink { node_key, name })
}

/// [`decrypt_link`] on the blocking pool.
///
/// Unlocking the node key runs its S2K, tens of milliseconds of pure CPU (far
/// more on a weak 32-bit TV box). Run inline, it holds the calling task for
/// that long; and where several folders are resolved inside one task, as the
/// futures of a tree walk are, their unlocks then run one at a time on one
/// core however many folders are in flight. Off the runtime, each runs on its
/// own blocking thread and they overlap.
pub(crate) async fn decrypt_link_blocking(
    parent_key: &PrivateKey,
    link: &LinkDto,
) -> Result<DecryptedLink> {
    let parent_key = parent_key.clone();
    let link = link.clone();
    blocking(move || decrypt_link(&parent_key, &link)).await
}

/// A claimed authorship: the signer's email (if any) and the public keys that
/// can verify their signatures. Mirrors C# `AuthorshipClaim`.
///
/// An empty/absent email is *anonymous*: signatures are then expected to come
/// from the decryption key itself, so the verification ring falls back to it.
#[derive(Clone)]
pub struct AuthorshipClaim {
    author: Option<String>,
    keys: Vec<PublicKey>,
}

impl AuthorshipClaim {
    /// Resolve the claimed author's verification keys (`core/v4/keys/all`).
    /// Resolution failures are folded into an empty key set by the account
    /// client, yielding [`VerificationStatus::NoVerifier`] rather than an error.
    pub async fn create(account: &AccountClient, email: Option<&str>) -> Self {
        match email {
            Some(email) if !email.is_empty() => Self {
                author: Some(email.to_string()),
                keys: account.public_keys(email).await,
            },
            _ => Self {
                author: None,
                keys: Vec::new(),
            },
        }
    }

    /// Verification ring for name/passphrase/xattr signatures: the author's
    /// keys, or — when anonymous — the `fallback` (decryption) key's public half
    /// (C# `AuthorshipClaim.GetKeyRing`).
    fn ring(&self, fallback: &PrivateKey) -> VerificationKeyRing {
        if self.author.is_some() {
            VerificationKeyRing::from_public_keys(&self.keys)
        } else {
            VerificationKeyRing::from_private(fallback)
        }
    }

    /// Verification ring for content-key/hash-key signatures: the node key plus
    /// any author keys (C# `GetContentKeyAndHashKeyVerificationKeyRing`).
    fn content_ring(&self, node_key: &PrivateKey) -> VerificationKeyRing {
        VerificationKeyRing::from_private_and_public_keys(node_key, &self.keys)
    }
}

/// Decrypt a link and verify its name + passphrase signatures.
///
/// Mirrors the link half of C# `NodeCrypto.DecryptLinkAsync`: the node/passphrase
/// authorship is claimed by `SignatureEmail`, the name by `NameSignatureEmail`
/// (reusing the former when they match). Verification is non-fatal metadata.
pub async fn decrypt_link_verified(
    account: &AccountClient,
    parent_key: &PrivateKey,
    link: &LinkDto,
) -> Result<(DecryptedLink, NodeVerification)> {
    let (passphrase, name, verification) = decrypt_link_parts(account, parent_key, link).await?;

    // Unlocking the node key runs Proton's deliberately expensive S2K — tens of
    // milliseconds of pure CPU, per node. Off the runtime it goes, so a folder
    // listing decrypting many nodes at once uses more than one core and never
    // stalls the reactor (the download path offloads its block crypto the same
    // way, see `revision::decrypt_block_blocking`).
    let armored_key = link.key.clone();
    let node_key =
        blocking(move || Ok(PrivateKey::from_armored(&armored_key, &passphrase)?)).await?;

    Ok((DecryptedLink { node_key, name }, verification))
}

/// Run CPU-bound PGP work on the blocking pool, mapping a join failure into a
/// [`ProtonError`].
async fn blocking<T, F>(work: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| ProtonError::invalid_operation(format!("link decrypt task failed: {e}")))?
}

/// As [`decrypt_link_verified`], but stops short of unlocking the node's own
/// key: it yields only what the parent key can read (the name, and the
/// signature statuses).
///
/// Unlocking a node key runs its S2K, which costs tens of milliseconds — per
/// node. A caller that only needs a link's name and identity (enumerating a tree
/// to find what changed, say) pays that for nothing, so it can stop here. The
/// node key is only needed to reach a node's *contents*: its content key, its
/// extended attributes, or its children.
pub async fn decrypt_link_name_verified(
    account: &AccountClient,
    parent_key: &PrivateKey,
    link: &LinkDto,
) -> Result<(String, NodeVerification)> {
    let (_passphrase, name, verification) = decrypt_link_parts(account, parent_key, link).await?;
    Ok((name, verification))
}

/// The shared body of [`decrypt_link_verified`] and
/// [`decrypt_link_name_verified`]: everything the parent key alone can decrypt.
/// Returns the node passphrase (for callers that go on to unlock the node key),
/// the name, and the signature statuses.
async fn decrypt_link_parts(
    account: &AccountClient,
    parent_key: &PrivateKey,
    link: &LinkDto,
) -> Result<(Vec<u8>, String, NodeVerification)> {
    let node_claim = AuthorshipClaim::create(account, link.signature_email.as_deref()).await;
    let name_claim = if link.name_signature_email == link.signature_email {
        node_claim.clone()
    } else {
        AuthorshipClaim::create(account, link.name_signature_email.as_deref()).await
    };

    // The rings are resolved here (they may hit the key-resolution endpoint);
    // everything after this point is pure PGP work and runs off the runtime.
    let node_ring = node_claim.ring(parent_key);
    let name_ring = name_claim.ring(parent_key);
    let parent_key = parent_key.clone();
    let armored_passphrase = link.passphrase.clone();
    let passphrase_signature = link.passphrase_signature.clone();
    let armored_name = link.name.clone();

    blocking(move || {
        // Passphrase: decrypted with the parent key, signed (detached) by the
        // node author; verify against the node claim (fallback = parent key).
        let passphrase = parent_key.decrypt_armored_message(&armored_passphrase)?;
        let passphrase_status = match &passphrase_signature {
            Some(sig) => verify_detached(sig, &passphrase, &node_ring),
            None => VerificationStatus::NotSigned,
        };

        // Name: an inline-signed message addressed to the parent key.
        let (name_bytes, name_status) =
            parent_key.decrypt_armored_verify(&armored_name, &name_ring)?;
        let name = String::from_utf8(name_bytes).map_err(|e| {
            ProtonError::invalid_operation(format!("node name is not valid UTF-8: {e}"))
        })?;

        let verification = NodeVerification {
            name: name_status,
            passphrase: passphrase_status,
            content_key: None,
            extended_attributes: None,
        };
        Ok((passphrase, name, verification))
    })
    .await
}

/// Decrypt a file's content key and verify its `ContentKeyPacketSignature`.
///
/// The signature is over the exported session key; the verification ring is the
/// node key plus any node-author keys (C# `NodeCrypto.DecryptContentKey`).
/// Returns the status alongside the key; verification is non-fatal.
///
/// The PGP work runs on the blocking pool, as does that of
/// [`decrypt_extended_attributes_verified`]. Inline, these two were half of what
/// opening a file costs, and a listing polls all its files from one task: that
/// half ran on one core, however many files were in flight.
pub async fn decrypt_content_key_verified(
    account: &AccountClient,
    node_key: &PrivateKey,
    node_signature_email: Option<&str>,
    content_key_packet: &[u8],
    content_key_signature: Option<&str>,
) -> Result<(ContentKey, VerificationStatus)> {
    let signature = match content_key_signature {
        Some(signature) => {
            let claim = AuthorshipClaim::create(account, node_signature_email).await;
            Some((signature.to_owned(), claim.content_ring(node_key)))
        }
        None => None,
    };
    let node_key = node_key.clone();
    let packet = content_key_packet.to_vec();

    blocking(move || {
        let content_key = node_key.decrypt_content_key(&packet)?;
        let status = match signature {
            Some((signature, ring)) => verify_detached(&signature, &content_key.export()?, &ring),
            None => VerificationStatus::NotSigned,
        };
        Ok((content_key, status))
    })
    .await
}

/// Decrypt a revision's extended attributes (`XAttr`) with the node key and
/// verify the inline signature against the revision's authorship claim
/// (`SignatureEmail`, fallback = node key). Returns the decoded attributes plus
/// the non-fatal status.
///
/// Mirrors C# `NodeCrypto.DecryptExtendedAttributes`: the payload is a PGP
/// message encrypted to the node key (and signed); signature verification is
/// captured as metadata, not enforced.
pub async fn decrypt_extended_attributes_verified(
    account: &AccountClient,
    node_key: &PrivateKey,
    revision_signature_email: Option<&str>,
    armored_xattr: &str,
) -> Result<(DecryptedExtendedAttributes, VerificationStatus)> {
    let claim = AuthorshipClaim::create(account, revision_signature_email).await;
    let ring = claim.ring(node_key);
    let node_key = node_key.clone();
    let armored_xattr = armored_xattr.to_owned();

    blocking(move || {
        let (json, status) = node_key.decrypt_armored_verify(&armored_xattr, &ring)?;
        let attrs = serde_json::from_slice(&json).map_err(|e| {
            ProtonError::invalid_operation(format!("deserialize extended attributes: {e}"))
        })?;
        Ok((attrs, status))
    })
    .await
}

/// Decrypt a revision's extended attributes without verifying their signature.
///
/// For callers that have the node key but no [`AccountClient`] to resolve the
/// author's public key through — namely an anonymous public-link visitor, who
/// has no address book and cannot look up a signer at all.
///
/// Skipping verification loses nothing a visitor could otherwise have used:
/// [`decrypt_extended_attributes_verified`] returns the status as *metadata* and
/// callers do not gate on it (see the SDK's rule that a failed verification is
/// never an error). Decryption still proves the payload was encrypted to this
/// node key.
pub(crate) fn decrypt_extended_attributes_unverified(
    node_key: &PrivateKey,
    armored_xattr: &str,
) -> Result<DecryptedExtendedAttributes> {
    let json = node_key.decrypt_armored_message(armored_xattr)?;
    serde_json::from_slice(&json).map_err(|e| {
        ProtonError::invalid_operation(format!("deserialize extended attributes: {e}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proton_sdk::crypto::generate_node_key;

    fn decrypt_xattr(node_key: &PrivateKey, armored: &str) -> DecryptedExtendedAttributes {
        decrypt_extended_attributes_unverified(node_key, armored).expect("decrypt xattr")
    }

    #[test]
    fn extended_attributes_round_trip() {
        let node = generate_node_key().expect("generate node key");

        // Shape mirrors what other Proton clients write: Common.{Size,
        // ModificationTime, BlockSizes, Digests.SHA1}.
        let xattr = r#"{"Common":{"Size":4194321,"ModificationTime":"2024-01-02T03:04:05Z","BlockSizes":[4194304,17],"Digests":{"SHA1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"}}}"#;
        let armored = node
            .key
            .encrypt_and_sign(&node.key, xattr.as_bytes(), false, true)
            .expect("encrypt xattr");

        let decoded = decrypt_xattr(&node.key, &armored);
        let common = decoded.common.expect("common present");
        assert_eq!(common.size, Some(4194321));
        assert_eq!(
            common.modification_time.as_deref(),
            Some("2024-01-02T03:04:05Z")
        );
        assert_eq!(common.block_sizes, Some(vec![4194304, 17]));
        assert_eq!(
            common.digests.and_then(|d| d.sha1).as_deref(),
            Some("da39a3ee5e6b4b0d3255bfef95601890afd80709")
        );
    }

    #[test]
    fn extended_attributes_tolerates_missing_fields() {
        let node = generate_node_key().expect("generate node key");
        let armored = node
            .key
            .encrypt_and_sign(&node.key, b"{}", false, true)
            .expect("encrypt xattr");

        let decoded = decrypt_xattr(&node.key, &armored);
        assert!(decoded.common.is_none());
        assert!(decoded.location.is_none());
    }

    #[test]
    fn extended_attributes_carry_a_photo_location() {
        let node = generate_node_key().expect("generate node key");
        let xattr = r#"{"Common":{"Size":1},"Location":{"Latitude":52.52,"Longitude":-13.405},"Camera":{"Device":"Pixel"}}"#;
        let armored = node
            .key
            .encrypt_and_sign(&node.key, xattr.as_bytes(), false, true)
            .expect("encrypt xattr");

        let location = decrypt_xattr(&node.key, &armored)
            .location
            .expect("location present");
        assert_eq!(location.latitude, Some(52.52));
        assert_eq!(location.longitude, Some(-13.405));
    }

    /// The media block is read when it is there, and one of a shape this SDK
    /// does not know costs neither the size nor the digest beside it.
    #[test]
    fn extended_attributes_carry_media_and_survive_an_odd_one() {
        let node = generate_node_key().expect("generate node key");
        let read = |xattr: &str| {
            let armored = node
                .key
                .encrypt_and_sign(&node.key, xattr.as_bytes(), false, true)
                .expect("encrypt xattr");
            decrypt_xattr(&node.key, &armored)
        };

        let attrs = read(
            r#"{"Common":{"Size":1},"Media":{"Width":4032,"Height":3024,"Duration":1.5},"Camera":{"Device":"Pixel","Orientation":6}}"#,
        );
        let media = attrs.media.expect("media present");
        assert_eq!(media.width, Some(4032.0));
        assert_eq!(media.duration, Some(1.5));
        assert_eq!(attrs.camera.and_then(|c| c.orientation), Some(6.0));

        let odd = read(r#"{"Common":{"Size":1},"Media":{"Width":"wide"},"Camera":"Pixel"}"#);
        assert!(odd.media.is_none());
        assert!(odd.camera.is_none());
        assert_eq!(odd.common.and_then(|c| c.size), Some(1));
        assert!(
            read(r#"{"Common":{"Size":1},"Media":null}"#)
                .media
                .is_none()
        );
    }
}
