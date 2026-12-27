//! Whether downloaded content is what its author signed.
//!
//! A revision carries one signature, over the digests of its thumbnails and its
//! blocks: the content manifest. Decrypting a block proves nothing about who
//! wrote it, because anyone can encrypt to a node's public key, the server
//! included. So the manifest is checked against the listed digests *before* any
//! content is handed out, and each block is then checked against its signed
//! digest. A range read is therefore as authentic as a whole download, at the
//! cost of one signature check per open and one SHA-256 per block.
//!
//! A failure is an error, as in Proton's own SDKs
//! (`CompletedDownloadManifestVerificationException` in C#,
//! `SignatureVerificationError` in TypeScript).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use proton_sdk::account::AccountClient;
use proton_sdk::crypto::{PrivateKey, VerificationKeyRing, VerificationStatus, verify_detached};
use proton_sdk::error::{ProtonError, Result};

use crate::dtos::{BlockDto, RevisionDto, ThumbnailDto};

/// The SHA-256 digest of each block's ciphertext, in block order, as the
/// revision's author signed them.
#[derive(Debug)]
pub(crate) struct SignedDigests(Vec<Vec<u8>>);

impl SignedDigests {
    pub(crate) fn get(&self, index: usize) -> Option<&[u8]> {
        self.0.get(index).map(Vec::as_slice)
    }

    #[cfg(test)]
    pub(crate) fn of(ciphertexts: &[&[u8]]) -> Self {
        use sha2::{Digest as _, Sha256};
        let digest = |ciphertext: &&[u8]| Sha256::digest(ciphertext).to_vec();
        Self(ciphertexts.iter().map(digest).collect())
    }
}

/// Check the manifest signature of `revision` over the digests of `blocks`.
///
/// An anonymous (empty `SignatureEmail`) signer is the node key itself; a named
/// signer is an address key from `core/v4/keys/all`. A failed key lookup is
/// returned as the transport error it is, so it can be retried.
pub(crate) async fn authenticate_revision(
    account: &AccountClient,
    revision: &RevisionDto,
    blocks: &[BlockDto],
    node_key: &PrivateKey,
) -> Result<SignedDigests> {
    let ring = match revision.signature_email.as_deref() {
        // Nothing signed, so no signer to look up.
        _ if signature(revision).is_none() => VerificationKeyRing::from_public_keys(&[]),
        Some(email) if !email.is_empty() => {
            VerificationKeyRing::from_public_keys(&account.author_keys(email).await?)
        }
        _ => VerificationKeyRing::from_private(node_key),
    };
    check_manifest(revision, blocks, &ring)
}

/// The manifest signature, which Proton sends empty when there is none.
fn signature(revision: &RevisionDto) -> Option<&str> {
    let signature = revision.manifest_signature.as_deref();
    signature.filter(|signature| !signature.is_empty())
}

fn check_manifest(
    revision: &RevisionDto,
    blocks: &[BlockDto],
    ring: &VerificationKeyRing,
) -> Result<SignedDigests> {
    let Some(signature) = signature(revision) else {
        // A Proton Docs document has no blocks and no signature. There is no
        // content to vouch for, and none is handed out.
        if blocks.is_empty() {
            return Ok(SignedDigests(Vec::new()));
        }
        return Err(refused(revision, "the content is not signed"));
    };

    let mut manifest = Vec::new();
    let mut thumbnails: Vec<&ThumbnailDto> = revision.thumbnails.iter().collect();
    thumbnails.sort_by_key(|thumbnail| thumbnail.thumbnail_type);
    for digest in thumbnails.iter().filter_map(|t| t.hash_digest.as_deref()) {
        manifest.extend_from_slice(&decode(revision, digest)?);
    }
    let mut digests = Vec::with_capacity(blocks.len());
    for block in blocks {
        let digest = block
            .hash_digest
            .as_deref()
            .ok_or_else(|| refused(revision, "a block is listed without its digest"))?;
        let digest = decode(revision, digest)?;
        manifest.extend_from_slice(&digest);
        digests.push(digest);
    }

    match verify_detached(signature, &manifest, ring) {
        VerificationStatus::Ok => Ok(SignedDigests(digests)),
        VerificationStatus::NoVerifier => Err(refused(revision, "its signer has no usable key")),
        VerificationStatus::Failed | VerificationStatus::NotSigned => Err(refused(
            revision,
            "the signature does not match the content",
        )),
    }
}

fn decode(revision: &RevisionDto, digest: &str) -> Result<Vec<u8>> {
    BASE64
        .decode(digest.trim())
        .map_err(|_| refused(revision, "a digest is malformed"))
}

fn refused(revision: &RevisionDto, why: &str) -> ProtonError {
    tracing::warn!(
        revision_id = %revision.id,
        signer = revision.signature_email.as_deref().unwrap_or(""),
        "refusing a revision: {why}"
    );
    ProtonError::Integrity(format!("revision {}: {why}", revision.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proton_sdk::crypto::generate_node_key;
    use sha2::{Digest as _, Sha256};

    fn node_key() -> PrivateKey {
        generate_node_key().unwrap().key
    }

    fn block(index: i32, ciphertext: &[u8]) -> BlockDto {
        BlockDto {
            index,
            bare_url: String::new(),
            token: String::new(),
            hash_digest: Some(BASE64.encode(Sha256::digest(ciphertext))),
        }
    }

    /// A revision of `blocks` whose manifest `signer` signed, with two
    /// thumbnails listed out of order as the server may.
    fn revision(signer: &PrivateKey, blocks: &[BlockDto]) -> RevisionDto {
        let thumbnail = |thumbnail_type: i32| ThumbnailDto {
            id: None,
            thumbnail_type,
            hash_digest: Some(BASE64.encode([thumbnail_type as u8; 32])),
        };
        let mut manifest = [[1u8; 32], [2u8; 32]].concat();
        for block in blocks {
            manifest.extend(BASE64.decode(block.hash_digest.as_ref().unwrap()).unwrap());
        }
        RevisionDto {
            id: "rev".into(),
            manifest_signature: Some(signer.sign_detached(&manifest).unwrap()),
            signature_email: None,
            extended_attributes: None,
            thumbnails: vec![thumbnail(2), thumbnail(1)],
            blocks: Vec::new(),
        }
    }

    fn is_refused(result: Result<SignedDigests>) -> bool {
        matches!(result, Err(ProtonError::Integrity(_)))
    }

    #[test]
    fn signed_content_is_accepted_with_its_digests() {
        let key = node_key();
        let blocks = [block(1, b"one"), block(2, b"two")];
        let ring = VerificationKeyRing::from_private(&key);
        let digests = check_manifest(&revision(&key, &blocks), &blocks, &ring).unwrap();
        assert_eq!(digests.get(1), Some(Sha256::digest(b"two").as_slice()));
        assert_eq!(digests.get(2), None);
    }

    #[test]
    fn a_replaced_dropped_or_reordered_block_is_refused() {
        let key = node_key();
        let ring = VerificationKeyRing::from_private(&key);
        let signed = revision(&key, &[block(1, b"one"), block(2, b"two")]);
        for listed in [
            vec![block(1, b"one"), block(2, b"evil")],
            vec![block(1, b"one")],
            vec![],
            vec![block(1, b"two"), block(2, b"one")],
        ] {
            assert!(is_refused(check_manifest(&signed, &listed, &ring)));
        }
    }

    #[test]
    fn another_signer_no_key_or_no_signature_is_refused() {
        let key = node_key();
        let blocks = [block(1, b"one")];
        let ring = VerificationKeyRing::from_private(&key);
        let forged = revision(&node_key(), &blocks);
        assert!(is_refused(check_manifest(&forged, &blocks, &ring)));

        let signed = revision(&key, &blocks);
        let nobody = VerificationKeyRing::from_public_keys(&[]);
        assert!(is_refused(check_manifest(&signed, &blocks, &nobody)));

        for nothing in [None, Some(String::new())] {
            let mut unsigned = revision(&key, &blocks);
            unsigned.manifest_signature = nothing;
            assert!(is_refused(check_manifest(&unsigned, &blocks, &ring)));
            // A Proton Docs document: nothing signed, and nothing to hand out.
            assert!(check_manifest(&unsigned, &[], &ring).is_ok());
        }
    }

    #[test]
    fn a_block_without_a_digest_is_refused() {
        let key = node_key();
        let ring = VerificationKeyRing::from_private(&key);
        let signed = revision(&key, &[block(1, b"one")]);
        let mut bare = block(1, b"one");
        bare.hash_digest = None;
        assert!(is_refused(check_manifest(&signed, &[bare], &ring)));
    }
}
