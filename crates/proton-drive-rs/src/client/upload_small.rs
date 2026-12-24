//! The single-request upload of a small file.

use std::io::Read;
use std::sync::atomic::Ordering;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use proton_sdk::api::ResponseCode;
use proton_sdk::crypto::{ContentKey, PrivateKey, generate_node_key, generate_node_key_aead};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::NodeUid;
use proton_sdk::telemetry::TelemetryExt;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::nodes::is_proton_document;
use super::upload::{SealedUpload, read_full_block};
use super::upload_blocks::{assemble_manifest, verification_token};
use super::{ProtonDriveClient, hmac_sha256};
use crate::crypto::decrypt_link_blocking;
use crate::dtos::{
    CommonExtendedAttributes, ExtendedAttributes, FileContentDigests, LinkDetailsDto,
    SmallFileUploadMetadataRequest, SmallRevisionUploadMetadataRequest, SmallUploadResponse,
};
use crate::node::Thumbnail;
use crate::timestamp::{ModificationTime, format_modification_time};

/// Maximum encrypted multipart size accepted by the atomic upload endpoint.
const SMALL_UPLOAD_SIZE_LIMIT: usize = 128 * 1024;

/// The file's keys and active revision, for a small revision upload.
pub(super) struct SmallRevisionKeys {
    current_revision_id: String,
    node_key: PrivateKey,
    content_key: ContentKey,
    content_key_packet: Vec<u8>,
    email: String,
    signing_key: PrivateKey,
}

/// The parts of a small upload that do not depend on whether it makes a file
/// or a revision.
struct SmallUploadBody {
    manifest_signature: String,
    encrypted_signature: Option<String>,
    verification_token: Option<String>,
    extended_attributes: String,
    /// `ContentBlock` (absent for an empty file), then one
    /// `ThumbnailBlockType_{type}` per thumbnail, in type order.
    parts: Vec<(String, Vec<u8>)>,
}

impl ProtonDriveClient {
    /// Create `name` under `parent_uid` and seal its only revision in one
    /// request (`POST v2/volumes/{vid}/files/small`). The content block and the
    /// thumbnails travel in the same multipart body. Mirrors C#
    /// `SmallRevisionUploadBackend` for a new file.
    ///
    /// The request is not idempotent, so it is never sent twice: a lost reply
    /// leaves the caller not knowing whether the file exists (see
    /// [`small_upload_should_fall_back`]).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn upload_small_file(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        media_type: &str,
        contents: &[u8],
        thumbnails: &[Thumbnail],
        modification_time: Option<ModificationTime>,
        aead: bool,
    ) -> Result<SealedUpload> {
        let mut timer = self.telemetry.start("upload_file");
        timer.attr("backend", "small");
        timer.attr("aead", aead);
        let parent_key = self.folder_node_key(parent_uid).await?;
        let parent_hash_key = self.parent_hash_key(parent_uid, &parent_key).await?;
        let (_address_id, email, signing_key) = self.membership_address().await?;
        // As in `create_file_draft`: an AEAD file gets a v6 node key, so its v6
        // content-key PKESK has a matching recipient.
        let (node, content_key) = if aead {
            (generate_node_key_aead()?, ContentKey::generate_aead())
        } else {
            (generate_node_key()?, ContentKey::generate())
        };

        let encrypted_name =
            parent_key.encrypt_and_sign(&signing_key, name.as_bytes(), true, false)?;
        let name_hash = hex::encode(hmac_sha256(&parent_hash_key, name.as_bytes()));
        let passphrase = parent_key.encrypt(&node.passphrase)?;
        let passphrase_signature = signing_key.sign_detached(&node.passphrase)?;
        let content_key_packet = content_key.to_packet(&node.key)?;
        let content_key_signature = node.key.sign_detached(&content_key.export()?)?;
        let body = small_upload_body(
            &content_key,
            &node.key,
            &signing_key,
            &content_key_packet,
            contents,
            thumbnails,
            modification_time,
        )?;
        let metadata = SmallFileUploadMetadataRequest {
            name: encrypted_name,
            name_hash,
            parent_link_id: parent_uid.link_id.clone(),
            passphrase,
            passphrase_signature,
            key: node.locked_armored,
            media_type: media_type.to_owned(),
            content_key_packet: BASE64.encode(content_key_packet),
            content_key_signature,
            manifest_signature: body.manifest_signature,
            checksum_verified: false,
            signature_email: email,
            content_block_verification_token: body.verification_token,
            extended_attributes: body.extended_attributes,
            photo: None,
            content_block_encrypted_signature: body.encrypted_signature,
        };
        let path = format!("v2/volumes/{}/files/small", parent_uid.volume_id);
        let response: SmallUploadResponse = self
            .http
            .post_multipart(&path, &metadata, &body.parts)
            .await?;
        timer.attr("size", contents.len());
        timer.success();
        Ok(SealedUpload {
            node_uid: NodeUid::new(parent_uid.volume_id.clone(), response.link_id),
            revision_id: response.revision_id,
        })
    }

    /// How many content bytes a small upload can take next to `thumbnails`,
    /// or `None` when this upload should not try one: small uploads are off,
    /// the thumbnails alone use up the budget, or `intended_size` says the file
    /// is bigger (or is not a size).
    pub(super) fn small_upload_budget(
        &self,
        intended_size: i64,
        thumbnails: &[Thumbnail],
    ) -> Option<usize> {
        if !self.small_file_upload.load(Ordering::Relaxed) {
            return None;
        }
        let budget = small_upload_content_budget(thumbnails)?;
        let intended = usize::try_from(intended_size).ok()?;
        (intended <= budget).then_some(budget)
    }

    /// The file's keys and active revision, which a small revision upload
    /// needs before it can build its request.
    pub(super) async fn small_revision_keys(
        &self,
        file_uid: &NodeUid,
    ) -> Result<SmallRevisionKeys> {
        let detail = self.file_link_detail(file_uid).await?;
        self.small_revision_keys_from(file_uid, detail).await
    }

    /// The link of `file_uid`, read once, for a revision upload.
    ///
    /// Refuses a Proton Docs document or sheet: its content lives outside the
    /// revision, and a revision of file bytes over it would destroy it. Every
    /// revision upload reads the link first, so the check costs no request.
    pub(super) async fn file_link_detail(&self, file_uid: &NodeUid) -> Result<LinkDetailsDto> {
        let details = self
            .get_link_details(&file_uid.volume_id, std::slice::from_ref(&file_uid.link_id))
            .await?;
        let detail =
            details.links.into_iter().next().ok_or_else(|| {
                ProtonError::invalid_operation(format!("file {file_uid} not found"))
            })?;
        if detail
            .file
            .as_ref()
            .is_some_and(|file| is_proton_document(&file.media_type))
        {
            return Err(ProtonError::invalid_operation(
                "this is a Proton Docs document; edit it in the browser",
            ));
        }
        Ok(detail)
    }

    /// [`small_revision_keys`](Self::small_revision_keys) from the file's link
    /// as already read.
    pub(super) async fn small_revision_keys_from(
        &self,
        file_uid: &NodeUid,
        detail: LinkDetailsDto,
    ) -> Result<SmallRevisionKeys> {
        let file = detail.file.ok_or_else(|| {
            ProtonError::invalid_operation(format!("node {file_uid} is not a file"))
        })?;
        let content_key_packet = BASE64
            .decode(
                file.content_key_packet
                    .ok_or_else(|| {
                        ProtonError::invalid_operation("file is missing its content key packet")
                    })?
                    .trim(),
            )
            .map_err(|e| {
                ProtonError::invalid_operation(format!("decode content key packet: {e}"))
            })?;
        let current_revision_id = file
            .active_revision
            .map(|revision| revision.id)
            .ok_or_else(|| ProtonError::invalid_operation("file has no active revision"))?;
        let parent_key = self
            .resolve_parent_key(&file_uid.volume_id, &detail.link)
            .await?;
        let node_key = decrypt_link_blocking(&parent_key, &detail.link)
            .await?
            .node_key;
        let content_key = node_key.decrypt_content_key(&content_key_packet)?;
        let (_address_id, email, signing_key) = self.membership_address().await?;
        Ok(SmallRevisionKeys {
            current_revision_id,
            node_key,
            content_key,
            content_key_packet,
            email,
            signing_key,
        })
    }

    /// Add a revision to `file_uid` and seal it in one request
    /// (`POST v2/volumes/{vid}/files/{lid}/revisions/small`). The content key is
    /// the file's own, so the revision is AEAD exactly when the file is. Like
    /// [`upload_small_file`](Self::upload_small_file), it is never sent twice.
    pub(super) async fn upload_small_revision(
        &self,
        file_uid: &NodeUid,
        keys: SmallRevisionKeys,
        contents: &[u8],
        thumbnails: &[Thumbnail],
        modification_time: Option<ModificationTime>,
    ) -> Result<SealedUpload> {
        let mut timer = self.telemetry.start("upload_new_revision");
        timer.attr("backend", "small");
        let body = small_upload_body(
            &keys.content_key,
            &keys.node_key,
            &keys.signing_key,
            &keys.content_key_packet,
            contents,
            thumbnails,
            modification_time,
        )?;
        let metadata = SmallRevisionUploadMetadataRequest {
            current_revision_id: keys.current_revision_id,
            manifest_signature: body.manifest_signature,
            checksum_verified: false,
            signature_email: keys.email,
            content_block_encrypted_signature: body.encrypted_signature,
            content_block_verification_token: body.verification_token,
            extended_attributes: body.extended_attributes,
        };
        let path = format!(
            "v2/volumes/{}/files/{}/revisions/small",
            file_uid.volume_id, file_uid.link_id
        );
        let response: SmallUploadResponse = self
            .http
            .post_multipart(&path, &metadata, &body.parts)
            .await?;
        // As after a seal: the cached node still names the revision this one
        // replaced.
        if let Err(error) = self.entities.remove_node(file_uid).await {
            tracing::warn!(%error, "could not drop the cached node after a small revision");
        }
        timer.attr("size", contents.len());
        timer.success();
        Ok(SealedUpload {
            node_uid: file_uid.clone(),
            revision_id: response.revision_id,
        })
    }
}

/// Whether `plaintext_size` bytes of content and thumbnails fit one small
/// upload: upstream budgets 10% encryption overhead against the endpoint's
/// 128 KiB limit, so the plaintext times 1.1 must stay under it.
#[cfg(test)]
fn small_upload_applicable(plaintext_size: usize) -> bool {
    plaintext_size.saturating_mul(11) < SMALL_UPLOAD_SIZE_LIMIT * 10
}

/// The most content bytes a small upload can carry next to `thumbnails`, or
/// `None` when the thumbnails alone do not fit. Upstream counts the thumbnails
/// in the same budget (`RevisionUploadBackendFactory.GetTotalPlaintextSize`).
fn small_upload_content_budget(thumbnails: &[Thumbnail]) -> Option<usize> {
    let total = (SMALL_UPLOAD_SIZE_LIMIT * 10 - 1) / 11;
    let thumbnails: usize = thumbnails.iter().map(|t| t.content.len()).sum();
    total.checked_sub(thumbnails)
}

/// Read up to `budget + 1` bytes of `reader`: all of it when it fits the
/// budget, and one byte more than fits when it does not.
pub(super) fn read_ahead<R: Read>(reader: &mut R, budget: usize) -> Result<Vec<u8>> {
    let mut ahead = vec![0u8; budget + 1];
    let n = read_full_block(reader, &mut ahead)?;
    ahead.truncate(n);
    Ok(ahead)
}

/// Encrypt and sign one small upload's content block, thumbnails and extended
/// attributes. The manifest is the thumbnails' digests in type order, then the
/// content block's, as on the block path. Mirrors C#
/// `SmallRevisionUploadBackend` and `FilesApiClient.BuildSmallUploadContent`.
fn small_upload_body(
    content_key: &ContentKey,
    node_key: &PrivateKey,
    signing_key: &PrivateKey,
    content_key_packet: &[u8],
    contents: &[u8],
    thumbnails: &[Thumbnail],
    modification_time: Option<ModificationTime>,
) -> Result<SmallUploadBody> {
    let mut parts = Vec::with_capacity(1 + thumbnails.len());
    let (block_sizes, content_digests, encrypted_signature, verification_token) =
        if contents.is_empty() {
            (Vec::new(), Vec::new(), None, None)
        } else {
            let ciphertext = content_key.encrypt_block(contents)?;
            let digest: [u8; 32] = Sha256::digest(&ciphertext).into();
            let encrypted_signature =
                node_key.encrypt(signing_key.sign_detached(contents)?.as_bytes())?;
            let code_start = content_key_packet.len().checked_sub(32).ok_or_else(|| {
                ProtonError::invalid_operation("content key packet has no verification code")
            })?;
            let token = verification_token(&content_key_packet[code_start..], &ciphertext);
            parts.push(("ContentBlock".to_owned(), ciphertext));
            (
                vec![contents.len() as i32],
                vec![(1, digest)],
                Some(encrypted_signature),
                Some(BASE64.encode(token)),
            )
        };

    let mut sorted: Vec<&Thumbnail> = thumbnails.iter().collect();
    sorted.sort_by_key(|t| t.thumbnail_type);
    let mut thumbnail_digests = Vec::with_capacity(sorted.len());
    for thumbnail in sorted {
        let ciphertext = content_key.encrypt_thumbnail(signing_key, &thumbnail.content)?;
        thumbnail_digests.push(Sha256::digest(&ciphertext).into());
        parts.push((
            format!("ThumbnailBlockType_{}", thumbnail.thumbnail_type.as_i32()),
            ciphertext,
        ));
    }
    let manifest = assemble_manifest(&thumbnail_digests, content_digests);

    let extended_attributes = ExtendedAttributes {
        common: CommonExtendedAttributes {
            size: Some(contents.len() as i64),
            modification_time: modification_time.map(format_modification_time),
            block_sizes: Some(block_sizes),
            digests: Some(FileContentDigests {
                sha1: hex::encode(Sha1::digest(contents)),
            }),
        },
        ..ExtendedAttributes::default()
    };
    let extended_attributes = node_key.encrypt_and_sign(
        signing_key,
        &serde_json::to_vec(&extended_attributes)?,
        false,
        true,
    )?;
    Ok(SmallUploadBody {
        manifest_signature: signing_key.sign_detached(&manifest)?,
        encrypted_signature,
        verification_token,
        extended_attributes,
        parts,
    })
}

/// Whether a failed one-request small upload should be retried on the regular
/// block path.
///
/// Upstream (C# `SmallFileUploadFallback`) falls back on exactly three
/// conditions: the endpoint declaring itself not applicable, a node of the same
/// name already existing, and a revision-draft conflict. The Proton API reports
/// the latter two as the same envelope code, `AlreadyExists` (2500), which the
/// regular path then resolves — it knows how to delete a stale draft of ours and
/// retry (`create_file_draft` / `create_revision_draft`), while the small
/// endpoint is one shot and cannot.
///
/// Everything else propagates. A small upload is **not** idempotent: its single
/// request creates the node, uploads the block and seals the revision together,
/// so replaying it on a rate limit (429), a failed dependency (424), a 5xx or a
/// dropped connection risks a duplicate file. Those are the caller's to retry,
/// with the same knowledge of what already landed.
pub(super) fn small_upload_should_fall_back(error: &ProtonError) -> bool {
    matches!(error, ProtonError::Api(e) if e.code == ResponseCode::AlreadyExists)
}

#[cfg(test)]
mod tests {
    use super::{
        read_ahead, small_upload_applicable, small_upload_body, small_upload_content_budget,
        small_upload_should_fall_back,
    };
    use proton_sdk::api::ResponseCode;
    use proton_sdk::error::{ProtonApiError, ProtonError};

    #[test]
    fn small_upload_respects_encryption_overhead_budget() {
        assert!(small_upload_applicable(0));
        assert!(small_upload_applicable(119_156));
        assert!(!small_upload_applicable(119_157));
        assert!(!small_upload_applicable(usize::MAX));
    }

    fn thumbnail(
        thumbnail_type: crate::node::ThumbnailType,
        size: usize,
    ) -> crate::node::Thumbnail {
        crate::node::Thumbnail {
            thumbnail_type,
            content: vec![7; size],
        }
    }

    #[test]
    fn thumbnails_count_against_the_small_upload_budget() {
        use crate::node::ThumbnailType;
        assert_eq!(small_upload_content_budget(&[]), Some(119_156));
        assert!(small_upload_applicable(
            small_upload_content_budget(&[]).unwrap()
        ));
        let thumbnails = [
            thumbnail(ThumbnailType::Thumbnail, 10_000),
            thumbnail(ThumbnailType::Preview, 50_000),
        ];
        assert_eq!(small_upload_content_budget(&thumbnails), Some(59_156));
        let too_big = [thumbnail(ThumbnailType::Preview, 119_157)];
        assert_eq!(small_upload_content_budget(&too_big), None);
    }

    #[test]
    fn read_ahead_takes_a_whole_small_reader_and_one_byte_past_the_budget_of_a_big_one() {
        use std::io::{Cursor, Read};
        let small = vec![1u8; 100];
        let mut reader = Cursor::new(small.clone());
        assert_eq!(read_ahead(&mut reader, 100).unwrap(), small);

        let big: Vec<u8> = (0..=255).cycle().take(1_000).collect();
        let mut reader = Cursor::new(big.clone());
        let ahead = read_ahead(&mut reader, 100).unwrap();
        assert_eq!(ahead.len(), 101);
        // What the block path is then given is the whole file, in order.
        let mut rest = Vec::new();
        Cursor::new(ahead)
            .chain(reader)
            .read_to_end(&mut rest)
            .unwrap();
        assert_eq!(rest, big);
    }

    #[test]
    fn a_small_upload_body_carries_the_block_then_the_thumbnails_in_type_order() {
        use crate::node::ThumbnailType;
        use proton_sdk::crypto::{ContentKey, generate_node_key, generate_node_key_aead};
        for aead in [false, true] {
            let (node, content_key) = if aead {
                (
                    generate_node_key_aead().unwrap(),
                    ContentKey::generate_aead(),
                )
            } else {
                (generate_node_key().unwrap(), ContentKey::generate())
            };
            let packet = content_key.to_packet(&node.key).unwrap();
            let thumbnails = [
                thumbnail(ThumbnailType::Preview, 300),
                thumbnail(ThumbnailType::Thumbnail, 200),
            ];
            let body = small_upload_body(
                &content_key,
                &node.key,
                &node.key,
                &packet,
                b"small file",
                &thumbnails,
                None,
            )
            .unwrap();
            let names: Vec<&str> = body.parts.iter().map(|(name, _)| name.as_str()).collect();
            assert_eq!(
                names,
                [
                    "ContentBlock",
                    "ThumbnailBlockType_1",
                    "ThumbnailBlockType_2"
                ]
            );
            assert_eq!(
                &content_key.decrypt_block(&body.parts[0].1).unwrap()[..],
                b"small file"
            );
            assert_eq!(
                content_key.decrypt_thumbnail(&body.parts[1].1).unwrap(),
                vec![7; 200]
            );
            assert_eq!(
                content_key.decrypt_thumbnail(&body.parts[2].1).unwrap(),
                vec![7; 300]
            );
            assert!(body.verification_token.is_some());
            assert!(body.encrypted_signature.is_some());
        }
    }

    #[test]
    fn an_empty_small_upload_sends_no_content_block() {
        use proton_sdk::crypto::{ContentKey, generate_node_key};
        let node = generate_node_key().unwrap();
        let content_key = ContentKey::generate();
        let packet = content_key.to_packet(&node.key).unwrap();
        let body =
            small_upload_body(&content_key, &node.key, &node.key, &packet, b"", &[], None).unwrap();
        assert!(body.parts.is_empty());
        assert!(body.verification_token.is_none());
        assert!(body.encrypted_signature.is_none());
    }

    fn api_error(code: ResponseCode, http_status: u16) -> ProtonError {
        ProtonError::Api(ProtonApiError {
            code,
            http_status,
            message: String::new(),
            details: None,
        })
    }

    /// The one condition the regular block path can resolve and the one-request
    /// endpoint cannot: a name/draft conflict, which the block path clears by
    /// deleting our own stale draft.
    #[test]
    fn a_name_or_draft_conflict_falls_back_to_the_block_path() {
        assert!(small_upload_should_fall_back(&api_error(
            ResponseCode::AlreadyExists,
            422
        )));
    }

    /// A small upload is not idempotent, so a transient failure must not be
    /// replayed by us — it could duplicate the file.
    #[test]
    fn transient_failures_do_not_fall_back() {
        for (status, code) in [
            (429, ResponseCode::TooManyRequests),
            (424, ResponseCode::Unknown),
            (503, ResponseCode::ServiceUnavailable),
            (422, ResponseCode::InsufficientQuota),
        ] {
            assert!(
                !small_upload_should_fall_back(&api_error(code, status)),
                "http {status} should not fall back"
            );
        }
        assert!(!small_upload_should_fall_back(
            &ProtonError::invalid_operation("bug")
        ));
    }
}
