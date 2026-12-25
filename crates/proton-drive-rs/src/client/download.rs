//! Reading file contents.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures::stream;
use futures::stream::{StreamExt, TryStreamExt};
use proton_sdk::account::AccountClient;
use proton_sdk::crypto::{
    ContentKey, PrivateKey, VerificationKeyRing, VerificationStatus, verify_detached,
};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::NodeUid;
use proton_sdk::telemetry::TelemetryExt;

use super::{ProtonDriveClient, with_head_start};
use crate::crypto::{decrypt_extended_attributes_verified, decrypt_link_blocking};
use crate::dtos::{BlockDto, DecryptedCommonExtendedAttributes, RevisionDto, ThumbnailDto};
use crate::revision::{
    BlockTargets, MAX_CONCURRENT_BLOCK_DOWNLOADS, RevisionReader, digest_and_decrypt_block_blocking,
};
use crate::transport::rank_block_sizes;

/// A revision ready to be read: its keys unlocked and its blocks listed.
struct ResolvedRevision {
    revision_id: String,
    node_key: PrivateKey,
    content_key: ContentKey,
    revision: RevisionDto,
    blocks: Vec<BlockDto>,
}

/// How much of a revision's block table to fetch up front.
#[derive(Clone, Copy)]
enum Blocks {
    /// All of it, for a download of the whole file.
    All,
    /// The first page, for a reader: see
    /// [`RevisionTransport::reader_blocks`](crate::transport::RevisionTransport::reader_blocks).
    FirstPage,
}

impl ProtonDriveClient {
    /// Download and decrypt a file's active revision, returning its plaintext.
    pub async fn download_file(&self, uid: &NodeUid) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        self.download_file_to(uid, &mut buf).await?;
        Ok(buf)
    }

    /// Download and decrypt a file's active revision into `output`.
    ///
    /// Mirrors C# `FileDownloader` + `RevisionReader`: resolve the node key,
    /// decrypt the content key, then for each block fetch its ciphertext from
    /// block storage, decrypt it with the content session key, and write the
    /// plaintext out — accumulating the content manifest (thumbnail digests
    /// followed by per-block SHA-256 digests) for an authenticity check.
    ///
    /// Manifest-signature verification is non-fatal metadata (see
    /// `verify_manifest`): anonymous signatures verify against the node key,
    /// and named signatures resolve the author's public keys via
    /// `core/v4/keys/all` ([`AccountClient::public_keys`]). The resulting
    /// [`VerificationStatus`] is logged; a failure does not abort the download.
    pub async fn download_file_to<W: std::io::Write>(
        &self,
        uid: &NodeUid,
        output: &mut W,
    ) -> Result<()> {
        let mut timer = self.telemetry.start("download_file");
        let block_count = self.download_whole(uid, None, false, output).await?;
        timer.attr("block_count", block_count);
        timer.success();
        Ok(())
    }

    /// Download one revision of a file whole: `revision_id`, or the active one
    /// when it is `None`. Every whole-file download goes through here, so all
    /// of them fetch blocks concurrently and check the content manifest.
    /// Returns the number of content blocks.
    pub(super) async fn download_whole<W: std::io::Write>(
        &self,
        uid: &NodeUid,
        revision_id: Option<&str>,
        for_photos: bool,
        output: &mut W,
    ) -> Result<usize> {
        let ResolvedRevision {
            revision_id,
            node_key,
            content_key,
            revision,
            blocks,
        } = self
            .resolve_revision(uid, revision_id, for_photos, Blocks::All)
            .await?;

        // Manifest: thumbnail digests (ordered by type) then block digests in order.
        let mut manifest = Vec::new();
        let mut thumbnails: Vec<&ThumbnailDto> = revision.thumbnails.iter().collect();
        thumbnails.sort_by_key(|t| t.thumbnail_type);
        for thumb in thumbnails {
            if let Some(hash_b64) = &thumb.hash_digest {
                let digest = BASE64.decode(hash_b64.trim()).map_err(|e| {
                    ProtonError::invalid_operation(format!("decode thumbnail digest: {e}"))
                })?;
                manifest.extend_from_slice(&digest);
            }
        }

        let block_count = blocks.len();
        let targets = Arc::new(BlockTargets::new(
            self.revision_transport(),
            uid.clone(),
            revision_id,
            blocks,
            block_count,
        ));
        self.write_content_blocks(targets, block_count, &content_key, &mut manifest, output)
            .await?;

        verify_manifest(&self.account, &revision, &node_key, &manifest).await;
        Ok(block_count)
    }

    /// Open a seekable reader on a file's active revision.
    ///
    /// Each content block decrypts independently under the revision's content
    /// key ([`ContentKey::decrypt_block`]), so a reader can fetch just the
    /// blocks that overlap a requested range instead of the whole file — the
    /// basis for a FUSE/placeholder mount that hydrates on access.
    ///
    /// This resolves everything a read needs — link details, the ancestor chain,
    /// the node key (an S2K unlock), the content key, the block table and the
    /// per-block plaintext sizes — **once**. Subsequent
    /// [`RevisionReader::read_at`] calls cost only the block bodies they
    /// overlap. A caller that reads a file more than once (any on-demand mount:
    /// a `read(2)` is far smaller than a 4 MiB block) should hold the reader for
    /// as long as the file is open rather than calling
    /// [`download_range`](Self::download_range) per read.
    ///
    /// Block plaintext sizes come from the revision's extended attributes
    /// (`Common.BlockSizes`); absent that, blocks are assumed to be
    /// `DEFAULT_BLOCK_SIZE` with a possibly-shorter final block inferred from
    /// the recorded total size.
    ///
    /// The reader is pinned to the revision that is active now; it does not
    /// follow later revisions of the same file.
    pub async fn open_revision(&self, uid: &NodeUid) -> Result<RevisionReader> {
        self.open_revision_inner(uid, None).await
    }

    /// Open a reader on `revision_id`, or on the file's active revision when it
    /// is `None`.
    async fn open_revision_inner(
        &self,
        uid: &NodeUid,
        revision_id: Option<&str>,
    ) -> Result<RevisionReader> {
        let mut timer = self.telemetry.start("open_revision");
        let ResolvedRevision {
            revision_id,
            node_key,
            content_key,
            revision,
            blocks,
        } = self
            .resolve_revision(uid, revision_id, false, Blocks::FirstPage)
            .await?;
        let common = self.revision_attributes(&node_key, &revision).await;
        let (blocks, block_count) = self
            .revision_transport()
            .reader_blocks(
                &uid.volume_id,
                &uid.link_id,
                &revision_id,
                blocks,
                common.as_ref(),
            )
            .await?;
        timer.attr("block_count", block_count);

        let block_sizes = rank_block_sizes(common.as_ref(), &revision.id, block_count)?;

        timer.success();
        Ok(RevisionReader::new(
            self.revision_transport(),
            uid.clone(),
            revision_id,
            content_key,
            blocks,
            block_sizes,
        ))
    }

    /// Resolve what reading a revision needs: its keys and its block table, or
    /// the first page of it. `revision_id` names the revision, or `None` the file's active one.
    async fn resolve_revision(
        &self,
        uid: &NodeUid,
        revision_id: Option<&str>,
        for_photos: bool,
        wanted: Blocks,
    ) -> Result<ResolvedRevision> {
        // The block table and the link details are a round trip each, and the
        // table needs only the revision id. That is known when the caller names
        // the revision, and usually when the node was listed before.
        let expected = match revision_id {
            Some(id) => Some(id.to_string()),
            None => self.cached_active_revision(uid).await,
        };
        let (details, early) = with_head_start(
            self.get_link_details_ctx(
                &uid.volume_id,
                std::slice::from_ref(&uid.link_id),
                for_photos,
            ),
            expected,
            |id| async move { self.revision_blocks(uid, &id, wanted).await },
        )
        .await?;
        let detail = details
            .links
            .into_iter()
            .next()
            .ok_or_else(|| ProtonError::invalid_operation(format!("file {uid} not found")))?;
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
        // An explicit revision wins; otherwise pin whatever is active now.
        let revision_id = match revision_id {
            Some(id) => id.to_string(),
            None => file
                .active_revision
                .map(|r| r.id)
                .ok_or_else(|| ProtonError::invalid_operation("file has no active revision"))?,
        };

        let parent_key = self
            .resolve_parent_key_ctx(&uid.volume_id, &link, for_photos)
            .await?;
        let node_key = decrypt_link_blocking(&parent_key, &link).await?.node_key;
        let content_key = node_key.decrypt_content_key(&content_key_packet)?;

        // The server has the last word on which revision is active: a table
        // fetched for another one is dropped.
        let (revision, blocks) = match early {
            Some((id, table)) if id == revision_id => table,
            _ => self.revision_blocks(uid, &revision_id, wanted).await?,
        };

        Ok(ResolvedRevision {
            revision_id,
            node_key,
            content_key,
            revision,
            blocks,
        })
    }

    async fn revision_blocks(
        &self,
        uid: &NodeUid,
        revision_id: &str,
        wanted: Blocks,
    ) -> Result<(RevisionDto, Vec<BlockDto>)> {
        match wanted {
            Blocks::All => {
                self.fetch_revision_blocks(&uid.volume_id, &uid.link_id, revision_id)
                    .await
            }
            Blocks::FirstPage => {
                let mut revision = self
                    .revision_transport()
                    .block_page(&uid.volume_id, &uid.link_id, revision_id, 0)
                    .await?;
                let blocks = std::mem::take(&mut revision.blocks);
                Ok((revision, blocks))
            }
        }
    }

    /// Download and decrypt only the plaintext byte range `[offset, offset + length)`
    /// of a file's active revision.
    ///
    /// A one-shot convenience over [`open_revision`](Self::open_revision): it
    /// resolves the revision's keys and block table, reads the range, and drops
    /// them. Callers that issue more than one read against the same file should
    /// hold a [`RevisionReader`] instead — this call repeats the whole
    /// resolution (two API round-trips and an S2K node-key unlock) every time.
    ///
    /// The range is clamped to the file's length, so a read at or past EOF
    /// yields fewer bytes (or none).
    ///
    /// Unlike [`download_file_to`](Self::download_file_to), a partial read
    /// cannot recompute the full content manifest, so manifest-signature
    /// verification is skipped.
    pub async fn download_range(&self, uid: &NodeUid, offset: u64, length: u64) -> Result<Vec<u8>> {
        let mut timer = self.telemetry.start("download_range");
        let reader = self.open_revision(uid).await?;
        let out = reader.read_at(offset, length).await?;
        timer.attr("byte_count", out.len());
        timer.success();
        Ok(out)
    }

    /// Open a reader on a *specific* revision rather than the active one.
    ///
    /// The counterpart of [`open_revision`](Self::open_revision), which always
    /// pins the active revision. Use it to read a superseded revision's content
    /// — previewing a version before deciding whether to
    /// [`restore_revision`](Self::restore_revision) it.
    pub async fn open_revision_at(
        &self,
        file_uid: &NodeUid,
        revision_id: &str,
    ) -> Result<RevisionReader> {
        self.open_revision_inner(file_uid, Some(revision_id)).await
    }

    /// Download a specific revision's plaintext.
    ///
    /// Blocks are fetched concurrently and the content manifest is checked as in
    /// [`download_file_to`](Self::download_file_to).
    pub async fn download_revision(
        &self,
        file_uid: &NodeUid,
        revision_id: &str,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.download_revision_to(file_uid, revision_id, &mut out)
            .await?;
        Ok(out)
    }

    /// As [`download_revision`](Self::download_revision), streaming into `writer`.
    pub async fn download_revision_to<W: std::io::Write>(
        &self,
        file_uid: &NodeUid,
        revision_id: &str,
        writer: &mut W,
    ) -> Result<()> {
        let mut timer = self.telemetry.start("download_revision");
        let block_count = self
            .download_whole(file_uid, Some(revision_id), false, writer)
            .await?;
        timer.attr("block_count", block_count);
        timer.success();
        Ok(())
    }

    /// Resolve a file's own node key, unlocking it via its parent.
    pub(super) async fn file_node_key(&self, file_uid: &NodeUid) -> Result<PrivateKey> {
        let details = self
            .get_link_details(&file_uid.volume_id, std::slice::from_ref(&file_uid.link_id))
            .await?;
        let detail =
            details.links.into_iter().next().ok_or_else(|| {
                ProtonError::invalid_operation(format!("file {file_uid} not found"))
            })?;
        let parent_key = self
            .resolve_parent_key(&file_uid.volume_id, &detail.link)
            .await?;
        Ok(decrypt_link_blocking(&parent_key, &detail.link)
            .await?
            .node_key)
    }

    /// The revision's extended attributes, which say how its plaintext divides
    /// into blocks.
    ///
    /// *Verified*, which is what needs an account client and is therefore why
    /// this lives here rather than in `transport`, where
    /// [`rank_block_sizes`](crate::transport::rank_block_sizes) owns the rules
    /// of what to make of them.
    async fn revision_attributes(
        &self,
        node_key: &PrivateKey,
        revision: &RevisionDto,
    ) -> Option<DecryptedCommonExtendedAttributes> {
        match &revision.extended_attributes {
            Some(xattr) => match decrypt_extended_attributes_verified(
                &self.account,
                node_key,
                revision.signature_email.as_deref(),
                xattr,
            )
            .await
            {
                Ok((attrs, _status)) => attrs.common,
                // Distinguished from "absent" on purpose: xattrs that are
                // present but unreadable mean either a key/signature problem or
                // a schema we do not know, and both are worth seeing in a log
                // before the size falls back to inference.
                Err(e) => {
                    tracing::debug!(error = %e, "revision extended attributes did not decrypt");
                    None
                }
            },
            None => None,
        }
    }

    /// Fetch every block of a revision (paginated), returning the revision
    /// metadata plus the contiguous, index-sorted block list.
    /// Fetch every content block, decrypt it, write the plaintext to `output`
    /// and append the ciphertext digest to `manifest`.
    ///
    /// Blocks are fetched [`MAX_CONCURRENT_BLOCK_DOWNLOADS`] at a time and
    /// decrypted off-runtime, but are consumed strictly in index order: both the
    /// manifest (whose signature is checked over the concatenated digests) and
    /// `output` depend on that ordering.
    pub(super) async fn write_content_blocks<W: std::io::Write>(
        &self,
        targets: Arc<BlockTargets>,
        block_count: usize,
        content_key: &ContentKey,
        manifest: &mut Vec<u8>,
        output: &mut W,
    ) -> Result<()> {
        // Each fetch owns an `Arc` of the block table rather than borrowing it.
        // Borrowing here makes the resulting future carry a higher-ranked
        // lifetime that `tokio::spawn` rejects ("implementation of `FnOnce` is
        // not general enough") in *callers* of `download_file_to` — a downstream
        // break, not a local one, so it does not show up in this crate's own
        // build.
        let mut decrypted = stream::iter((0..block_count).map(|index| {
            let targets = targets.clone();
            let content_key = content_key.clone();
            let slots = self.block_slots();
            async move {
                // The client-wide in-flight block cap. Held across fetch and
                // decrypt, and returned to the caller so it outlives the
                // plaintext sitting in `buffered`'s queue — see
                // `RevisionReader::block_plaintext`.
                let permit = slots.acquire_owned().await.map_err(|e| {
                    ProtonError::invalid_operation(format!("block slots closed: {e}"))
                })?;
                // Goes through the block table, not a snapshot of it: a download
                // of a large file outlives its block URLs, and this re-lists the
                // revision once per expiry instead of failing the transfer.
                let ciphertext = targets.ciphertext(index).await?;
                let (digest, plaintext) =
                    digest_and_decrypt_block_blocking(content_key, ciphertext).await?;
                Ok::<_, ProtonError>((digest, plaintext, permit))
            }
        }))
        .buffered(MAX_CONCURRENT_BLOCK_DOWNLOADS);

        while let Some((digest, plaintext, _permit)) = decrypted.try_next().await? {
            output
                .write_all(&plaintext)
                .map_err(|e| ProtonError::invalid_operation(format!("write block: {e}")))?;
            manifest.extend_from_slice(&digest);
        }

        Ok(())
    }
}

/// Verify a downloaded revision's content manifest signature, returning the
/// non-fatal [`VerificationStatus`].
///
/// Mirrors C# `RevisionReader.VerifyManifestAsync`: an anonymous (empty
/// `SignatureEmail`) signer is the node key itself; a named signer is an
/// address key resolved via `core/v4/keys/all` (`account.public_keys`). A
/// failed or unverifiable signature is logged but never fatal, matching the
/// metadata-only verification policy.
pub(super) async fn verify_manifest(
    account: &AccountClient,
    revision: &RevisionDto,
    node_key: &PrivateKey,
    manifest: &[u8],
) -> VerificationStatus {
    let Some(signature) = &revision.manifest_signature else {
        tracing::debug!("revision has no manifest signature; skipping integrity check");
        return VerificationStatus::NotSigned;
    };

    let email = revision.signature_email.as_deref().unwrap_or("");
    let ring = if email.is_empty() {
        VerificationKeyRing::from_private(node_key)
    } else {
        VerificationKeyRing::from_public_keys(&account.public_keys(email).await)
    };

    let status = verify_detached(signature, manifest, &ring);
    match status {
        VerificationStatus::Ok => tracing::debug!("manifest signature verified"),
        VerificationStatus::NoVerifier => {
            tracing::warn!(email, "no verification key for manifest signature")
        }
        VerificationStatus::Failed => {
            tracing::warn!(email, "manifest signature verification failed")
        }
        VerificationStatus::NotSigned => {}
    }
    status
}
