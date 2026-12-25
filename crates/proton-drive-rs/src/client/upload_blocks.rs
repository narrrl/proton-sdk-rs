//! Encrypting and uploading the content blocks of a draft.

use std::collections::VecDeque;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use futures::stream::{FuturesOrdered, FuturesUnordered, StreamExt};
use proton_sdk::api::ResponseCode;
use proton_sdk::crypto::{ContentKey, PrivateKey};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::http::ApiHttpClient;
use proton_sdk::ids::{AddressId, LinkId, VolumeId};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError, mpsc};

use super::ProtonDriveClient;
use super::upload::read_full_block;
use super::upload_drafts::RevisionDraft;
use crate::dtos::{
    BlockCreationRequest, BlockUploadPreparationRequest, BlockUploadPreparationResponse,
    BlockUploadTarget, BlockVerificationInputResponse, BlockVerifier, CameraExtendedAttributes,
    CommonExtendedAttributes, ExtendedAttributes, FileContentDigests, LocationExtendedAttributes,
    MediaExtendedAttributes, PhotosAttributesDto, RevisionUpdateRequest, ThumbnailCreationRequest,
};
use crate::node::{PhotoLocation, PhotoMedia, Thumbnail};
use crate::timestamp::{ModificationTime, format_modification_time};
use crate::transport::DEFAULT_BLOCK_SIZE;

/// Content blocks uploaded concurrently within a single file.
///
/// Matches the TypeScript SDK's `MAX_UPLOADING_BLOCKS`
/// (`internal/upload/streamUploader.ts`); C#'s shared transfer queue depth is 6
/// (`ProtonDriveClient.DefaultDegreeOfBlockTransferParallelism`).
const MAX_CONCURRENT_BLOCK_UPLOADS: usize = 5;

/// Content blocks encrypted concurrently within a single file.
///
/// Reading, SHA-1 and the size bookkeeping stay strictly in block order; only
/// the per-block PGP work fans out, onto the blocking pool. TS encrypts one
/// block at a time (`internal/upload/encryptBlocks.ts`) and relies on buffering
/// alone, which is enough there because the crypto is native; here a single
/// core's rPGP throughput is comparable to a fast link, so one in-flight encrypt
/// becomes the ceiling on exactly the machines that could otherwise saturate it.
///
/// Kept below the client-wide permit pool alongside the buffer, the blocks
/// waiting for a free upload and the upload window (`3 + 3 + 3 + 5 < 16`), so a
/// lone upload leaves room for a download.
const MAX_CONCURRENT_BLOCK_ENCRYPTS: usize = 3;

/// Encrypted blocks allowed to wait between the encryptor and the uploader.
///
/// TypeScript buffers 15 (`MAX_BUFFERED_BLOCKS`); ours is much lower because a
/// buffered block also holds one of the client-wide in-flight block permits,
/// which are shared with downloads.
///
/// This is also how many blocks one token request covers. Their targets are
/// asked for while the blocks before them are still being stored.
const MAX_BUFFERED_UPLOAD_BLOCKS: usize = 3;

/// Attempts per block upload before the whole upload fails (TS
/// `MAX_BLOCK_UPLOAD_RETRIES`). Retries here are *above* the HTTP client's own
/// retry policy: they cover an expired upload token, which can only be fixed by
/// re-preparing the block.
const MAX_BLOCK_UPLOAD_ATTEMPTS: usize = 3;

/// Outcome of writing every content block of a revision: the content manifest
/// (concatenated ciphertext SHA-256 digests, in index order) plus the metadata
/// the sealing step records in the revision's extended attributes.
pub(crate) struct BlockWriteResult {
    pub(crate) manifest: Vec<u8>,
    pub(crate) block_sizes: Vec<i32>,
    pub(crate) total_size: i64,
    pub(super) sha1_hex: String,
}

/// One encrypted content block on its way to storage, as handed from the
/// encryptor to the uploader.
///
/// It carries its own [`BlockCreationRequest`] because that is what re-minting
/// an expired upload token needs, and the client-wide in-flight block permit,
/// which is released only once the ciphertext has been stored.
struct PreparedBlock {
    ciphertext: Bytes,
    /// SHA-256 of the ciphertext — this block's manifest entry.
    digest: [u8; 32],
    request: BlockCreationRequest,
    permit: OwnedSemaphorePermit,
}

/// A thumbnail encrypted and ready to ride the first block-token request.
struct EncryptedThumbnail {
    thumbnail_type: i32,
    ciphertext: Bytes,
    /// SHA-256 of the ciphertext — this thumbnail's manifest entry.
    digest: [u8; 32],
    request: ThumbnailCreationRequest,
}

/// One blob to store: a content block or a thumbnail, with the target the
/// server issued for it.
struct UploadJob {
    /// Block index, or `None` for a thumbnail (thumbnails contribute their
    /// digest to the manifest up front, not through the upload result).
    index: Option<i32>,
    ciphertext: Bytes,
    digest: [u8; 32],
    /// The block's creation request, for re-minting an expired token. `None` for
    /// thumbnails: the API only issues their tokens with the first block
    /// request, so there is nothing to re-request them with (TS says the same).
    request: Option<BlockCreationRequest>,
    target: BlockUploadTarget,
    permit: Option<OwnedSemaphorePermit>,
}

/// The ids a block upload needs to (re-)prepare a block.
///
/// Owned rather than borrowed from the [`RevisionDraft`] so an upload future
/// never carries a lifetime — a borrowed one would make callers of
/// `upload_file_from` unspawnable (see `tests/spawnable.rs`).
#[derive(Clone)]
struct UploadContext {
    address_id: Option<AddressId>,
    volume_id: VolumeId,
    link_id: LinkId,
    revision_id: String,
}

impl UploadContext {
    fn from_draft(draft: &RevisionDraft) -> Self {
        Self {
            address_id: draft.address_id.clone(),
            volume_id: draft.volume_id.clone(),
            link_id: draft.link_id.clone(),
            revision_id: draft.revision_id.clone(),
        }
    }
}

/// What a photo upload adds to the extended attributes of any other file.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PhotoClaims {
    pub(crate) location: Option<PhotoLocation>,
    pub(crate) media: Option<PhotoMedia>,
}

impl PhotoClaims {
    /// The attributes with these claims and nothing under `Common`.
    pub(crate) fn into_attributes(self) -> ExtendedAttributes {
        ExtendedAttributes {
            common: CommonExtendedAttributes::default(),
            location: self.location.map(|location| LocationExtendedAttributes {
                latitude: location.latitude,
                longitude: location.longitude,
            }),
            media: self.media.map(|media| MediaExtendedAttributes {
                width: media.width,
                height: media.height,
                duration: media.duration,
            }),
            camera: self
                .media
                .and_then(|media| media.orientation)
                .map(|orientation| CameraExtendedAttributes { orientation }),
        }
    }
}

/// Encrypts, stores and seals revision content over one HTTP client.
///
/// Holds nothing tied to an account, so both [`ProtonDriveClient`] and a
/// public link visitor (whose client is rooted at `drive/unauth/`) upload
/// through it: every path it calls is relative to that root.
#[derive(Clone)]
pub(crate) struct BlockPipeline {
    pub(crate) http: ApiHttpClient,
    pub(crate) block_slots: Arc<Semaphore>,
}

impl BlockPipeline {
    /// Seal a draft revision: PUT a signed content manifest plus encrypted +
    /// signed extended attributes, making the revision active.
    pub(crate) async fn seal(
        &self,
        draft: &RevisionDraft,
        written: &BlockWriteResult,
        modification_time: Option<ModificationTime>,
        photos_attributes: Option<PhotosAttributesDto>,
        claims: PhotoClaims,
    ) -> Result<()> {
        let manifest_signature = draft.signing_key.sign_detached(&written.manifest)?;

        let extended_attributes = ExtendedAttributes {
            common: CommonExtendedAttributes {
                size: Some(written.total_size),
                modification_time: modification_time.map(format_modification_time),
                block_sizes: Some(written.block_sizes.clone()),
                digests: Some(FileContentDigests {
                    sha1: written.sha1_hex.clone(),
                }),
            },
            ..claims.into_attributes()
        };
        let xattr_json = serde_json::to_vec(&extended_attributes)
            .map_err(|e| ProtonError::invalid_operation(format!("serialize xattr: {e}")))?;
        let encrypted_xattr =
            draft
                .node_key
                .encrypt_and_sign(&draft.signing_key, &xattr_json, false, true)?;

        let seal_request = RevisionUpdateRequest {
            manifest_signature,
            signature_address: draft.email.clone(),
            checksum_verified: false,
            extended_attributes: Some(encrypted_xattr),
            photos_attributes,
        };
        let seal_path = format!(
            "v2/volumes/{}/files/{}/revisions/{}",
            draft.volume_id, draft.link_id, draft.revision_id
        );
        let _: proton_sdk::api::ApiResponse = self.http.put(&seal_path, &seal_request).await?;
        Ok(())
    }

    /// Encrypt, sign, verify and upload every content block of a draft revision,
    /// accumulating the content manifest and extended-attribute metadata.
    ///
    /// Two halves run concurrently, mirroring the TypeScript SDK's
    /// `internal/upload/streamUploader.ts`: an **encryptor** reads the plaintext
    /// block by block and hands encrypted blocks to an **uploader** over a
    /// bounded channel; the uploader asks for upload tokens for every block that
    /// is ready (one `POST blocks` per batch, thumbnails riding the first one)
    /// and pushes up to [`MAX_CONCURRENT_BLOCK_UPLOADS`] of them at a time.
    ///
    /// Both halves stay on *this* task: `reader` is only `Read + Send`, never
    /// `'static` (`upload_file` hands in a `&[u8]`), so it cannot move into a
    /// spawned task. Only the CPU-bound per-block crypto is offloaded, via
    /// `spawn_blocking`.
    ///
    /// As in TS the upload window slides: a block starts as soon as an earlier
    /// one is stored, and the next tokens are requested before they are needed.
    ///
    /// Thumbnail digests lead the manifest in `ThumbnailType` order and content
    /// digests follow in block-index order — the layout the download path
    /// verifies, unchanged even though blocks now reach storage out of order
    /// (each block carries its index on the wire). SHA-1, block sizes and the
    /// total-size counter are folded by the encryptor, in order. An empty reader
    /// yields zero content blocks (an empty file).
    pub(crate) async fn write_blocks<R: Read + Send>(
        &self,
        draft: &RevisionDraft,
        mut reader: R,
        mut thumbnails: Vec<Thumbnail>,
    ) -> Result<BlockWriteResult> {
        // Confirm the verification input matches our node/content key.
        let verification_code = self
            .fetch_verification_code(
                &draft.volume_id,
                &draft.link_id,
                &draft.revision_id,
                &draft.node_key,
            )
            .await?;

        // Thumbnails are encrypted up front, in type order: the API only issues
        // thumbnail upload tokens with the *first* block-token request (TS
        // `requestAndInitiateUpload`), and they are tiny enough that encrypting
        // them inline costs nothing.
        thumbnails.sort_by_key(|t| t.thumbnail_type);
        let encrypted_thumbnails = thumbnails
            .iter()
            .map(|thumbnail| encrypt_thumbnail_block(draft, thumbnail))
            .collect::<Result<Vec<_>>>()?;
        let thumbnail_digests: Vec<[u8; 32]> =
            encrypted_thumbnails.iter().map(|t| t.digest).collect();

        let (tx, rx) = mpsc::channel(MAX_BUFFERED_UPLOAD_BLOCKS);
        let (written, content_digests) = tokio::try_join!(
            self.encrypt_content_blocks(draft, &mut reader, &verification_code, tx),
            self.upload_prepared_blocks(UploadContext::from_draft(draft), rx, encrypted_thumbnails),
        )?;
        let (block_sizes, total_size, sha1_hex) = written;

        if content_digests.len() != block_sizes.len() {
            return Err(ProtonError::invalid_operation(format!(
                "upload stored {} of {} content blocks",
                content_digests.len(),
                block_sizes.len()
            )));
        }

        Ok(BlockWriteResult {
            manifest: assemble_manifest(&thumbnail_digests, content_digests),
            block_sizes,
            total_size,
            sha1_hex,
        })
    }

    /// Read `reader` one [`DEFAULT_BLOCK_SIZE`] block at a time, encrypt and sign
    /// each block off the runtime, and hand it to the uploader over `tx`.
    ///
    /// Returns the per-block plaintext sizes, the total plaintext size and the
    /// hex SHA-1 of the whole plaintext — all folded as each block is *read*,
    /// which is why reading stays sequential. The PGP half of each block runs on
    /// the blocking pool, [`MAX_CONCURRENT_BLOCK_ENCRYPTS`] at a time, and blocks
    /// leave in index order regardless of which finishes first
    /// ([`FuturesOrdered`]) — not for the uploader's sake, which indexes blocks
    /// on the wire anyway, but so a stall cannot reorder the channel.
    async fn encrypt_content_blocks<R: Read + Send>(
        &self,
        draft: &RevisionDraft,
        reader: &mut R,
        verification_code: &[u8],
        tx: mpsc::Sender<PreparedBlock>,
    ) -> Result<(Vec<i32>, i64, String)> {
        let mut block_sizes = Vec::new();
        let mut sha1 = Sha1::new();
        let mut total_size: i64 = 0;

        // Block indices are 1-based (C# `blockNumber = i + 1`).
        let mut index = 1_i32;
        let mut reader_drained = false;
        // Each entry pairs the encrypt task with the in-flight permit its block
        // holds, so the permit lives exactly as long as the block does.
        let mut encrypting = FuturesOrdered::new();

        loop {
            while !reader_drained && encrypting.len() < MAX_CONCURRENT_BLOCK_ENCRYPTS {
                // The client-wide in-flight block permit, held until this block's
                // ciphertext has been stored.
                //
                // Only *wait* for one when nothing is in flight. A block being
                // encrypted already holds a permit and cannot release it until it
                // has been sent, uploaded and dropped — so blocking here while
                // holding one would deadlock as soon as the pool is smaller than
                // this window, which `with_max_inflight_blocks(1)` makes exact.
                // With something to drain, an unavailable permit just means the
                // window is as wide as the pool currently allows.
                let permit = if encrypting.is_empty() {
                    self.block_slots
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|e| {
                            ProtonError::invalid_operation(format!("block slots closed: {e}"))
                        })?
                } else {
                    match self.block_slots.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(TryAcquireError::NoPermits) => break,
                        Err(e) => {
                            return Err(ProtonError::invalid_operation(format!(
                                "block slots closed: {e}"
                            )));
                        }
                    }
                };

                // A fresh buffer per block rather than one reused across the
                // loop: the plaintext is moved into the blocking encrypt task,
                // and copying 4 MiB out of a shared buffer would cost as much as
                // allocating.
                let mut buf = vec![0u8; DEFAULT_BLOCK_SIZE];
                let n = read_full_block(reader, &mut buf)?;
                if n == 0 {
                    reader_drained = true;
                    break;
                }
                buf.truncate(n);

                sha1.update(&buf);
                total_size += n as i64;
                block_sizes.push(n as i32);

                let content_key = draft.content_key.clone();
                let node_key = draft.node_key.clone();
                let signing_key = draft.signing_key.clone();
                let code = verification_code.to_vec();
                let encrypt = tokio::task::spawn_blocking(move || {
                    encrypt_content_block(&content_key, &node_key, &signing_key, &code, index, &buf)
                });
                encrypting.push_back(async move { (encrypt.await, permit) });
                index += 1;
            }

            let Some((encrypted, permit)) = encrypting.next().await else {
                // Reader drained and nothing left in flight.
                break;
            };
            let (ciphertext, digest, request) = encrypted.map_err(|e| {
                ProtonError::invalid_operation(format!("block encrypt task failed: {e}"))
            })??;

            let prepared = PreparedBlock {
                ciphertext,
                digest,
                request,
                permit,
            };
            if tx.send(prepared).await.is_err() {
                // The uploader is gone, which means it failed: `try_join!` will
                // surface its error rather than anything we could say here.
                break;
            }
        }

        Ok((block_sizes, total_size, hex::encode(sha1.finalize())))
    }

    /// Take encrypted blocks off `rx`, request upload targets for them and store
    /// the ciphertext, [`MAX_CONCURRENT_BLOCK_UPLOADS`] blocks at a time.
    ///
    /// Three things overlap: blocks being stored, up to
    /// [`MAX_BUFFERED_UPLOAD_BLOCKS`] blocks that have a target and wait for a
    /// free slot, and the token request that refills those. One slow block
    /// therefore holds one slot, not the whole upload.
    ///
    /// Returns `(block index, ciphertext digest)` per stored content block, in
    /// completion order — the caller sorts. Thumbnails ride the first token
    /// request, the only one the API issues their tokens with, and contribute no
    /// entries; their digests are already known to the caller.
    async fn upload_prepared_blocks(
        &self,
        context: UploadContext,
        mut rx: mpsc::Receiver<PreparedBlock>,
        thumbnails: Vec<EncryptedThumbnail>,
    ) -> Result<Vec<(i32, [u8; 32])>> {
        // Both are local to this one file's upload: a timeout downshift must not
        // leak into other transfers (TS `limitUploadCapacity`).
        let limiter = Arc::new(Semaphore::new(MAX_CONCURRENT_BLOCK_UPLOADS));
        let downshifted = Arc::new(AtomicBool::new(false));

        let mut pending_thumbnails = thumbnails;
        let mut batch: Vec<PreparedBlock> = Vec::with_capacity(MAX_BUFFERED_UPLOAD_BLOCKS);
        let mut encryptor_done = false;

        // Never more than one token request at a time.
        let mut preparing = FuturesUnordered::new();
        let mut ready: VecDeque<UploadJob> = VecDeque::new();
        let mut storing = FuturesUnordered::new();
        let mut digests = Vec::new();

        loop {
            while storing.len() < MAX_CONCURRENT_BLOCK_UPLOADS
                && let Some(job) = ready.pop_front()
            {
                // Each job owns everything it needs; nothing borrows the draft,
                // so this future stays `tokio::spawn`-able for callers (see
                // `tests/spawnable.rs`).
                let http = self.http.clone();
                let context = context.clone();
                let limiter = limiter.clone();
                let downshifted = downshifted.clone();
                storing.push(async move {
                    upload_one_block(&http, &context, job, &limiter, &downshifted).await
                });
            }

            let refill = !encryptor_done && preparing.is_empty() && ready.is_empty();
            tokio::select! {
                // Blocks the encryptor has finished so far, however many that
                // is: one token request per batch instead of one per block.
                received = rx.recv_many(&mut batch, MAX_BUFFERED_UPLOAD_BLOCKS), if refill => {
                    encryptor_done = received == 0;
                    // A file with thumbnails but no content still has to ship
                    // them, and they had no block to ride along with.
                    if received > 0 || !pending_thumbnails.is_empty() {
                        preparing.push(prepare_uploads(
                            self.http.clone(),
                            context.clone(),
                            std::mem::take(&mut batch),
                            std::mem::take(&mut pending_thumbnails),
                        ));
                    }
                }
                Some(jobs) = preparing.next(), if !preparing.is_empty() => ready.extend(jobs?),
                Some(stored) = storing.next(), if !storing.is_empty() => digests.extend(stored?),
                else => break,
            }
        }

        Ok(digests)
    }

    /// Fetch the block verification code, validating that the returned content
    /// key packet decrypts under our node key (C# `NodeKeyAndSessionKey` check).
    async fn fetch_verification_code(
        &self,
        volume_id: &VolumeId,
        link_id: &LinkId,
        revision_id: &str,
        node_key: &PrivateKey,
    ) -> Result<Vec<u8>> {
        let path =
            format!("v2/volumes/{volume_id}/links/{link_id}/revisions/{revision_id}/verification");
        let response: BlockVerificationInputResponse = self.http.get(&path).await?;

        let packet = BASE64
            .decode(response.content_key_packet.trim())
            .map_err(|e| {
                ProtonError::invalid_operation(format!("decode verification packet: {e}"))
            })?;
        node_key.decrypt_content_key(&packet).map_err(|e| {
            ProtonError::invalid_operation(format!("verification content key mismatch: {e}"))
        })?;

        BASE64
            .decode(response.verification_code.trim())
            .map_err(|e| ProtonError::invalid_operation(format!("decode verification code: {e}")))
    }
}

impl ProtonDriveClient {
    /// Write a draft's content and thumbnails through [`BlockPipeline`].
    pub(super) async fn write_blocks<R: Read + Send>(
        &self,
        draft: &RevisionDraft,
        reader: R,
        thumbnails: Vec<Thumbnail>,
    ) -> Result<BlockWriteResult> {
        self.block_pipeline()
            .write_blocks(draft, reader, thumbnails)
            .await
    }

    /// The upload half of this client: its HTTP client and block slots.
    pub(crate) fn block_pipeline(&self) -> BlockPipeline {
        BlockPipeline {
            http: self.http.clone(),
            block_slots: self.block_slots(),
        }
    }
}

/// Block verification token: `verificationCode XOR ciphertextPrefix`, with the
/// ciphertext prefix zero-padded or truncated to the code length. Mirrors C#
/// `VerificationToken.Create`.
pub(super) fn verification_token(code: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    code.iter()
        .enumerate()
        .map(|(i, c)| c ^ ciphertext.get(i).copied().unwrap_or(0))
        .collect()
}

/// Assemble a revision's content manifest: thumbnail digests in `ThumbnailType`
/// order, then content-block digests in block-index order.
///
/// That layout is what the manifest signature covers and what the download path
/// re-derives when it verifies a revision, so it has to hold regardless of the
/// order blocks actually reached storage in — which, with the upload pipelined,
/// is no longer the order they were read in.
pub(super) fn assemble_manifest(
    thumbnails: &[[u8; 32]],
    mut blocks: Vec<(i32, [u8; 32])>,
) -> Vec<u8> {
    blocks.sort_by_key(|(index, _)| *index);

    let mut manifest = Vec::with_capacity((thumbnails.len() + blocks.len()) * 32);
    for digest in thumbnails {
        manifest.extend_from_slice(digest);
    }
    for (_, digest) in &blocks {
        manifest.extend_from_slice(digest);
    }
    manifest
}

/// Encrypt, digest and sign one content block, producing everything the upload
/// and the manifest need.
///
/// CPU-bound (PGP over 4 MiB plus a signature), so callers run it on the
/// blocking pool — the download path offloads its counterpart the same way
/// (`revision::decrypt_block_blocking`).
fn encrypt_content_block(
    content_key: &ContentKey,
    node_key: &PrivateKey,
    signing_key: &PrivateKey,
    verification_code: &[u8],
    index: i32,
    plaintext: &[u8],
) -> Result<(Bytes, [u8; 32], BlockCreationRequest)> {
    let ciphertext = content_key.encrypt_block(plaintext)?;
    let digest: [u8; 32] = Sha256::digest(&ciphertext).into();
    let token = verification_token(verification_code, &ciphertext);

    // Detached signature over the plaintext, then encrypted to the node key.
    let plaintext_signature = signing_key.sign_detached(plaintext)?;
    let encrypted_signature = node_key.encrypt(plaintext_signature.as_bytes())?;

    let request = BlockCreationRequest {
        index,
        size: ciphertext.len() as i32,
        encrypted_signature,
        hash: BASE64.encode(digest),
        verifier: BlockVerifier {
            token: BASE64.encode(&token),
        },
    };

    Ok((Bytes::from(ciphertext), digest, request))
}

/// Encrypt and inline-sign a thumbnail under the content key, ready to ride the
/// first block-token request. Mirrors C# `BlockUploader.UploadThumbnailAsync`'s
/// crypto half.
fn encrypt_thumbnail_block(
    draft: &RevisionDraft,
    thumbnail: &Thumbnail,
) -> Result<EncryptedThumbnail> {
    let ciphertext = draft
        .content_key
        .encrypt_thumbnail(&draft.signing_key, &thumbnail.content)?;
    let digest: [u8; 32] = Sha256::digest(&ciphertext).into();
    let thumbnail_type = thumbnail.thumbnail_type.as_i32();

    Ok(EncryptedThumbnail {
        thumbnail_type,
        request: ThumbnailCreationRequest {
            size: ciphertext.len() as i32,
            thumbnail_type,
            hash: BASE64.encode(digest),
        },
        ciphertext: Bytes::from(ciphertext),
        digest,
    })
}

/// `POST blocks`: ask for upload targets for a batch of encrypted blocks, plus
/// this upload's thumbnails (only ever on its first request).
async fn request_upload_targets(
    http: &ApiHttpClient,
    context: &UploadContext,
    blocks: Vec<BlockCreationRequest>,
    thumbnails: Vec<ThumbnailCreationRequest>,
) -> Result<BlockUploadPreparationResponse> {
    let request = BlockUploadPreparationRequest {
        address_id: context.address_id.clone(),
        volume_id: context.volume_id.clone(),
        link_id: context.link_id.clone(),
        revision_id: context.revision_id.clone(),
        blocks,
        thumbnails,
    };
    http.post("blocks", &request).await
}

/// Request upload targets for one batch of encrypted blocks, plus any thumbnails
/// still waiting for their first request, and pair each blob with its target.
async fn prepare_uploads(
    http: ApiHttpClient,
    context: UploadContext,
    batch: Vec<PreparedBlock>,
    thumbnails: Vec<EncryptedThumbnail>,
) -> Result<Vec<UploadJob>> {
    let requests: Vec<BlockCreationRequest> =
        batch.iter().map(|block| block.request.clone()).collect();
    let thumbnail_requests: Vec<ThumbnailCreationRequest> = thumbnails
        .iter()
        .map(|thumbnail| thumbnail.request.clone())
        .collect();
    let prepared = request_upload_targets(&http, &context, requests, thumbnail_requests).await?;
    let mut block_targets = prepared.upload_targets;
    let mut thumbnail_targets = prepared.thumbnail_upload_targets;

    let mut jobs = Vec::with_capacity(batch.len() + thumbnails.len());
    for thumbnail in thumbnails {
        let target = take_thumbnail_target(&mut thumbnail_targets, thumbnail.thumbnail_type)
            .ok_or_else(|| {
                ProtonError::invalid_operation(format!(
                    "thumbnail upload preparation returned no target for type {}",
                    thumbnail.thumbnail_type
                ))
            })?;
        jobs.push(UploadJob {
            index: None,
            ciphertext: thumbnail.ciphertext,
            digest: thumbnail.digest,
            request: None,
            target,
            permit: None,
        });
    }
    for block in batch {
        let index = block.request.index;
        let target = take_block_target(&mut block_targets, index).ok_or_else(|| {
            ProtonError::invalid_operation(format!(
                "block upload preparation returned no target for block {index}"
            ))
        })?;
        jobs.push(UploadJob {
            index: Some(index),
            ciphertext: block.ciphertext,
            digest: block.digest,
            request: Some(block.request),
            target,
            permit: Some(block.permit),
        });
    }

    Ok(jobs)
}

/// Take the target the server issued for content block `index`, falling back to
/// request order when the response does not echo indices.
fn take_block_target(
    targets: &mut Vec<BlockUploadTarget>,
    index: i32,
) -> Option<BlockUploadTarget> {
    let position = targets
        .iter()
        .position(|target| target.index == Some(index))
        .or_else(|| targets.iter().position(|target| target.index.is_none()))?;
    Some(targets.remove(position))
}

/// As [`take_block_target`], for the thumbnail of a given type.
fn take_thumbnail_target(
    targets: &mut Vec<BlockUploadTarget>,
    thumbnail_type: i32,
) -> Option<BlockUploadTarget> {
    let position = targets
        .iter()
        .position(|target| target.thumbnail_type == Some(thumbnail_type))
        .or_else(|| {
            targets
                .iter()
                .position(|target| target.thumbnail_type.is_none())
        })?;
    Some(targets.remove(position))
}

/// Store one encrypted blob, returning `(index, digest)` for a content block and
/// `None` for a thumbnail.
///
/// Mirrors TS `streamUploader.uploadBlock`: retry up to
/// [`MAX_BLOCK_UPLOAD_ATTEMPTS`] times, re-preparing the block when its upload
/// token has expired and serializing the whole file's uploads after a timeout.
/// This sits *above* the HTTP client's own retry policy, which already covers
/// transport failures, 5xx and 429 — what it cannot do is mint a new token,
/// which needs the block's signature and verifier.
async fn upload_one_block(
    http: &ApiHttpClient,
    context: &UploadContext,
    job: UploadJob,
    limiter: &Semaphore,
    downshifted: &AtomicBool,
) -> Result<Option<(i32, [u8; 32])>> {
    let UploadJob {
        index,
        ciphertext,
        digest,
        request,
        mut target,
        permit: _permit,
    } = job;

    let mut attempt = 0_usize;
    loop {
        attempt += 1;

        let outcome = {
            // Once downshifted, a block takes the entire allowance, which is how
            // the upload serializes itself for the rest of the file (TS
            // `limitUploadCapacity` waits for every other block instead).
            let wanted = if downshifted.load(Ordering::Relaxed) {
                MAX_CONCURRENT_BLOCK_UPLOADS as u32
            } else {
                1
            };
            let _slot = limiter.acquire_many(wanted).await.map_err(|e| {
                ProtonError::invalid_operation(format!("upload limiter closed: {e}"))
            })?;
            http.post_storage_blob(&target.bare_url, &target.token, ciphertext.clone())
                .await
        };

        let error = match outcome {
            Ok(()) => return Ok(index.map(|index| (index, digest))),
            Err(error) => error,
        };
        if attempt >= MAX_BLOCK_UPLOAD_ATTEMPTS {
            return Err(error);
        }
        let timed_out = is_upload_timeout(&error);
        // A permanent rejection of the revision (C# `RetryPolicy.IsRetriable`)
        // fails the same way on every replay, so it ends the transfer here
        // rather than spending the remaining attempts on it. 404 stays
        // retriable: it is how an expired upload token arrives, and the branch
        // below re-mints one. A server timeout is never final, though 499
        // is a 4xx: the block gets through once fewer share the link.
        if !timed_out && !error.is_retriable() {
            return Err(error);
        }

        if timed_out {
            downshifted.store(true, Ordering::Relaxed);
        } else if is_expired_upload_token(&error)
            && let Some(request) = request.as_ref()
        {
            // Retrying the same URL can only fail the same way, so re-prepare
            // the block and aim at the fresh target.
            let prepared =
                request_upload_targets(http, context, vec![request.clone()], Vec::new()).await?;
            target = prepared.upload_targets.into_iter().next().ok_or_else(|| {
                ProtonError::invalid_operation("block upload preparation returned no target")
            })?;
        }

        tracing::warn!(
            block = ?index,
            attempt,
            error = %error,
            "block upload failed, retrying"
        );
    }
}

/// The storage host no longer knows this upload token — the block has to be
/// re-prepared before it can be retried (TS `uploadBlock`'s `NOT_FOUND` branch).
fn is_expired_upload_token(error: &ProtonError) -> bool {
    matches!(
        error,
        ProtonError::Api(e) if e.http_status == 404 || matches!(e.code, ResponseCode::DoesNotExist)
    )
}

/// The upload ran out of time rather than failing outright, which TS treats as a
/// signal that the link cannot carry the current concurrency: our own timeout,
/// or the storage cutting a slow upload with 408, 499 or 504 (TS
/// `isServerTimeoutStatusCode`, upstream `6181e20c`).
fn is_upload_timeout(error: &ProtonError) -> bool {
    match error {
        ProtonError::Transport(e) => e.is_timeout(),
        ProtonError::Api(e) => matches!(e.http_status, 408 | 499 | 504),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::Bytes;
    use proton_sdk::ids::{LinkId, VolumeId};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};

    use super::{
        BlockPipeline, EncryptedThumbnail, MAX_BUFFERED_UPLOAD_BLOCKS,
        MAX_CONCURRENT_BLOCK_UPLOADS, PreparedBlock, UploadContext, assemble_manifest,
        is_expired_upload_token, is_upload_timeout, take_block_target, take_thumbnail_target,
    };
    use crate::dtos::{
        BlockCreationRequest, BlockUploadTarget, BlockVerifier, ThumbnailCreationRequest,
    };
    use proton_sdk::api::ResponseCode;
    use proton_sdk::error::{ProtonApiError, ProtonError};

    fn digest(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    /// The pipeline stores blocks out of order; the manifest must not be.
    #[test]
    fn manifest_is_thumbnails_then_blocks_in_index_order() {
        let manifest = assemble_manifest(
            &[digest(0xaa), digest(0xbb)],
            vec![(3, digest(3)), (1, digest(1)), (2, digest(2))],
        );

        assert_eq!(manifest.len(), 5 * 32);
        let entries: Vec<u8> = manifest.chunks(32).map(|entry| entry[0]).collect();
        assert_eq!(entries, vec![0xaa, 0xbb, 1, 2, 3]);
    }

    #[test]
    fn manifest_of_a_thumbnail_less_empty_file_is_empty() {
        assert!(assemble_manifest(&[], Vec::new()).is_empty());
    }

    fn target(index: Option<i32>, thumbnail_type: Option<i32>, token: &str) -> BlockUploadTarget {
        BlockUploadTarget {
            bare_url: "https://storage.example/blob".to_string(),
            token: token.to_string(),
            index,
            thumbnail_type,
        }
    }

    #[test]
    fn upload_targets_are_matched_by_index_not_position() {
        let mut targets = vec![
            target(Some(2), None, "second"),
            target(Some(1), None, "first"),
        ];

        assert_eq!(
            take_block_target(&mut targets, 1)
                .expect("target for 1")
                .token,
            "first"
        );
        assert_eq!(
            take_block_target(&mut targets, 2)
                .expect("target for 2")
                .token,
            "second"
        );
        assert!(take_block_target(&mut targets, 3).is_none());
    }

    /// A response that does not echo indices is consumed in request order.
    #[test]
    fn upload_targets_without_indices_fall_back_to_request_order() {
        let mut targets = vec![target(None, None, "first"), target(None, None, "second")];

        assert_eq!(
            take_block_target(&mut targets, 7)
                .expect("first target")
                .token,
            "first"
        );
        assert_eq!(
            take_block_target(&mut targets, 9)
                .expect("second target")
                .token,
            "second"
        );
    }

    #[test]
    fn thumbnail_targets_are_matched_by_type() {
        let mut targets = vec![
            target(None, Some(2), "preview"),
            target(None, Some(1), "tiny"),
        ];

        assert_eq!(
            take_thumbnail_target(&mut targets, 1)
                .expect("target for type 1")
                .token,
            "tiny"
        );
        assert_eq!(
            take_thumbnail_target(&mut targets, 2)
                .expect("target for type 2")
                .token,
            "preview"
        );
    }

    fn api_error(code: ResponseCode, http_status: u16) -> ProtonError {
        ProtonError::Api(ProtonApiError {
            code,
            http_status,
            message: String::new(),
            details: None,
        })
    }

    #[test]
    fn expired_upload_tokens_are_recognized_by_status_or_code() {
        assert!(is_expired_upload_token(&api_error(
            ResponseCode::Success,
            404
        )));
        assert!(is_expired_upload_token(&api_error(
            ResponseCode::DoesNotExist,
            422
        )));

        // Anything else is a plain failure: retried, but against the same token.
        assert!(!is_expired_upload_token(&api_error(
            ResponseCode::Success,
            500
        )));
        assert!(!is_expired_upload_token(&ProtonError::invalid_operation(
            "boom"
        )));
        assert!(!is_upload_timeout(&api_error(ResponseCode::Success, 500)));
        assert!(!is_upload_timeout(&api_error(ResponseCode::Success, 422)));
    }

    #[test]
    fn a_storage_timeout_slows_the_upload_down_instead_of_failing_it() {
        for status in [408, 499, 504] {
            assert!(
                is_upload_timeout(&api_error(ResponseCode::Success, status)),
                "{status}"
            );
        }
        // 499 alone would end the upload as a 4xx.
        assert!(!api_error(ResponseCode::Success, 499).is_retriable());
    }

    /// What the storage server of a test saw.
    #[derive(Default)]
    struct Seen {
        /// The block indexes of each token request, in order.
        token_requests: Vec<Vec<i64>>,
        thumbnails: usize,
        storing: usize,
        most_storing: usize,
        stored: usize,
    }

    /// An upload pipeline against a loopback server, which holds back the
    /// storage of block 1 until `hold` token requests have come in.
    async fn pipeline_against_server(hold: usize) -> (BlockPipeline, watch::Receiver<Seen>) {
        use proton_sdk::config::{ProtonClientConfiguration, RetryPolicy};
        use proton_sdk::ids::{SessionId, UserId};
        use proton_sdk::session::{PasswordMode, ProtonApiSession, ResumeParameters};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        let (seen, watching) = watch::channel(Seen::default());
        let seen = Arc::new(seen);
        let storage = format!("{base}storage");
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(answer(socket, storage.clone(), seen.clone(), hold));
            }
        });
        let session = ProtonApiSession::resume(
            ProtonClientConfiguration::new("test@1.0")
                .with_base_url(&base)
                .with_retry_policy(RetryPolicy::disabled()),
            ResumeParameters {
                session_id: SessionId::new("session"),
                username: "user".into(),
                user_id: UserId::new("user"),
                access_token: "access".into(),
                refresh_token: "refresh".into(),
                scopes: Vec::new(),
                is_waiting_for_second_factor_code: false,
                password_mode: PasswordMode::Single,
            },
        )
        .unwrap();
        let client = crate::ProtonDriveClient::new(&session, "password");
        (client.block_pipeline(), watching)
    }

    async fn answer(
        mut socket: TcpStream,
        storage: String,
        seen: Arc<watch::Sender<Seen>>,
        hold: usize,
    ) {
        let mut request = Vec::new();
        let (head, body) = loop {
            let mut chunk = [0u8; 8192];
            let n = socket.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            request.extend_from_slice(&chunk[..n]);
            let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&request[..end]).to_lowercase();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |length| length.trim().parse().unwrap());
            if request.len() >= end + 4 + length {
                break (head, request.split_off(end + 4));
            }
        };

        let mut reply = serde_json::json!({ "Code": 1000 });
        if head.starts_with("post /storage") {
            seen.send_modify(|seen| {
                seen.storing += 1;
                seen.most_storing = seen.most_storing.max(seen.storing);
            });
            if head.lines().any(|line| line.ends_with(": block-1")) {
                let mut requests = seen.subscribe();
                let _ = requests
                    .wait_for(|seen| seen.token_requests.len() >= hold)
                    .await;
            }
            seen.send_modify(|seen| {
                seen.storing -= 1;
                seen.stored += 1;
            });
        } else {
            let asked: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let list = |name: &str| asked[name].as_array().cloned().unwrap_or_default();
            let blocks: Vec<i64> = list("BlockList")
                .iter()
                .map(|block| block["Index"].as_i64().unwrap())
                .collect();
            let thumbnails = list("ThumbnailList");
            reply["UploadLinks"] = blocks
                .iter()
                .map(|index| {
                    serde_json::json!({
                        "BareURL": storage, "Token": format!("block-{index}"), "Index": index
                    })
                })
                .collect();
            reply["ThumbnailLinks"] = thumbnails
                .iter()
                .map(|thumbnail| {
                    serde_json::json!({
                        "BareURL": storage, "Token": "thumbnail", "ThumbnailType": thumbnail["Type"]
                    })
                })
                .collect();
            seen.send_modify(|seen| {
                seen.token_requests.push(blocks);
                seen.thumbnails += thumbnails.len();
            });
        }
        let reply = reply.to_string();
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        );
        let _ = socket.write_all(reply.as_bytes()).await;
    }

    fn context() -> UploadContext {
        UploadContext {
            address_id: None,
            volume_id: VolumeId::new("volume"),
            link_id: LinkId::new("file"),
            revision_id: "revision".into(),
        }
    }

    fn prepared_block(index: i32, permit: OwnedSemaphorePermit) -> PreparedBlock {
        PreparedBlock {
            ciphertext: Bytes::from_static(b"ciphertext"),
            digest: digest(index as u8),
            request: BlockCreationRequest {
                index,
                size: 10,
                encrypted_signature: String::new(),
                hash: String::new(),
                verifier: BlockVerifier {
                    token: String::new(),
                },
            },
            permit,
        }
    }

    /// Upload `count` blocks that share `permits` permits, as the encryptor
    /// hands them over, and return the stored indexes in order.
    async fn upload_blocks(
        pipeline: &BlockPipeline,
        count: i32,
        permits: usize,
        thumbnails: Vec<EncryptedThumbnail>,
    ) -> Vec<i32> {
        let (tx, rx) = mpsc::channel(MAX_BUFFERED_UPLOAD_BLOCKS);
        let slots = Arc::new(Semaphore::new(permits));
        let encrypting = async move {
            for index in 1..=count {
                let permit = slots.clone().acquire_owned().await.unwrap();
                tx.send(prepared_block(index, permit)).await.ok().unwrap();
            }
        };
        let uploading = pipeline.upload_prepared_blocks(context(), rx, thumbnails);
        let both = async { tokio::join!(encrypting, uploading).1 };
        let stored = tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("the upload stopped")
            .unwrap();
        let mut indexes: Vec<i32> = stored.into_iter().map(|(index, _)| index).collect();
        indexes.sort_unstable();
        indexes
    }

    /// Block 1 stays unstored until every token request is in, so this only
    /// ends if the blocks after it go on without it.
    #[tokio::test]
    async fn a_slow_block_does_not_hold_up_the_blocks_after_it() {
        let (pipeline, seen) = pipeline_against_server(4).await;
        let stored = upload_blocks(&pipeline, 12, 14, Vec::new()).await;
        assert_eq!(stored, (1..=12).collect::<Vec<_>>());
        let seen = seen.borrow();
        assert_eq!(seen.stored, 12);
        assert!(seen.most_storing <= MAX_CONCURRENT_BLOCK_UPLOADS);
        let mut asked = seen.token_requests.concat();
        asked.sort_unstable();
        assert_eq!(asked, (1..=12).collect::<Vec<_>>(), "each asked for once");
    }

    #[tokio::test]
    async fn an_upload_gets_through_with_a_single_block_permit() {
        let (pipeline, seen) = pipeline_against_server(0).await;
        assert_eq!(
            upload_blocks(&pipeline, 4, 1, Vec::new()).await,
            [1, 2, 3, 4]
        );
        assert_eq!(seen.borrow().most_storing, 1);
    }

    #[tokio::test]
    async fn thumbnails_ship_once_with_and_without_content() {
        for blocks in [0, 7] {
            let thumbnail = EncryptedThumbnail {
                thumbnail_type: 1,
                ciphertext: Bytes::from_static(b"thumbnail"),
                digest: digest(0xaa),
                request: ThumbnailCreationRequest {
                    size: 9,
                    thumbnail_type: 1,
                    hash: String::new(),
                },
            };
            let (pipeline, seen) = pipeline_against_server(0).await;
            let stored = upload_blocks(&pipeline, blocks, 14, vec![thumbnail]).await;
            assert_eq!(stored.len(), blocks as usize);
            assert_eq!(seen.borrow().thumbnails, 1);
            assert_eq!(seen.borrow().stored, blocks as usize + 1);
        }
    }
}
