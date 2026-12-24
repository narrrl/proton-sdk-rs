//! Uploading files, photos and new revisions.

use std::io::{Cursor, Read};

use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::NodeUid;
use proton_sdk::telemetry::TelemetryExt;

use super::upload_blocks::{BlockWriteResult, PhotoClaims};
use super::upload_drafts::FileDraftSpec;
use super::upload_small::{read_ahead, small_upload_should_fall_back};
use super::{ProtonDriveClient, hmac_sha256, now_epoch_seconds};
use crate::dtos::{LinkDetailsDto, PhotosAttributesDto};
use crate::node::Thumbnail;
use crate::photos::PhotoUploadMetadata;
use crate::timestamp::ModificationTime;

/// An open revision draft ready to receive content blocks: the target revision
/// plus the keys and signing identity needed to encrypt, sign and seal it.
/// Produced by `ProtonDriveClient::create_file_draft` (new file) or
/// `ProtonDriveClient::create_revision_draft` (new revision on an existing
/// file); consumed by `write_blocks` + `seal_revision`.
/// A file revision an upload sealed: the file, and the id of the revision,
/// which is the file's active revision once the upload returns. The same id
/// as [`NodeKind::File`](crate::NodeKind::File)'s `active_revision_id` when the file is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedUpload {
    pub node_uid: NodeUid,
    pub revision_id: String,
}

/// What [`ProtonDriveClient::upload_new_revision_over`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevisionUpload {
    /// The revision was sealed and is now the file's active revision.
    Sealed(SealedUpload),
    /// The file's active revision is no longer the expected one. Nothing was
    /// changed.
    Moved,
    /// The file is in the trash. Nothing was changed.
    Trashed,
}

impl ProtonDriveClient {
    /// Upload a new file under `parent_uid` with the given plaintext `contents`.
    ///
    /// The buffered form of [`upload_file_from`](Self::upload_file_from): no
    /// thumbnails, no modification time, and a legacy (SEIPDv1) content key. A
    /// small enough file goes up in one request when small uploads are on (see
    /// [`with_small_file_upload`](Self::with_small_file_upload)). Returns the
    /// new file's [`NodeUid`].
    pub async fn upload_file(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        media_type: &str,
        contents: &[u8],
    ) -> Result<NodeUid> {
        self.upload_file_from_inner(
            parent_uid,
            name,
            media_type,
            Cursor::new(contents),
            contents.len() as i64,
            Vec::new(),
            None,
            false,
            false,
        )
        .await
        .map(|sealed| sealed.node_uid)
    }

    /// Streaming variant of [`upload_file`](Self::upload_file): read the plaintext from `reader`
    /// block by block instead of buffering it all in memory. `intended_size` is
    /// the draft-creation size hint (C# `IntendedUploadSize`); the authoritative
    /// size recorded in the revision's extended attributes is the actual number
    /// of bytes streamed.
    ///
    /// `last_modification_time` preserves its UTC offset and fractional seconds;
    /// `None` omits the modification timestamp.
    ///
    /// `thumbnails` are caller-rendered preview images attached to the revision;
    /// pass an empty `Vec` for none. They are uploaded before the content blocks
    /// and their ciphertext digests lead the content manifest.
    ///
    /// When `aead` is set, the file's content key and blocks use PGP AEAD
    /// (SEIPDv2 / AES-256-GCM) instead of the legacy SEIPDv1 path; this mirrors
    /// the C# `DriveCryptoEncryptBlocksWithPgpAead` feature flag. New revisions
    /// of an existing file inherit its content key's mode regardless.
    ///
    /// `reader` is a blocking [`Read`]; reads happen between block uploads, so a
    /// slow reader stalls the upload but never buffers more than one block.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_file_from<R: Read + Send>(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        media_type: &str,
        reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        last_modification_time: Option<ModificationTime>,
        aead: bool,
    ) -> Result<NodeUid> {
        self.upload_file_sealed(
            parent_uid,
            name,
            media_type,
            reader,
            intended_size,
            thumbnails,
            last_modification_time,
            aead,
        )
        .await
        .map(|sealed| sealed.node_uid)
    }

    /// Like [`upload_file_from`](Self::upload_file_from), but also returns the id
    /// of the revision it sealed. A node made a moment ago is often not listed
    /// yet, so reading it back is no way to learn that id; this is.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_file_sealed<R: Read + Send>(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        media_type: &str,
        reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        last_modification_time: Option<ModificationTime>,
        aead: bool,
    ) -> Result<SealedUpload> {
        self.upload_file_from_inner(
            parent_uid,
            name,
            media_type,
            reader,
            intended_size,
            thumbnails,
            last_modification_time,
            aead,
            false,
        )
        .await
    }

    /// Like [`upload_file_from`](Self::upload_file_from) but recovers a name
    /// collision with *any* client's unsealed draft, not only our own: if a draft
    /// of this name is already open, delete it and retry. Use only where the local
    /// copy is authoritative and a leftover draft is expected to be a stale
    /// interrupted upload — e.g. a mirror-sync push resuming across a daemon
    /// restart, which rotates the client uid so our own prior draft would otherwise
    /// look like a stranger's. A committed file of the same name is still a hard
    /// conflict and is never overwritten. Mirrors C# `NewFileDraftProvider` with
    /// `overrideExistingDraftByOtherClient: true`.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_file_replacing_draft_from<R: Read + Send>(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        media_type: &str,
        reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        last_modification_time: Option<ModificationTime>,
        aead: bool,
    ) -> Result<NodeUid> {
        self.upload_file_from_inner(
            parent_uid,
            name,
            media_type,
            reader,
            intended_size,
            thumbnails,
            last_modification_time,
            aead,
            true,
        )
        .await
        .map(|sealed| sealed.node_uid)
    }

    /// Like [`upload_file_replacing_draft_from`](Self::upload_file_replacing_draft_from),
    /// but also returns the id of the revision it sealed. A node made a moment
    /// ago is often not listed yet, so reading it back is no way to learn that
    /// id; this is.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_file_replacing_draft_sealed<R: Read + Send>(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        media_type: &str,
        reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        last_modification_time: Option<ModificationTime>,
        aead: bool,
    ) -> Result<SealedUpload> {
        self.upload_file_from_inner(
            parent_uid,
            name,
            media_type,
            reader,
            intended_size,
            thumbnails,
            last_modification_time,
            aead,
            true,
        )
        .await
    }

    /// Every new-file upload ends here. A file that fits the small-upload
    /// budget, with its thumbnails, goes up in one request; anything else, or a
    /// small upload the API turns down, takes the block path.
    ///
    /// To know whether the file fits, up to the budget plus one byte is read
    /// ahead into memory, at most about 116 KiB. A reader with more than that
    /// sends the bytes read ahead first and then the rest, so a file that grew
    /// since `intended_size` was taken still uploads whole. Upstream makes the
    /// same choice from a seekable stream (`RevisionUploadBackendFactory`).
    #[allow(clippy::too_many_arguments)]
    async fn upload_file_from_inner<R: Read + Send>(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        media_type: &str,
        mut reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        last_modification_time: Option<ModificationTime>,
        aead: bool,
        override_existing_draft: bool,
    ) -> Result<SealedUpload> {
        let Some(budget) = self.small_upload_budget(intended_size, &thumbnails) else {
            return self
                .upload_file_blocks(
                    parent_uid,
                    name,
                    media_type,
                    reader,
                    intended_size,
                    thumbnails,
                    last_modification_time,
                    aead,
                    override_existing_draft,
                )
                .await;
        };
        let ahead = read_ahead(&mut reader, budget)?;
        if ahead.len() > budget {
            return self
                .upload_file_blocks(
                    parent_uid,
                    name,
                    media_type,
                    Cursor::new(ahead).chain(reader),
                    intended_size,
                    thumbnails,
                    last_modification_time,
                    aead,
                    override_existing_draft,
                )
                .await;
        }
        match self
            .upload_small_file(
                parent_uid,
                name,
                media_type,
                &ahead,
                &thumbnails,
                last_modification_time,
                aead,
            )
            .await
        {
            Ok(sealed) => return Ok(sealed),
            // The name is taken, by a file or by a draft. The block path tells
            // the two apart and clears a stale draft of ours.
            Err(error) if small_upload_should_fall_back(&error) => {
                tracing::debug!(%error, "small file upload conflicted; falling back to blocks");
            }
            Err(error) => return Err(error),
        }
        let size = ahead.len() as i64;
        self.upload_file_blocks(
            parent_uid,
            name,
            media_type,
            Cursor::new(ahead),
            size,
            thumbnails,
            last_modification_time,
            aead,
            override_existing_draft,
        )
        .await
    }

    /// The block path for a new file: create a draft, upload the blocks and the
    /// thumbnails, then seal the revision.
    #[allow(clippy::too_many_arguments)]
    async fn upload_file_blocks<R: Read + Send>(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        media_type: &str,
        reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        last_modification_time: Option<ModificationTime>,
        aead: bool,
        override_existing_draft: bool,
    ) -> Result<SealedUpload> {
        let mut timer = self.telemetry.start("upload_file");
        timer.attr("backend", "blocks");
        timer.attr("aead", aead);
        let draft = self
            .create_file_draft(FileDraftSpec {
                parent_uid,
                name,
                media_type,
                intended_upload_size: intended_size,
                aead,
                for_photos: false,
                override_existing_draft,
            })
            .await?;
        let file_uid = NodeUid::new(draft.volume_id.clone(), draft.link_id.clone());

        let written = match self.write_blocks(&draft, reader, thumbnails).await {
            Ok(written) => written,
            Err(error) => {
                self.abandon_file_draft(&draft, &error, false).await;
                return Err(error);
            }
        };
        timer.attr("size", written.total_size);
        if let Err(error) = self
            .seal_revision(
                &draft,
                &written,
                last_modification_time,
                None,
                PhotoClaims::default(),
            )
            .await
        {
            self.abandon_file_draft(&draft, &error, true).await;
            return Err(error);
        }

        timer.success();
        Ok(SealedUpload {
            node_uid: file_uid,
            revision_id: draft.revision_id.clone(),
        })
    }

    /// Upload a new revision of an existing file with the given plaintext
    /// `contents`, superseding its currently active revision.
    ///
    /// The buffered form of
    /// [`upload_new_revision_from`](Self::upload_new_revision_from), with no
    /// thumbnails and no modification time. Mirrors C#
    /// `NewRevisionDraftProvider`: the file's node and content keys are reused,
    /// and the new revision becomes active once sealed.
    pub async fn upload_new_revision(&self, file_uid: &NodeUid, contents: &[u8]) -> Result<()> {
        self.upload_new_revision_sealed(
            file_uid,
            Cursor::new(contents),
            contents.len() as i64,
            Vec::new(),
            None,
        )
        .await
        .map(|_| ())
    }

    /// Streaming variant of [`upload_new_revision`](Self::upload_new_revision): read the plaintext from
    /// `reader` block by block. See [`upload_file_from`](Self::upload_file_from) for the `intended_size`,
    /// `thumbnails` and reader semantics.
    pub async fn upload_new_revision_from<R: Read + Send>(
        &self,
        file_uid: &NodeUid,
        reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        last_modification_time: Option<ModificationTime>,
    ) -> Result<()> {
        self.upload_new_revision_sealed(
            file_uid,
            reader,
            intended_size,
            thumbnails,
            last_modification_time,
        )
        .await
        .map(|_| ())
    }

    /// Like [`upload_new_revision_from`](Self::upload_new_revision_from), but
    /// returns the file and the id of the revision it sealed, which is now the
    /// file's active revision.
    ///
    /// A revision that fits the small-upload budget goes up in one request, as
    /// in [`upload_file_from`](Self::upload_file_from). It falls back to the
    /// block path when the file's keys cannot be read first (upstream does the
    /// same) or when the API reports a conflicting draft.
    pub async fn upload_new_revision_sealed<R: Read + Send>(
        &self,
        file_uid: &NodeUid,
        reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        last_modification_time: Option<ModificationTime>,
    ) -> Result<SealedUpload> {
        match self
            .upload_revision(
                file_uid,
                None,
                reader,
                intended_size,
                thumbnails,
                last_modification_time,
            )
            .await?
        {
            RevisionUpload::Sealed(sealed) => Ok(sealed),
            RevisionUpload::Moved | RevisionUpload::Trashed => Err(ProtonError::invalid_operation(
                "a revision upload without an expected revision was refused",
            )),
        }
    }

    /// Like [`upload_new_revision_sealed`](Self::upload_new_revision_sealed),
    /// but only over the revision `expected_revision_id`.
    ///
    /// The file's link is read once, before anything is sent. When the file is
    /// in the trash, or its active revision is no longer `expected_revision_id`
    /// because another client committed one since the caller looked, nothing is
    /// uploaded and the answer says why. Otherwise the same read gives the keys
    /// for the upload, so the check costs no request of its own. The revision
    /// is then created over `expected_revision_id`, and the API refuses it if
    /// another one was committed in between.
    pub async fn upload_new_revision_over<R: Read + Send>(
        &self,
        file_uid: &NodeUid,
        expected_revision_id: &str,
        reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        last_modification_time: Option<ModificationTime>,
    ) -> Result<RevisionUpload> {
        self.upload_revision(
            file_uid,
            Some(expected_revision_id),
            reader,
            intended_size,
            thumbnails,
            last_modification_time,
        )
        .await
    }

    /// Both revision uploads. With `expected`, the file's link is read and
    /// checked first, and that read serves the small path or the draft.
    async fn upload_revision<R: Read + Send>(
        &self,
        file_uid: &NodeUid,
        expected: Option<&str>,
        mut reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        last_modification_time: Option<ModificationTime>,
    ) -> Result<RevisionUpload> {
        let mut detail = None;
        if let Some(expected) = expected {
            match self.file_link_at(file_uid, expected).await? {
                Ok(read) => detail = Some(read),
                Err(refused) => return Ok(refused),
            }
        }
        let Some(budget) = self.small_upload_budget(intended_size, &thumbnails) else {
            return self
                .upload_revision_blocks(
                    file_uid,
                    detail,
                    reader,
                    intended_size,
                    thumbnails,
                    last_modification_time,
                )
                .await
                .map(RevisionUpload::Sealed);
        };
        let ahead = read_ahead(&mut reader, budget)?;
        if ahead.len() > budget {
            return self
                .upload_revision_blocks(
                    file_uid,
                    detail,
                    Cursor::new(ahead).chain(reader),
                    intended_size,
                    thumbnails,
                    last_modification_time,
                )
                .await
                .map(RevisionUpload::Sealed);
        }
        let keys = match detail.take() {
            Some(read) => self.small_revision_keys_from(file_uid, read).await,
            None => self.small_revision_keys(file_uid).await,
        };
        match keys {
            Ok(keys) => match self
                .upload_small_revision(file_uid, keys, &ahead, &thumbnails, last_modification_time)
                .await
            {
                Ok(sealed) => return Ok(RevisionUpload::Sealed(sealed)),
                Err(error) if small_upload_should_fall_back(&error) => {
                    tracing::debug!(%error, "small revision upload conflicted; falling back to blocks");
                }
                Err(error) => return Err(error),
            },
            Err(error) => {
                tracing::debug!(%error, "cannot read the file's keys for a small revision; falling back to blocks");
            }
        }
        // Another client's revision, committed since the check above, is one of
        // the conflicts that lead here. The block path would read the link again
        // and take that revision for the one to replace.
        let detail = match expected {
            Some(expected) => match self.file_link_at(file_uid, expected).await? {
                Ok(read) => Some(read),
                Err(refused) => return Ok(refused),
            },
            None => None,
        };
        let size = ahead.len() as i64;
        self.upload_revision_blocks(
            file_uid,
            detail,
            Cursor::new(ahead),
            size,
            thumbnails,
            last_modification_time,
        )
        .await
        .map(RevisionUpload::Sealed)
    }

    /// The link of `file_uid` when its active revision is `expected`, or why an
    /// upload over that revision must not go ahead.
    async fn file_link_at(
        &self,
        file_uid: &NodeUid,
        expected: &str,
    ) -> Result<std::result::Result<LinkDetailsDto, RevisionUpload>> {
        let read = self.file_link_detail(file_uid).await?;
        if read.link.is_trashed() {
            return Ok(Err(RevisionUpload::Trashed));
        }
        let active = read
            .file
            .as_ref()
            .and_then(|file| file.active_revision.as_ref())
            .map(|revision| revision.id.as_str());
        Ok(if active == Some(expected) {
            Ok(read)
        } else {
            Err(RevisionUpload::Moved)
        })
    }

    /// The block path for a new revision: open a revision draft, upload the
    /// blocks and the thumbnails, then seal it.
    async fn upload_revision_blocks<R: Read + Send>(
        &self,
        file_uid: &NodeUid,
        detail: Option<LinkDetailsDto>,
        reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        last_modification_time: Option<ModificationTime>,
    ) -> Result<SealedUpload> {
        let mut timer = self.telemetry.start("upload_new_revision");
        timer.attr("backend", "blocks");
        let draft = match detail {
            Some(detail) => {
                self.create_revision_draft_from(file_uid, detail, intended_size)
                    .await?
            }
            None => self.create_revision_draft(file_uid, intended_size).await?,
        };

        let written = self.write_blocks(&draft, reader, thumbnails).await?;
        timer.attr("size", written.total_size);
        self.seal_revision(
            &draft,
            &written,
            last_modification_time,
            None,
            PhotoClaims::default(),
        )
        .await?;

        timer.success();
        Ok(SealedUpload {
            node_uid: file_uid.clone(),
            revision_id: draft.revision_id.clone(),
        })
    }

    /// Upload a photo under the Photos root, sealing the revision with photo
    /// metadata (capture time, content hash, tags).
    ///
    /// Mirrors C# `ProtonPhotosClient.GetFileUploaderAsync` +
    /// `RevisionWriter.CreatePhotosRevisionUpdateRequest`: the draft is a normal
    /// file under the photos root (photos-routed key/hash-key resolution and the
    /// photos share's membership address), and the seal adds a `Photo` attribute
    /// block. An account without a photos volume gets one first. Live
    /// validation pending.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn upload_photo_from<R: Read + Send>(
        &self,
        name: &str,
        media_type: &str,
        reader: R,
        intended_size: i64,
        thumbnails: Vec<Thumbnail>,
        metadata: &PhotoUploadMetadata,
        aead: bool,
    ) -> Result<NodeUid> {
        let mut timer = self.telemetry.start("upload_photo");
        timer.attr("aead", aead);
        // C# uploads through `GetOrCreatePhotosFolderAsync`, so the first
        // photo of an account creates its photos volume.
        self.ensure_or_create_photos().await?;
        let parent_uid = self
            .cache
            .lock()
            .await
            .photos_root
            .clone()
            .expect("ensure_photos populated the photos root");

        let draft = self
            .create_file_draft(FileDraftSpec {
                parent_uid: &parent_uid,
                name,
                media_type,
                intended_upload_size: intended_size,
                aead,
                for_photos: true,
                override_existing_draft: metadata.replace_existing_draft,
            })
            .await?;
        let file_uid = NodeUid::new(draft.volume_id.clone(), draft.link_id.clone());

        let written = match self.write_blocks(&draft, reader, thumbnails).await {
            Ok(written) => written,
            Err(error) => {
                self.abandon_file_draft(&draft, &error, false).await;
                return Err(error);
            }
        };
        timer.attr("size", written.total_size);
        let photos_attributes = build_photos_attributes(&draft.parent_hash_key, &written, metadata);
        if let Err(error) = self
            .seal_revision(
                &draft,
                &written,
                metadata.last_modification_time,
                Some(photos_attributes),
                PhotoClaims {
                    location: metadata.location,
                    media: metadata.media,
                },
            )
            .await
        {
            self.abandon_file_draft(&draft, &error, true).await;
            return Err(error);
        }

        timer.success();
        Ok(file_uid)
    }
}

/// Fill `buf` from `reader`, returning the number of bytes read. Reads
/// repeatedly until `buf` is full or EOF, so a short `read` mid-stream never
/// splits a content block early; a return of `0` means clean EOF.
pub(super) fn read_full_block<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProtonError::invalid_operation(format!("read block: {e}"))),
        }
    }
    Ok(filled)
}

/// Build the photo seal attributes from a completed block write + caller
/// metadata. Mirrors C# `RevisionWriter.CreatePhotosRevisionUpdateRequest`:
/// `CaptureTime` defaults to now when unset, and `ContentHash` is the lowercase
/// hex HMAC-SHA256 of the lowercase-hex plaintext SHA-1, keyed by the parent
/// folder's hash key.
fn build_photos_attributes(
    parent_hash_key: &[u8],
    written: &BlockWriteResult,
    metadata: &PhotoUploadMetadata,
) -> PhotosAttributesDto {
    let capture_time = metadata.capture_time.unwrap_or_else(now_epoch_seconds);
    PhotosAttributesDto {
        capture_time,
        content_hash: hex::encode(hmac_sha256(parent_hash_key, written.sha1_hex.as_bytes())),
        main_photo_link_id: metadata.main_photo_uid.as_ref().map(|u| u.link_id.clone()),
        tags: metadata.tags.iter().map(|t| *t as i32).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::build_photos_attributes;
    use crate::client::hmac_sha256;
    use crate::client::upload_blocks::{BlockWriteResult, PhotoClaims};
    use proton_sdk::ids::{LinkId, VolumeId};

    #[test]
    fn photos_attributes_content_hash_and_tags() {
        use crate::photos::{PhotoTag, PhotoUploadMetadata};
        use proton_sdk::ids::NodeUid;

        let hash_key = b"parent-folder-hash-key-bytes".to_vec();
        let written = BlockWriteResult {
            manifest: Vec::new(),
            block_sizes: vec![10],
            total_size: 10,
            sha1_hex: "0123456789abcdef0123456789abcdef01234567".to_string(),
        };
        let metadata = PhotoUploadMetadata {
            capture_time: Some(1_700_000_000),
            last_modification_time: Some("2026-11-05T09:55:00.1234567+08:00".parse().unwrap()),
            main_photo_uid: Some(NodeUid::new(
                VolumeId::new("vol-1"),
                LinkId::new("main-link"),
            )),
            tags: vec![PhotoTag::Video, PhotoTag::Selfie],
            ..Default::default()
        };

        let attrs = build_photos_attributes(&hash_key, &written, &metadata);

        // ContentHash = lowercase-hex HMAC-SHA256 over the lowercase-hex SHA-1.
        let expected = hex::encode(hmac_sha256(&hash_key, written.sha1_hex.as_bytes()));
        assert_eq!(attrs.content_hash, expected);
        assert_eq!(attrs.capture_time, 1_700_000_000);
        assert_eq!(attrs.main_photo_link_id, Some(LinkId::new("main-link")));
        // Tags carry their `PhotoTag` discriminants.
        assert_eq!(
            attrs.tags,
            vec![PhotoTag::Video as i32, PhotoTag::Selfie as i32]
        );
    }

    #[test]
    fn photo_xattr_carries_only_the_claims_that_are_set() {
        use crate::node::{PhotoLocation, PhotoMedia};

        let json = |claims: PhotoClaims| serde_json::to_value(claims.into_attributes()).unwrap();
        let with = json(PhotoClaims {
            location: PhotoLocation::from_claimed(Some(64.1466), Some(-21.9426)),
            media: PhotoMedia::from_claimed(Some(4032.0), Some(3024.0), None, Some(6.0)),
        });
        assert_eq!(with["Location"]["Latitude"], 64.1466);
        assert_eq!(with["Location"]["Longitude"], -21.9426);
        assert_eq!(
            with["Media"],
            serde_json::json!({ "Width": 4032, "Height": 3024 })
        );
        assert_eq!(with["Camera"], serde_json::json!({ "Orientation": 6 }));

        assert_eq!(
            json(PhotoClaims::default()),
            serde_json::json!({ "Common": {} })
        );
    }

    #[test]
    fn photos_attributes_default_capture_time_and_empty_tags() {
        use crate::photos::PhotoUploadMetadata;

        let written = BlockWriteResult {
            manifest: Vec::new(),
            block_sizes: Vec::new(),
            total_size: 0,
            sha1_hex: "da39a3ee5e6b4b0d3255bfef95601890afd80709".to_string(),
        };
        let attrs = build_photos_attributes(b"k", &written, &PhotoUploadMetadata::default());

        // Unset capture time defaults to the (positive) upload time; no main
        // photo; tags serialize as an empty array.
        assert!(attrs.capture_time > 0);
        assert_eq!(attrs.main_photo_link_id, None);
        assert!(attrs.tags.is_empty());
    }

    /// A session against a loopback server. Every read of a link answers with
    /// the next of `links`, and with the last one from then on. Returns the
    /// request lines seen too.
    async fn client_with_links(
        links: Vec<serde_json::Value>,
    ) -> (
        crate::ProtonDriveClient,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        use proton_sdk::config::{ProtonClientConfiguration, RetryPolicy};
        use proton_sdk::ids::{SessionId, UserId};
        use proton_sdk::session::{PasswordMode, ProtonApiSession, ResumeParameters};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            let mut read = 0;
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                let (status, body) = if line.contains("/links") {
                    let link = &links[read.min(links.len() - 1)];
                    read += 1;
                    let body = serde_json::json!({ "Code": 1000, "Links": [link] });
                    ("200 OK", body)
                } else {
                    let body = serde_json::json!({ "Code": 2501, "Error": "not served" });
                    ("422 Unprocessable Entity", body)
                };
                log.lock().unwrap().push(line);
                let body = body.to_string();
                let answer = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(answer.as_bytes()).await;
                let _ = sock.flush().await;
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
        let client =
            crate::ProtonDriveClient::new(&session, "password").with_small_file_upload(true);
        (client, seen)
    }

    /// A file at `revision`, without the key packet a small revision needs, so
    /// that the upload falls back to blocks.
    fn file_link(revision: &str, trashed: bool) -> serde_json::Value {
        serde_json::json!({
            "Link": {
                "LinkID": "file", "Type": 2, "ParentLinkID": "root",
                "State": if trashed { 2 } else { 1 },
                "CreateTime": 1, "ModifyTime": 2, "Name": "enc", "NodeKey": "k",
                "NodePassphrase": "p"
            },
            "File": {
                "MediaType": "text/plain", "TotalEncryptedSize": 1,
                "ActiveRevision": { "RevisionID": revision, "CreateTime": 1, "EncryptedSize": 1 }
            }
        })
    }

    async fn upload_over_rev1(
        links: Vec<serde_json::Value>,
    ) -> (
        proton_sdk::error::Result<super::RevisionUpload>,
        Vec<String>,
    ) {
        let (client, seen) = client_with_links(links).await;
        let uid = proton_sdk::ids::NodeUid::new(VolumeId::new("volume"), LinkId::new("file"));
        let result = client
            .upload_new_revision_over(&uid, "rev1", &b"mine"[..], 4, Vec::new(), None)
            .await;
        let seen = seen.lock().unwrap().clone();
        (result, seen)
    }

    /// The fallback reads the link again. Another client may have committed a
    /// revision since the first read, which is one reason a small revision is
    /// refused, and the block path must not replace it.
    #[tokio::test]
    async fn a_revision_falling_back_to_blocks_keeps_the_expected_revision() {
        use super::RevisionUpload;
        let (moved, seen) =
            upload_over_rev1(vec![file_link("rev1", false), file_link("rev2", false)]).await;
        assert!(matches!(moved, Ok(RevisionUpload::Moved)), "{moved:?}");
        assert_eq!(seen.len(), 2, "two reads and no upload: {seen:?}");

        let (trashed, seen) =
            upload_over_rev1(vec![file_link("rev1", false), file_link("rev1", true)]).await;
        assert!(
            matches!(trashed, Ok(RevisionUpload::Trashed)),
            "{trashed:?}"
        );
        assert_eq!(seen.len(), 2, "two reads and no upload: {seen:?}");
    }

    /// Still at the expected revision, the block path goes on with the link the
    /// check read, and fails here on the missing key packet.
    #[tokio::test]
    async fn a_revision_falling_back_to_blocks_goes_on_when_nothing_moved() {
        let (result, seen) = upload_over_rev1(vec![file_link("rev1", false)]).await;
        assert!(
            result
                .as_ref()
                .is_err_and(|e| e.to_string().contains("content key packet")),
            "{result:?}"
        );
        assert_eq!(seen.len(), 2, "{seen:?}");
    }
}
