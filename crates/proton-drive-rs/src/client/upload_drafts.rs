//! The draft a block upload fills and then seals.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use proton_sdk::api::ResponseCode;
use proton_sdk::crypto::{ContentKey, PrivateKey, generate_node_key, generate_node_key_aead};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{AddressId, LinkId, NodeUid, VolumeId};

use super::upload_blocks::BlockWriteResult;
use super::{ProtonDriveClient, hmac_sha256};
use crate::crypto::decrypt_link_blocking;
use crate::dtos::{
    AggregateLinksResponse, FileCreationRequest, FileCreationResponse, LinkDetailsDto,
    MultipleLinksRequest, PhotosAttributesDto, RevisionConflict, RevisionCreationRequest,
    RevisionCreationResponse,
};
use crate::node::PhotoLocation;
use crate::timestamp::ModificationTime;

/// What a fresh-file draft should describe: where it goes, what it claims to
/// be, and which of the upload variants it takes. Inputs to
/// [`ProtonDriveClient::create_file_draft`].
pub(super) struct FileDraftSpec<'a> {
    pub(super) parent_uid: &'a NodeUid,
    pub(super) name: &'a str,
    pub(super) media_type: &'a str,
    pub(super) intended_upload_size: i64,
    /// Encrypt blocks as SEIPDv2/AEAD rather than legacy SEIPDv1.
    pub(super) aead: bool,
    /// Route the draft through the photos volume/share instead of My Files.
    pub(super) for_photos: bool,
    /// Replace an existing draft at the same name instead of failing on it.
    pub(super) override_existing_draft: bool,
}

pub(crate) struct RevisionDraft {
    pub(crate) volume_id: VolumeId,
    pub(crate) link_id: LinkId,
    pub(crate) revision_id: String,
    pub(crate) node_key: PrivateKey,
    pub(crate) content_key: ContentKey,
    /// The signer's address, or `None` for an anonymous public link
    /// visitor, who signs with node keys and names no address.
    pub(crate) address_id: Option<AddressId>,
    pub(crate) email: Option<String>,
    pub(crate) signing_key: PrivateKey,
    /// The parent folder's hash key (HMAC key). Carried from draft creation so a
    /// photo seal can compute its `ContentHash` without re-fetching it. Empty for
    /// new-revision drafts (which don't recompute it).
    pub(crate) parent_hash_key: Vec<u8>,
}

impl ProtonDriveClient {
    /// Create a fresh-file draft: generate a node key + content key, encrypt the
    /// name/passphrase/content-key-packet to the parent, and POST the draft.
    /// Mirrors C# `NewFileDraftProvider`.
    pub(super) async fn create_file_draft(&self, spec: FileDraftSpec<'_>) -> Result<RevisionDraft> {
        let FileDraftSpec {
            parent_uid,
            name,
            media_type,
            intended_upload_size,
            aead,
            for_photos,
            override_existing_draft,
        } = spec;
        let volume_id = parent_uid.volume_id.clone();

        // Resolve the parent folder key + hash key and the membership address.
        // For photos these route to the photos volume / share.
        let parent_key = self.folder_node_key(parent_uid).await?;
        let parent_hash_key = self
            .parent_hash_key_ctx(parent_uid, &parent_key, for_photos)
            .await?;
        let (address_id, email, signing_key) = if for_photos {
            self.photos_membership_address().await?
        } else {
            self.membership_address().await?
        };

        // Generate the node key + content key and the file-creation secrets.
        // An AEAD file uses a v6 node key (C# `PgpProfile.ProtonAead`) so its v6
        // content-key PKESK is addressed to a matching v6 recipient.
        let (node, content_key) = if aead {
            (generate_node_key_aead()?, ContentKey::generate_aead())
        } else {
            (generate_node_key()?, ContentKey::generate())
        };

        let encrypted_name =
            parent_key.encrypt_and_sign(&signing_key, name.as_bytes(), true, false)?;
        let name_hash = hex::encode(hmac_sha256(&parent_hash_key, name.as_bytes()));
        let encrypted_passphrase = parent_key.encrypt(&node.passphrase)?;
        let passphrase_signature = signing_key.sign_detached(&node.passphrase)?;
        let content_key_packet = content_key.to_packet(&node.key)?;
        let content_key_signature = node.key.sign_detached(&content_key.export()?)?;

        let create_request = FileCreationRequest {
            name: encrypted_name,
            name_hash,
            parent_link_id: parent_uid.link_id.clone(),
            passphrase: encrypted_passphrase,
            passphrase_signature,
            key: node.locked_armored.clone(),
            media_type: media_type.to_owned(),
            content_key_packet: BASE64.encode(&content_key_packet),
            content_key_signature,
            signature_address: Some(email.clone()),
            client_uid: Some(self.http.session_id().to_string()),
            intended_upload_size,
        };

        let create_path = format!("v2/volumes/{volume_id}/files");
        let client_uid = self.http.session_id().to_string();

        // An upload interrupted after the draft node was created but before it was
        // sealed (e.g. a transport error on the blocks endpoint) leaves an unsealed
        // draft file of this name in the parent, and every later attempt to create
        // the same name then `AlreadyExists` (422) forever. When the conflicting
        // link is an unsealed draft — a `ConflictDraftRevisionID` with no committed
        // `ConflictRevisionID` — delete that draft node and retry. By default only
        // our own client's draft (matching client uid) is cleared; with
        // `override_existing_draft` any client's stale draft is (a draft holds no
        // committed content, so this only forfeits an in-flight upload that will
        // re-create on its next attempt — needed to recover across a daemon restart,
        // which rotates our client uid). A committed file of this name is never
        // touched: that is a real name collision the caller must resolve. Mirrors C#
        // `NewFileDraftProvider.CreateDraftAsync` + `overrideExistingDraftByOtherClient`.
        const MAX_DRAFT_ATTEMPTS: usize = 3;
        let mut created: Option<FileCreationResponse> = None;
        for _ in 0..MAX_DRAFT_ATTEMPTS {
            match self
                .http
                .post::<_, FileCreationResponse>(&create_path, &create_request)
                .await
            {
                Ok(response) => {
                    created = Some(response);
                    break;
                }
                Err(ProtonError::Api(e)) if e.code == ResponseCode::AlreadyExists => {
                    let conflict = e
                        .details
                        .as_ref()
                        .and_then(|d| serde_json::from_value::<RevisionConflict>(d.clone()).ok());
                    match conflict {
                        Some(RevisionConflict {
                            link_id: Some(link_id),
                            revision_id: None,
                            draft_revision_id: Some(_),
                            draft_client_uid,
                        }) if override_existing_draft
                            || draft_client_uid.as_deref() == Some(client_uid.as_str()) =>
                        {
                            tracing::warn!(
                                %volume_id, %link_id, override_existing_draft,
                                "deleting stale draft file node, then retrying create"
                            );
                            self.delete_draft_nodes(&volume_id, std::slice::from_ref(&link_id))
                                .await?;
                        }
                        // A committed file of this name, or a draft owned by another
                        // client we were not told to override — surface the original
                        // conflict unchanged.
                        _ => return Err(ProtonError::Api(e)),
                    }
                }
                Err(other) => return Err(other),
            }
        }
        let created = created.ok_or_else(|| {
            ProtonError::invalid_operation("file draft creation kept conflicting after retries")
        })?;

        Ok(RevisionDraft {
            volume_id,
            link_id: created.file.link_id,
            revision_id: created.file.revision_id,
            node_key: node.key,
            content_key,
            address_id: Some(address_id),
            email: Some(email),
            signing_key,
            parent_hash_key,
        })
    }

    /// Open a new-revision draft on an existing file: recover the file's node and
    /// content keys, then POST a revision based on the currently active one.
    /// Mirrors C# `NewRevisionDraftProvider`.
    pub(super) async fn create_revision_draft(
        &self,
        file_uid: &NodeUid,
        intended_upload_size: i64,
    ) -> Result<RevisionDraft> {
        let detail = self.file_link_detail(file_uid).await?;
        self.create_revision_draft_from(file_uid, detail, intended_upload_size)
            .await
    }

    /// [`create_revision_draft`](Self::create_revision_draft) from the file's
    /// link as already read.
    pub(super) async fn create_revision_draft_from(
        &self,
        file_uid: &NodeUid,
        detail: LinkDetailsDto,
        intended_upload_size: i64,
    ) -> Result<RevisionDraft> {
        let volume_id = file_uid.volume_id.clone();

        // Recover the file's existing secrets (node key + content key).
        let link = detail.link;
        let file = detail.file.ok_or_else(|| {
            ProtonError::invalid_operation(format!("node {file_uid} is not a file"))
        })?;

        let content_key_packet_b64 = file.content_key_packet.ok_or_else(|| {
            ProtonError::invalid_operation("file is missing its content key packet")
        })?;
        let content_key_packet = BASE64.decode(content_key_packet_b64.trim()).map_err(|e| {
            ProtonError::invalid_operation(format!("decode content key packet: {e}"))
        })?;
        let active_revision_id = file
            .active_revision
            .map(|r| r.id)
            .ok_or_else(|| ProtonError::invalid_operation("file has no active revision"))?;

        let parent_key = self.resolve_parent_key(&volume_id, &link).await?;
        let node_key = decrypt_link_blocking(&parent_key, &link).await?.node_key;
        let content_key = node_key.decrypt_content_key(&content_key_packet)?;

        let (address_id, email, signing_key) = self.membership_address().await?;

        // Create the revision draft, superseding the active revision.
        let client_uid = self.http.session_id().to_string();
        let request = RevisionCreationRequest {
            current_revision_id: active_revision_id,
            client_uid: Some(client_uid.clone()),
            intended_upload_size,
        };
        let path = format!(
            "v2/volumes/{volume_id}/files/{}/revisions",
            file_uid.link_id
        );

        // An upload interrupted mid-flight (e.g. the daemon was killed) leaves a
        // draft revision open on the link, and every later attempt 409s with
        // `AlreadyExists` forever. When the abandoned draft is our own client's
        // (the server echoes `ConflictDraftClientUID`), delete it and retry —
        // never touch another client's in-progress draft. Mirrors C#
        // `NewRevisionDraftProvider`.
        const MAX_DRAFT_ATTEMPTS: usize = 3;
        let mut created: Option<RevisionCreationResponse> = None;
        for _ in 0..MAX_DRAFT_ATTEMPTS {
            match self
                .http
                .post::<_, RevisionCreationResponse>(&path, &request)
                .await
            {
                Ok(response) => {
                    created = Some(response);
                    break;
                }
                Err(ProtonError::Api(ref e)) if e.code == ResponseCode::AlreadyExists => {
                    let conflict = e
                        .details
                        .as_ref()
                        .and_then(|d| serde_json::from_value::<RevisionConflict>(d.clone()).ok());
                    let Some(RevisionConflict {
                        draft_revision_id: Some(draft_id),
                        draft_client_uid: Some(owner),
                        ..
                    }) = conflict
                    else {
                        // No detail, or a draft we can't attribute — do not delete
                        // a draft that might be another client's live upload.
                        return Err(ProtonError::invalid_operation(
                            "revision draft already exists and cannot be recovered",
                        ));
                    };
                    if owner != client_uid {
                        return Err(ProtonError::invalid_operation(
                            "revision draft is held by another client",
                        ));
                    }
                    tracing::warn!(%file_uid, draft_id, "deleting our stale draft revision, then retrying");
                    self.delete_revision_by_ids(&volume_id, &file_uid.link_id, &draft_id)
                        .await?;
                }
                Err(other) => return Err(other),
            }
        }
        let created = created.ok_or_else(|| {
            ProtonError::invalid_operation("revision draft creation kept conflicting after retries")
        })?;

        Ok(RevisionDraft {
            volume_id,
            link_id: file_uid.link_id.clone(),
            revision_id: created.revision.revision_id,
            node_key,
            content_key,
            address_id: Some(address_id),
            email: Some(email),
            signing_key,
            parent_hash_key: Vec::new(),
        })
    }

    /// Permanently delete unsealed draft file nodes by link id via
    /// `POST v2/volumes/{vid}/delete_multiple`. Unlike [`delete_nodes`], this does
    /// not route through the trash — a never-sealed draft is not trashed, so the
    /// trash-delete path does not apply. A per-link `DoesNotExist` is tolerated
    /// (the draft may already be gone). Mirrors C# `LinksApiClient.DeleteMultipleAsync`
    /// as used by `NewFileDraftProvider`.
    async fn delete_draft_nodes(&self, volume_id: &VolumeId, link_ids: &[LinkId]) -> Result<()> {
        let path = format!("v2/volumes/{volume_id}/delete_multiple");
        let body = MultipleLinksRequest { link_ids };
        let response: AggregateLinksResponse = self.http.post(&path, &body).await?;
        let failures: Vec<String> = response
            .responses
            .iter()
            .filter(|pair| {
                !pair.response.is_success() && pair.response.code != ResponseCode::DoesNotExist
            })
            .map(|pair| format!("{} ({:?})", pair.link_id, pair.response.code))
            .collect();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(ProtonError::invalid_operation(format!(
                "delete draft failed for {} link(s): {}",
                failures.len(),
                failures.join(", ")
            )))
        }
    }

    /// Delete the draft of a new file whose upload failed, so it does not stand
    /// in the way of the next attempt at that name. Mirrors C# `RevisionDraft`
    /// disposal and TS `fileUploader` `deleteDraftNode`. Best effort: the
    /// caller reports the upload's own error, a failed cleanup is only logged.
    ///
    /// `sealing` says the failure came from the seal request. A seal lost in
    /// transit may still have been applied, and deleting the link would then
    /// delete the file that was just committed, so after a seal only a definite
    /// rejection by the server is cleaned up.
    pub(super) async fn abandon_file_draft(
        &self,
        draft: &RevisionDraft,
        error: &ProtonError,
        sealing: bool,
    ) {
        if !draft_cleanup_is_safe(error, sealing) {
            return;
        }
        if let Err(cleanup) = self
            .delete_draft_nodes(&draft.volume_id, std::slice::from_ref(&draft.link_id))
            .await
        {
            tracing::debug!(error = %cleanup, link = %draft.link_id, "deleting an abandoned upload draft failed");
        }
    }

    /// Seal a draft revision through [`BlockPipeline::seal`], then drop the
    /// file from the entity cache.
    pub(super) async fn seal_revision(
        &self,
        draft: &RevisionDraft,
        written: &BlockWriteResult,
        modification_time: Option<ModificationTime>,
        photos_attributes: Option<PhotosAttributesDto>,
        location: Option<PhotoLocation>,
    ) -> Result<()> {
        self.block_pipeline()
            .seal(
                draft,
                written,
                modification_time,
                photos_attributes,
                location,
            )
            .await?;
        // The cached node still names the revision this one replaced, and a
        // read served from it reported that as active until an event came in.
        // The revision is sealed whatever happens here, so a cache that cannot
        // let go of the node does not fail the upload.
        let file_uid = NodeUid::new(draft.volume_id.clone(), draft.link_id.clone());
        if let Err(error) = self.entities.remove_node(&file_uid).await {
            tracing::warn!(%error, "could not drop the cached node after sealing a revision");
        }
        Ok(())
    }
}

/// Whether a new file's draft may be deleted after its upload failed with
/// `error`. Before the seal the link holds no committed revision, so it always
/// may. After a failed seal only a definite, non-retriable rejection by the API
/// proves the revision was not committed; a transport error or a 5xx might
/// have been applied before the response was lost.
fn draft_cleanup_is_safe(error: &ProtonError, sealing: bool) -> bool {
    !sealing || (matches!(error, ProtonError::Api(_)) && !error.is_retriable())
}

#[cfg(test)]
mod tests {
    use super::draft_cleanup_is_safe;
    use proton_sdk::error::ProtonError;

    #[test]
    fn draft_cleanup_only_after_a_definite_seal_rejection() {
        use proton_sdk::api::ResponseCode;
        use proton_sdk::error::ProtonApiError;

        let api = |code, http_status| {
            ProtonError::Api(ProtonApiError {
                code,
                http_status,
                message: String::new(),
                details: None,
            })
        };
        let rejected = api(ResponseCode::InvalidRequirements, 422);
        let unavailable = api(ResponseCode::Unknown, 503);
        let lost = ProtonError::invalid_operation("connection reset");

        // Blocks never reached the seal: the draft holds nothing committed.
        assert!(draft_cleanup_is_safe(&lost, false));
        assert!(draft_cleanup_is_safe(&unavailable, false));
        // The seal may have been applied unless the server clearly refused it.
        assert!(draft_cleanup_is_safe(&rejected, true));
        assert!(!draft_cleanup_is_safe(&unavailable, true));
        assert!(!draft_cleanup_is_safe(&lost, true));
    }
}
