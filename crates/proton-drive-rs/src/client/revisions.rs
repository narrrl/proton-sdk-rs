//! The revisions of a file.

use proton_sdk::crypto::PrivateKey;
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{LinkId, NodeUid, VolumeId};
use proton_sdk::telemetry::TelemetryExt;

use super::{ProtonDriveClient, is_not_found};
use crate::crypto::decrypt_extended_attributes_verified;
use crate::dtos::{
    BlockDto, RevisionDto, RevisionListItemDto, RevisionListResponse, RevisionMetadataResponse,
};
use crate::node::{NodeKind, RevisionState};
use crate::revision::Revision;

impl ProtonDriveClient {
    /// List a file's revision history, newest state first as the server orders it.
    ///
    /// Mirrors TS `NodesRevisons.iterateRevisions`
    /// (`GET v2/volumes/{vid}/files/{lid}/revisions`). Only **active** and
    /// **superseded** revisions are returned: the listing also carries drafts —
    /// in-flight uploads that have no readable content — and TS filters them out
    /// the same way. A file always has exactly one active revision unless an
    /// upload is mid-flight.
    ///
    /// Each revision's extended attributes are decrypted with the file's node
    /// key to fill the `claimed_*` fields; a revision whose `XAttr` is absent or
    /// unreadable is still returned, with those fields `None`.
    pub async fn enumerate_revisions(&self, file_uid: &NodeUid) -> Result<Vec<Revision>> {
        let mut timer = self.telemetry.start("enumerate_revisions");

        let node_key = self.file_node_key(file_uid).await?;
        let path = format!(
            "v2/volumes/{}/files/{}/revisions",
            file_uid.volume_id, file_uid.link_id
        );
        let response: RevisionListResponse = self.http.get(&path).await?;

        let mut revisions = Vec::new();
        for item in response.revisions {
            if !is_listable_revision_state(item.state) {
                continue;
            }
            revisions.push(self.build_revision(file_uid, &node_key, item).await);
        }

        timer.attr("revision_count", revisions.len());
        timer.success();
        Ok(revisions)
    }

    /// Fetch one revision's metadata by id.
    ///
    /// Mirrors TS `NodesRevisons.getRevision`. `NoBlockUrls=true`: this is a
    /// metadata read, and asking for block URLs would make the server mint
    /// short-lived storage tokens nothing here uses.
    pub async fn get_revision(
        &self,
        file_uid: &NodeUid,
        revision_id: &str,
    ) -> Result<Option<Revision>> {
        let node_key = self.file_node_key(file_uid).await?;
        let path = format!(
            "v2/volumes/{}/files/{}/revisions/{}?NoBlockUrls=true",
            file_uid.volume_id, file_uid.link_id, revision_id
        );
        let response: RevisionMetadataResponse = match self.http.get(&path).await {
            Ok(response) => response,
            // A revision that is not there is a successful lookup, not an error.
            Err(e) if is_not_found(&e) => return Ok(None),
            Err(e) => return Err(e),
        };

        Ok(Some(
            self.build_revision(file_uid, &node_key, response.revision)
                .await,
        ))
    }

    /// Make an older revision current again.
    ///
    /// Mirrors TS `NodesRevisons.restoreRevision`
    /// (`POST …/revisions/{rid}/restore`). The server does **not** move the
    /// pointer in place: restoring creates a *new* active revision with the old
    /// content, so the revision that was active before stays in the history as
    /// superseded and `revision_id` keeps identifying the one restored *from*.
    ///
    /// **The restore is asynchronous.** The server answers HTTP 202 and applies
    /// it in the background, so a read issued straight afterwards may still see
    /// the previous active revision. Poll
    /// [`enumerate_revisions`](Self::enumerate_revisions) (or re-read the file)
    /// until the new revision appears rather than assuming it is live on return.
    ///
    /// The file's cached entry is dropped, since its active revision — and with
    /// it the size and modification time a caller just read — has changed.
    pub async fn restore_revision(&self, file_uid: &NodeUid, revision_id: &str) -> Result<()> {
        let mut timer = self.telemetry.start("restore_revision");
        let path = format!(
            "v2/volumes/{}/files/{}/revisions/{}/restore",
            file_uid.volume_id, file_uid.link_id, revision_id
        );
        // An empty *object*, not `()`: serde renders the unit type as `null`,
        // which the API rejects with "JSON parsing of request body failed".
        let result: Result<proton_sdk::api::ApiResponse> =
            self.http.post(&path, &serde_json::json!({})).await;

        match result {
            Ok(_) => {}
            // Restore is processed asynchronously: the server answers HTTP 202
            // with an envelope whose code is not `1000`, which the generic
            // response parser reports as an error. The request was accepted, so
            // treat it as success — the new active revision appears once the
            // server finishes, which a subsequent read observes.
            Err(ProtonError::Api(e)) if e.http_status == 202 => {}
            Err(e) => return Err(e),
        }

        self.entities.remove_node(file_uid).await?;
        timer.success();
        Ok(())
    }

    /// Permanently delete one revision from a file's history.
    ///
    /// Mirrors TS `NodesRevisons.deleteRevision`. The content is unrecoverable.
    /// Deleting the *active* revision is rejected by the server — restore a
    /// different one first, or delete the file itself.
    pub async fn delete_revision(&self, file_uid: &NodeUid, revision_id: &str) -> Result<()> {
        let mut timer = self.telemetry.start("delete_revision");
        self.delete_revision_by_ids(&file_uid.volume_id, &file_uid.link_id, revision_id)
            .await?;
        timer.success();
        Ok(())
    }

    /// Turn a listing entry into a public [`Revision`], decrypting its extended
    /// attributes for the `claimed_*` fields.
    ///
    /// Infallible by construction: unreadable attributes are logged and leave
    /// the claimed fields `None`, because a revision the caller cannot describe
    /// in full is still one they may want to restore or delete.
    async fn build_revision(
        &self,
        file_uid: &NodeUid,
        node_key: &PrivateKey,
        item: RevisionListItemDto,
    ) -> Revision {
        let common = match &item.extended_attributes {
            Some(xattr) => match decrypt_extended_attributes_verified(
                &self.account,
                node_key,
                item.signature_email.as_deref(),
                xattr,
            )
            .await
            {
                Ok((attrs, _status)) => attrs.common,
                Err(e) => {
                    tracing::debug!(
                        revision_id = %item.id,
                        error = %e,
                        "revision extended attributes did not decrypt"
                    );
                    None
                }
            },
            None => None,
        };

        Revision {
            file_uid: file_uid.clone(),
            revision_id: item.id,
            state: RevisionState::from_raw(item.state),
            creation_time: item.creation_time,
            size_on_storage: item.size,
            claimed_size: common.as_ref().and_then(|c| c.size),
            claimed_modification_time: common.as_ref().and_then(|c| c.modification_time.clone()),
            claimed_sha1: common
                .as_ref()
                .and_then(|c| c.digests.as_ref())
                .and_then(|d| d.sha1.clone()),
            signature_email: item.signature_email.filter(|email| !email.is_empty()),
            has_thumbnails: !item.thumbnails.is_empty(),
        }
    }

    /// Delete a revision (`DELETE v2/volumes/{vid}/files/{lid}/revisions/{rid}`).
    /// Used to clear an abandoned draft revision left by an interrupted upload;
    /// the server permits a writer to delete its own drafts. Mirrors C#
    /// `FilesApiClient.DeleteRevisionAsync`.
    pub(super) async fn delete_revision_by_ids(
        &self,
        volume_id: &VolumeId,
        link_id: &LinkId,
        revision_id: &str,
    ) -> Result<()> {
        let path = format!("v2/volumes/{volume_id}/files/{link_id}/revisions/{revision_id}");
        let _: proton_sdk::api::ApiResponse = self.http.delete(&path).await?;
        Ok(())
    }

    /// The revision that was active when this client last read the node, if it
    /// still remembers. A hint: another client may have replaced it since.
    pub(super) async fn cached_active_revision(&self, uid: &NodeUid) -> Option<String> {
        match self.entities.try_get_node(uid).await.ok()??.node.kind {
            NodeKind::File {
                active_revision_id, ..
            } => active_revision_id,
            NodeKind::Folder => None,
        }
    }

    /// The revision's metadata and its full, ordered block table.
    ///
    /// The paging, ordering and contiguity rules are identical on the visitor
    /// path, so they live in
    /// [`RevisionTransport::list_blocks`](crate::transport::RevisionTransport)
    /// and this is the authenticated entry point to them.
    pub(crate) async fn fetch_revision_blocks(
        &self,
        volume_id: &VolumeId,
        link_id: &LinkId,
        revision_id: &str,
    ) -> Result<(RevisionDto, Vec<BlockDto>)> {
        self.revision_transport()
            .list_blocks(volume_id, link_id, revision_id)
            .await
    }
}

/// Whether a listed revision is one a history view should show.
///
/// Only active (1) and superseded (2) qualify — TS
/// `NodeAPIService.getRevisions` filters the same pair. Drafts (0) are
/// in-flight uploads with no readable content, and an absent state cannot be
/// vouched for.
///
/// This deliberately inspects the **wire** value rather than mapping through
/// [`RevisionState::from_raw`] first: that mapping folds draft and unknown into
/// `Active`, which is correct for a link's *active* revision (where the state is
/// often omitted) but would silently promote a draft here.
fn is_listable_revision_state(state: Option<i32>) -> bool {
    matches!(state, Some(1) | Some(2))
}

#[cfg(test)]
mod tests {
    use super::is_listable_revision_state;
    use crate::node::RevisionState;

    #[test]
    fn only_sealed_revisions_are_listable() {
        assert!(is_listable_revision_state(Some(1)), "active");
        assert!(is_listable_revision_state(Some(2)), "superseded");
        // A draft has no readable content, and `RevisionState::from_raw` would
        // map it to Active — the exact trap this predicate exists to avoid.
        assert!(!is_listable_revision_state(Some(0)), "draft");
        assert!(!is_listable_revision_state(None), "unstated");
        assert!(!is_listable_revision_state(Some(99)), "unknown");
        assert_eq!(RevisionState::from_raw(Some(0)), RevisionState::Active);
    }
}
