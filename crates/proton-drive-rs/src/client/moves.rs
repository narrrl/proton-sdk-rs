//! Renaming, moving and copying nodes.

use std::collections::{HashMap, HashSet, VecDeque};

use futures::stream;
use futures::stream::{StreamExt, TryStreamExt};
use proton_sdk::api::ResponseCode;
use proton_sdk::crypto::PrivateKey;
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{LinkId, NodeUid};
use proton_sdk::telemetry::TelemetryExt;

use super::nodes::{is_proton_document, reencrypt_name, validate_node_name};
use super::sharing::run_context_share_mutation;
use super::{MAX_BATCH_COUNT, ProtonDriveClient, aggregate_outcomes, hmac_sha256};
use crate::dtos::{
    AggregateLinksResponse, CopyLinkRequest, CopyLinkResponse, LinkDto, MoveLinkRequest,
    MoveMultipleLinksItem, MoveMultipleLinksRequest, RenameLinkRequest,
};
use crate::node::NodeMoveItem;

/// The re-encrypted material a single node needs to move under a new parent,
/// produced by `ProtonDriveClient::build_move_parts`.
struct MoveParts {
    passphrase: String,
    encrypted_name: String,
    name_hash: String,
    original_hash: String,
    /// A fresh signature over the passphrase, for an anonymously signed node.
    anonymous_signature: Option<String>,
    /// The name the node carries now, decrypted.
    current_name: Vec<u8>,
}

/// A batch move in progress: what is left to send, and what is ready to report.
struct MoveRun {
    parent: NodeUid,
    /// The membership address names — and anonymous nodes' passphrases — are
    /// signed as.
    email: String,
    queue: VecDeque<PreparedMove>,
    outcomes: VecDeque<(NodeUid, Result<()>)>,
}

/// One node's move, encrypted and ready for a batch (C# `PreparedNodeMoveItem`).
struct PreparedMove {
    uid: NodeUid,
    item: MoveMultipleLinksItem,
    /// Where the move was prepared from, and the name it carried then: what a
    /// retry checks the server's copy against.
    source_parent: Option<LinkId>,
    current_name: Vec<u8>,
    anonymous: bool,
    /// Whether `item.original_hash` already came from the server, which makes a
    /// second `InvalidRequirements` final.
    retried: bool,
}

impl ProtonDriveClient {
    /// Rename `uid` to `new_name`, re-encrypting the name to its parent folder.
    ///
    /// Mirrors C# `NodeOperations.RenameAsync` / `RenameLinkRequest`: encrypt and
    /// sign the new name to the parent, recompute its name hash, and send the
    /// node's *current* name hash as `OriginalHash`. `new_media_type` is sent as
    /// the link's `MIMEType` verbatim (C# `RenameNodeAsync`'s `newMediaType`):
    /// pass the file's current media type to keep it, or `None` (e.g. for a
    /// folder) to send no media type. Live validation pending.
    pub async fn rename_node(
        &self,
        uid: &NodeUid,
        new_name: &str,
        new_media_type: Option<&str>,
    ) -> Result<()> {
        let mut timer = self.telemetry.start("rename_node");
        validate_node_name(new_name)?;
        let details = self
            .get_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        let detail = details
            .links
            .into_iter()
            .next()
            .ok_or_else(|| ProtonError::invalid_operation(format!("node {uid} not found")))?;
        let link = detail.link;

        let parent_id = link
            .parent_id
            .clone()
            .ok_or_else(|| ProtonError::invalid_operation("cannot rename the root node"))?;
        let parent_uid = NodeUid::new(uid.volume_id.clone(), parent_id);

        let parent_key = self.folder_node_key(&parent_uid).await?;
        let parent_hash_key = self.parent_hash_key(&parent_uid, &parent_key).await?;
        let (_address_id, email, signing_key) = self.membership_address().await?;

        // The original (current) name hash: from cache if the node was read
        // earlier (C# reads it from `CachedNodeInfo`), else from the link DTO,
        // else recomputed from the decrypted name.
        let original_hash = self
            .original_name_hash(uid, &link, &parent_key, &parent_hash_key)
            .await?;

        let encrypted_name = reencrypt_name(
            &parent_key,
            &link.name,
            &parent_key,
            &signing_key,
            new_name.as_bytes(),
        )?;
        let name_hash = hex::encode(hmac_sha256(&parent_hash_key, new_name.as_bytes()));
        let media_type = new_media_type.map(str::to_owned);

        let request = RenameLinkRequest {
            name: encrypted_name,
            name_hash,
            name_signature_email: Some(email),
            media_type,
            original_hash,
        };
        let path = format!("v2/volumes/{}/links/{}/rename", uid.volume_id, uid.link_id);
        let _: proton_sdk::api::ApiResponse = self.http.put(&path, &request).await?;
        self.forget_changed_node(uid).await;
        timer.success();
        Ok(())
    }

    /// Move `uid` under `new_parent`, re-encrypting its passphrase and name to
    /// the destination folder.
    ///
    /// Mirrors C# `NodeOperations.MoveAsync` / `MoveLinkRequest`: the node
    /// passphrase is *rewrapped* to the destination parent key
    /// (`destinationKey.EncryptSessionKey(currentKey.DecryptSessionKey(...))`) so
    /// the secret — and thus the locked node key and its
    /// `NodePassphraseSignature` — is unchanged; the name is re-encrypted + signed
    /// to the destination; `Hash` is the new name hash under the destination's
    /// hash key, `OriginalHash` the current hash under the source parent's. Only
    /// same-volume moves are supported — cross-volume is rejected here, mirroring
    /// C# `NodeOperations.MoveSingleAsync`, which throws for differing volumes
    /// too (there is no cross-volume move in the C# public API). Live validation
    /// pending.
    pub async fn move_node(&self, uid: &NodeUid, new_parent: &NodeUid) -> Result<()> {
        let mut timer = self.telemetry.start("move_node");
        if uid.volume_id != new_parent.volume_id {
            return Err(ProtonError::invalid_operation(
                "cross-volume move is not supported",
            ));
        }

        let details = self
            .get_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        let link = details
            .links
            .into_iter()
            .next()
            .ok_or_else(|| ProtonError::invalid_operation(format!("node {uid} not found")))?
            .link;

        let dest_parent_key = self.folder_node_key(new_parent).await?;
        let dest_hash_key = self.parent_hash_key(new_parent, &dest_parent_key).await?;
        let (_address_id, email, signing_key) = self.membership_address().await?;

        let parts = self
            .build_move_parts(
                uid,
                &link,
                None,
                &dest_parent_key,
                &dest_hash_key,
                &signing_key,
            )
            .await?;

        let request = MoveLinkRequest {
            parent_link_id: new_parent.link_id.clone(),
            passphrase: parts.passphrase,
            // The rewrap preserves the plaintext, so the existing detached
            // signature stays valid and is not re-sent (C# `MoveSingleAsync`
            // sends `PassphraseSignature = null` for signed nodes). Passing the
            // link's own value back is wrong: the API returns it as an empty
            // string for these nodes, and a serialized empty
            // `NodePassphraseSignature` is rejected 400 "should not be empty".
            // An anonymously signed node has no signer to keep, so the mover
            // signs its passphrase and names itself as `SignatureEmail`.
            signature_email: parts.anonymous_signature.as_ref().map(|_| email.clone()),
            passphrase_signature: parts.anonymous_signature,
            name: parts.encrypted_name,
            name_signature_email: email,
            name_hash: parts.name_hash,
            original_hash: parts.original_hash,
        };
        let path = format!("v2/volumes/{}/links/{}/move", uid.volume_id, uid.link_id);
        let client = self.clone();
        let _: proton_sdk::api::ApiResponse = run_context_share_mutation(
            self.context_share_gate.clone(),
            self.cache.clone(),
            async move { client.http.put(&path, &request).await },
        )
        .await?;
        self.forget_changed_node(uid).await;
        timer.success();
        Ok(())
    }

    /// Drop the cached entry of a node this client just renamed, moved,
    /// trashed, restored or deleted, so the next read sees the change rather
    /// than the node as it was.
    /// The event feed would drop it too, but only once its echo arrives.
    pub(super) async fn forget_changed_node(&self, uid: &NodeUid) {
        if let Err(error) = self.entities.remove_node(uid).await {
            tracing::warn!(%error, %uid, "could not drop the cached node after a change");
        }
    }

    /// Copy `uid` under `new_parent` on the server, without downloading it, and
    /// return the copy's uid. A file is copied with its content and a folder
    /// with its subtree. `name` renames the copy; `None` keeps the name.
    ///
    /// Mirrors TS `NodesManagement.copyNode`
    /// (`POST volumes/{vid}/links/{lid}/copy`). The crypto is the move's, from
    /// `build_move_parts`: the passphrase is rewrapped
    /// to the new parent, so the node key and its content key stay the same,
    /// and the name is encrypted and signed by the My Files address. Unlike
    /// [`move_node`](Self::move_node), the new parent may be on another volume.
    ///
    /// A name already taken in `new_parent` fails with
    /// [`ResponseCode::AlreadyExists`](proton_sdk::api::ResponseCode::AlreadyExists);
    /// [`get_available_name`](Self::get_available_name) finds a free one.
    pub async fn copy_node(
        &self,
        uid: &NodeUid,
        new_parent: &NodeUid,
        name: Option<&str>,
    ) -> Result<NodeUid> {
        let mut timer = self.telemetry.start("copy_node");
        if let Some(name) = name {
            validate_node_name(name)?;
        }

        let details = self
            .get_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        let link = details
            .links
            .into_iter()
            .next()
            .ok_or_else(|| ProtonError::invalid_operation(format!("node {uid} not found")))?
            .link;

        let dest_parent_key = self.folder_node_key(new_parent).await?;
        let dest_hash_key = self.parent_hash_key(new_parent, &dest_parent_key).await?;
        let (_address_id, email, signing_key) = self.membership_address().await?;

        let parts = self
            .build_move_parts(
                uid,
                &link,
                name,
                &dest_parent_key,
                &dest_hash_key,
                &signing_key,
            )
            .await?;

        let request = CopyLinkRequest {
            target_volume_id: new_parent.volume_id.clone(),
            target_parent_link_id: new_parent.link_id.clone(),
            passphrase: parts.passphrase,
            signature_email: parts.anonymous_signature.as_ref().map(|_| email.clone()),
            passphrase_signature: parts.anonymous_signature,
            name: parts.encrypted_name,
            name_signature_email: email,
            name_hash: parts.name_hash,
        };
        let path = format!("volumes/{}/links/{}/copy", uid.volume_id, uid.link_id);
        let response: CopyLinkResponse = self.http.post(&path, &request).await?;
        timer.success();
        // The copy lives with its new parent, whichever volume the source was
        // on. (TS builds the uid from the source volume, which only holds for
        // a copy within one volume.)
        Ok(NodeUid::new(new_parent.volume_id.clone(), response.link_id))
    }

    /// Move several nodes under a single destination parent, keeping their
    /// names. Collects [`move_nodes_streaming`](Self::move_nodes_streaming) —
    /// see it for batching, retries and anonymously signed nodes. Mirrors C#
    /// `ProtonDriveClient.MoveNodesAsync` (`PUT volumes/{vid}/links/move-multiple`,
    /// no `v2/` prefix). Same-volume only. Live validation pending.
    ///
    /// One outcome per input uid, in input order: a node that fails —
    /// cross-volume, unknown link, crypto, or a per-link error code in the batch
    /// envelope — does not stop the others, and a uid listed twice is moved once
    /// with both positions reporting that outcome. The outer `Err` is reserved
    /// for failures that make the whole call impossible (destination key, hash
    /// key, signing address, link lookup).
    pub async fn move_nodes(
        &self,
        uids: &[NodeUid],
        new_parent: &NodeUid,
    ) -> Result<Vec<(NodeUid, Result<()>)>> {
        let mut timer = self.telemetry.start("move_nodes");
        timer.attr("node_count", uids.len());

        let mut seen: HashSet<&NodeUid> = HashSet::with_capacity(uids.len());
        let items: Vec<NodeMoveItem> = uids
            .iter()
            .filter(|uid| seen.insert(*uid))
            .map(|uid| NodeMoveItem {
                uid: uid.clone(),
                target_name: None,
                new_media_type: None,
            })
            .collect();
        let mut outcomes: HashMap<NodeUid, Result<()>> = self
            .move_nodes_streaming(items, new_parent.clone())
            .try_collect()
            .await?;

        // A repeated uid cannot take the owned `Result` twice, so keep each
        // node's error text to rebuild the outcome for its later positions.
        let mut repeats: HashMap<&NodeUid, Option<String>> = HashMap::new();
        let results: Vec<(NodeUid, Result<()>)> = uids
            .iter()
            .map(|uid| {
                let outcome = match outcomes.remove(uid) {
                    Some(outcome) => {
                        repeats.insert(uid, outcome.as_ref().err().map(|e| e.to_string()));
                        outcome
                    }
                    None => match repeats.get(uid) {
                        Some(None) => Ok(()),
                        Some(Some(message)) => Err(ProtonError::invalid_operation(message.clone())),
                        None => Err(ProtonError::invalid_operation(format!(
                            "move produced no outcome for node {uid}"
                        ))),
                    },
                };
                (uid.clone(), outcome)
            })
            .collect();
        timer.attr(
            "failed_count",
            results.iter().filter(|(_, r)| r.is_err()).count(),
        );
        timer.success();
        Ok(results)
    }

    /// Move nodes under one parent — renaming each on the way when its
    /// [`NodeMoveItem::target_name`] says so — yielding every node's outcome as
    /// the batch carrying it comes back. Mirrors C#
    /// `NodeMoveOperation.MoveMultipleAsync` (upstream `5cbbb0ad`, streamed since
    /// `e33712b9`). Live validation pending.
    ///
    /// - Batches hold at most `MAX_BATCH_COUNT` links and never mix
    ///   anonymously signed nodes with signed ones: an anonymous node's
    ///   passphrase is signed afresh by the mover, and the request's
    ///   `SignatureEmail` then names the mover for every link in it.
    /// - A link rejected with `InvalidRequirements` (2000) — the `OriginalHash`
    ///   sent no longer matches — is retried once with the name hash the server
    ///   holds, provided the node still sits under the parent, with the name, the
    ///   move was prepared against. Otherwise it fails as out of sync.
    /// - Per-node failures are outcomes: cross-volume, an invalid target name, a
    ///   link that does not exist, crypto, a per-link error code (kept as
    ///   [`ProtonError::Api`], so `AlreadyExists`, `TooManyChildren` and the rest
    ///   stay matchable). A batch whose request fails outright charges that to
    ///   every node it carried, and the stream carries on.
    /// - The outer `Err` ends the stream: the move could not start at all
    ///   (destination key, hash key, signing address, link lookup).
    ///
    /// Outcome order follows completion, not input. A uid listed twice is moved
    /// once; its second entry gets an error of its own.
    pub fn move_nodes_streaming<'a>(
        &'a self,
        items: Vec<NodeMoveItem>,
        new_parent: NodeUid,
    ) -> impl futures::Stream<Item = Result<(NodeUid, Result<()>)>> + 'a {
        stream::once(self.prepare_moves(items, new_parent)).flat_map(move |prepared| match prepared
        {
            Ok(run) => self.submit_moves(run).left_stream(),
            Err(e) => stream::iter([Err(e)]).right_stream(),
        })
    }

    /// Validate, look up and encrypt every move up front; what fails here is
    /// already an outcome.
    async fn prepare_moves(&self, items: Vec<NodeMoveItem>, parent: NodeUid) -> Result<MoveRun> {
        let mut outcomes = VecDeque::new();
        let mut seen: HashSet<LinkId> = HashSet::with_capacity(items.len());
        let mut targets = Vec::with_capacity(items.len());
        for item in items {
            let rejected = if item.uid.volume_id != parent.volume_id {
                Some(ProtonError::invalid_operation(
                    "cross-volume move is not supported",
                ))
            } else if let Some(Err(e)) = item.target_name.as_deref().map(validate_node_name) {
                Some(e)
            } else if !seen.insert(item.uid.link_id.clone()) {
                Some(ProtonError::invalid_operation(format!(
                    "node {} is listed more than once in one move",
                    item.uid
                )))
            } else {
                None
            };
            match rejected {
                Some(e) => outcomes.push_back((item.uid, Err(e))),
                None => targets.push(item),
            }
        }

        let mut run = MoveRun {
            parent,
            email: String::new(),
            queue: VecDeque::with_capacity(targets.len()),
            outcomes,
        };
        if targets.is_empty() {
            return Ok(run);
        }

        let dest_parent_key = self.folder_node_key(&run.parent).await?;
        let dest_hash_key = self.parent_hash_key(&run.parent, &dest_parent_key).await?;
        let (_address_id, email, signing_key) = self.membership_address().await?;
        run.email = email;

        let link_ids: Vec<LinkId> = targets
            .iter()
            .map(|item| item.uid.link_id.clone())
            .collect();
        let mut links: HashMap<LinkId, LinkDto> = HashMap::with_capacity(link_ids.len());
        // Proton documents, whose media type a move must keep.
        let mut documents: HashSet<LinkId> = HashSet::new();
        for chunk in link_ids.chunks(MAX_BATCH_COUNT) {
            let details = self.get_link_details(&run.parent.volume_id, chunk).await?;
            for detail in details.links {
                if detail
                    .file
                    .as_ref()
                    .is_some_and(|file| is_proton_document(&file.media_type))
                {
                    documents.insert(detail.link.id.clone());
                }
                links.insert(detail.link.id.clone(), detail.link);
            }
        }

        for item in targets {
            let Some(link) = links.get(&item.uid.link_id) else {
                let error = ProtonError::invalid_operation(format!("node {} not found", item.uid));
                run.outcomes.push_back((item.uid, Err(error)));
                continue;
            };
            let parts = match self
                .build_move_parts(
                    &item.uid,
                    link,
                    item.target_name.as_deref(),
                    &dest_parent_key,
                    &dest_hash_key,
                    &signing_key,
                )
                .await
            {
                Ok(parts) => parts,
                Err(e) => {
                    run.outcomes.push_back((item.uid, Err(e)));
                    continue;
                }
            };
            run.queue.push_back(PreparedMove {
                item: MoveMultipleLinksItem {
                    link_id: item.uid.link_id.clone(),
                    name: parts.encrypted_name,
                    passphrase: parts.passphrase,
                    name_hash: parts.name_hash,
                    original_hash: parts.original_hash,
                    passphrase_signature: parts.anonymous_signature.clone(),
                    media_type: move_media_type(
                        link,
                        documents.contains(&link.id),
                        item.new_media_type.as_deref(),
                    ),
                },
                anonymous: parts.anonymous_signature.is_some(),
                source_parent: link.parent_id.clone(),
                current_name: parts.current_name,
                retried: false,
                uid: item.uid,
            });
        }
        Ok(run)
    }

    /// Send the prepared moves batch by batch, reporting as each lands.
    fn submit_moves<'a>(
        &'a self,
        run: MoveRun,
    ) -> impl futures::Stream<Item = Result<(NodeUid, Result<()>)>> + 'a {
        stream::unfold(run, move |mut run| async move {
            loop {
                if let Some(outcome) = run.outcomes.pop_front() {
                    return Some((Ok(outcome), run));
                }
                let batch = take_move_batch(&mut run.queue);
                if batch.is_empty() {
                    return None;
                }
                self.submit_move_batch(&mut run, batch).await;
            }
        })
    }

    async fn submit_move_batch(&self, run: &mut MoveRun, batch: Vec<PreparedMove>) {
        let anonymous = batch.first().is_some_and(|prepared| prepared.anonymous);
        let request = MoveMultipleLinksRequest {
            parent_link_id: run.parent.link_id.clone(),
            links: batch.iter().map(|prepared| prepared.item.clone()).collect(),
            name_signature_email: run.email.clone(),
            signature_email: anonymous.then(|| run.email.clone()),
        };
        let path = format!("volumes/{}/links/move-multiple", run.parent.volume_id);
        let client = self.clone();
        let result: Result<AggregateLinksResponse> = run_context_share_mutation(
            self.context_share_gate.clone(),
            self.cache.clone(),
            async move { client.http.put(&path, &request).await },
        )
        .await;
        let response = match result {
            Ok(response) => response,
            Err(e) => {
                // The batch failed as a whole; charge it to every node it
                // carried and keep going, so one bad batch cannot mask the rest.
                // An API error keeps its code on every node: a one-link batch
                // rejected as a whole is how a name collision usually arrives,
                // and callers branch on that code.
                for prepared in batch {
                    let error = match &e {
                        ProtonError::Api(api) => ProtonError::Api(api.clone()),
                        other => ProtonError::invalid_operation(other.to_string()),
                    };
                    run.outcomes.push_back((prepared.uid, Err(error)));
                }
                return;
            }
        };

        let mut per_link: HashMap<LinkId, Result<()>> =
            aggregate_outcomes(response).into_iter().collect();
        for mut prepared in batch {
            match per_link.remove(&prepared.uid.link_id) {
                Some(Err(ProtonError::Api(error)))
                    if error.code == ResponseCode::InvalidRequirements && !prepared.retried =>
                {
                    match self.remote_original_hash(&prepared).await {
                        Ok(hash) => {
                            prepared.item.original_hash = hash;
                            prepared.retried = true;
                            run.queue.push_back(prepared);
                        }
                        Err(e) => run.outcomes.push_back((prepared.uid, Err(e))),
                    }
                }
                Some(outcome) => {
                    if outcome.is_ok() {
                        self.forget_changed_node(&prepared.uid).await;
                    }
                    run.outcomes.push_back((prepared.uid, outcome));
                }
                None => {
                    let error = ProtonError::invalid_operation(format!(
                        "move returned no response for node {}",
                        prepared.uid
                    ));
                    run.outcomes.push_back((prepared.uid, Err(error)));
                }
            }
        }
    }

    /// The name hash the server holds for a node whose move it rejected as out
    /// of date (C# `PrepareItemWithRemoteNameDigestAsync`). Only a node still
    /// under the parent, and with the name, the move was prepared against
    /// qualifies: anything else changed underneath the move, and retrying would
    /// undo that change.
    async fn remote_original_hash(&self, prepared: &PreparedMove) -> Result<String> {
        let out_of_sync = || {
            ProtonError::invalid_operation(format!(
                "node {} changed while it was being moved",
                prepared.uid
            ))
        };
        let details = self
            .get_link_details(
                &prepared.uid.volume_id,
                std::slice::from_ref(&prepared.uid.link_id),
            )
            .await?;
        let link = details
            .links
            .into_iter()
            .next()
            .ok_or_else(|| {
                ProtonError::invalid_operation(format!("node {} not found", prepared.uid))
            })?
            .link;
        let (Some(parent_id), Some(hash)) = (&link.parent_id, &link.name_hash) else {
            return Err(out_of_sync());
        };
        if Some(parent_id) != prepared.source_parent.as_ref() || hash.is_empty() {
            return Err(out_of_sync());
        }
        let parent_uid = NodeUid::new(prepared.uid.volume_id.clone(), parent_id.clone());
        let parent_key = self.folder_node_key(&parent_uid).await?;
        if parent_key.decrypt_armored_message(&link.name)? != prepared.current_name {
            return Err(out_of_sync());
        }
        Ok(hash.clone())
    }

    /// Build the per-node move crypto shared by [`move_node`] and
    /// [`move_nodes_streaming`]: resolve the source parent, rewrap the passphrase
    /// to `dest_parent_key`, encrypt + sign the name (`target_name`, else the
    /// current one) to the destination, and compute the new name hash (under
    /// `dest_hash_key`) and the original hash (under the source parent's hash
    /// key). An anonymously signed node also gets its passphrase signed by
    /// `signing_key`, as C# does from `PassphraseForAnonymousMove`. Mirrors the
    /// body of C# `MoveSingleAsync` / `NodeMoveOperation.TryPrepareItemAsync`.
    async fn build_move_parts(
        &self,
        uid: &NodeUid,
        link: &LinkDto,
        target_name: Option<&str>,
        dest_parent_key: &PrivateKey,
        dest_hash_key: &[u8],
        signing_key: &PrivateKey,
    ) -> Result<MoveParts> {
        let parent_id = link
            .parent_id
            .clone()
            .ok_or_else(|| ProtonError::invalid_operation("cannot move the root node"))?;
        let source_parent_uid = NodeUid::new(uid.volume_id.clone(), parent_id);

        let source_parent_key = self.folder_node_key(&source_parent_uid).await?;
        let source_hash_key = self
            .parent_hash_key(&source_parent_uid, &source_parent_key)
            .await?;
        let current_name = source_parent_key.decrypt_armored_message(&link.name)?;
        let original_hash = self
            .original_name_hash(uid, link, &source_parent_key, &source_hash_key)
            .await?;

        let passphrase = source_parent_key.rewrap_message_to(&link.passphrase, dest_parent_key)?;
        let anonymous_signature =
            anonymous_passphrase_signature(link, &source_parent_key, signing_key)?;

        let name = target_name.map_or(current_name.as_slice(), str::as_bytes);
        let encrypted_name = reencrypt_name(
            &source_parent_key,
            &link.name,
            dest_parent_key,
            signing_key,
            name,
        )?;
        let name_hash = hex::encode(hmac_sha256(dest_hash_key, name));

        Ok(MoveParts {
            passphrase,
            encrypted_name,
            name_hash,
            original_hash,
            anonymous_signature,
            current_name,
        })
    }
}

/// A signature over the node passphrase, for a node whose passphrase nobody
/// signed, such as an upload through a public link. `None` for a signed node:
/// the rewrap keeps the passphrase, so its signature stays valid, and the API
/// rejects a second one.
pub(super) fn anonymous_passphrase_signature(
    link: &LinkDto,
    parent_key: &PrivateKey,
    signing_key: &PrivateKey,
) -> Result<Option<String>> {
    if link
        .signature_email
        .as_deref()
        .is_some_and(|email| !email.is_empty())
    {
        return Ok(None);
    }
    let passphrase = parent_key.decrypt_armored_message(&link.passphrase)?;
    Ok(Some(signing_key.sign_detached(&passphrase)?))
}

/// The next request's worth of moves, taken from the front of `queue`: at most
/// `MAX_BATCH_COUNT`, all signed the same way, the rest left in order (C#
/// `MoveBatch.TryAddToCurrentBatch`). An anonymous node's request names the
/// mover as `SignatureEmail`, which a signed node's must not.
fn take_move_batch(queue: &mut VecDeque<PreparedMove>) -> Vec<PreparedMove> {
    let Some(anonymous) = queue.front().map(|prepared| prepared.anonymous) else {
        return Vec::new();
    };
    let mut batch = Vec::new();
    let mut rest = VecDeque::with_capacity(queue.len());
    for prepared in queue.drain(..) {
        if batch.len() < MAX_BATCH_COUNT && prepared.anonymous == anonymous {
            batch.push(prepared);
        } else {
            rest.push_back(prepared);
        }
    }
    *queue = rest;
    batch
}

/// The media type a move sends for `link` (C# `NodeMoveOperation.ToApiRequest`):
/// only a file takes one, and an empty one leaves the current type, since the
/// API rejects an empty `MIMEType`. A Proton document keeps its own: its media
/// type is what makes it a document.
fn move_media_type(link: &LinkDto, is_document: bool, requested: Option<&str>) -> Option<String> {
    let requested = requested.filter(|media_type| !media_type.is_empty())?;
    (link.link_type == 2 && !is_document).then(|| requested.to_string())
}

#[cfg(test)]
mod tests {
    use super::move_media_type;
    use crate::dtos::{LinkDetailsDto, LinkDto};
    use proton_sdk::ids::LinkId;

    #[test]
    fn a_move_sends_a_new_media_type_only_for_a_file() {
        let mut link = key_test_link("node", Some("parent")).link;
        let markdown = Some("text/markdown");
        assert_eq!(move_media_type(&link, false, markdown), None, "folder");
        link.link_type = 2;
        assert_eq!(
            move_media_type(&link, false, markdown).as_deref(),
            Some("text/markdown")
        );
        assert_eq!(
            move_media_type(&link, false, Some("")),
            None,
            "empty keeps the type"
        );
        assert_eq!(move_media_type(&link, false, None), None);
        assert_eq!(
            move_media_type(&link, true, markdown),
            None,
            "a document keeps its type"
        );
    }

    /// A folder link with only the fields parent-key resolution reads.
    fn key_test_link(id: &str, parent_id: Option<&str>) -> LinkDetailsDto {
        let link = LinkDto {
            id: LinkId::new(id),
            link_type: 1,
            parent_id: parent_id.map(LinkId::new),
            album_ids: Vec::new(),
            share_id: None,
            state: 1,
            creation_time: 0,
            modification_time: 0,
            trash_time: None,
            trashed_legacy: None,
            name: String::new(),
            name_hash: None,
            key: String::new(),
            passphrase: String::new(),
            passphrase_signature: None,
            signature_email: None,
            name_signature_email: None,
            third_party: false,
            sdk: false,
        };
        LinkDetailsDto {
            link,
            folder: None,
            file: None,
            photo: None,
            album: None,
            sharing: None,
            membership: None,
        }
    }
}
