//! Shares: members, and what is shared with and by the account.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use proton_sdk::crypto::{
    ContentKey, PrivateKey, build_standard_share_material, decrypt_armored_with_keys,
    encrypt_invitation,
};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{NodeUid, ShareId, ShareMembershipId, VolumeId};
use proton_sdk::telemetry::TelemetryExt;
use tokio::sync::{Mutex, RwLock};

use super::invitations::invitation_from_dto;
use super::{DriveCache, ProtonDriveClient};
use crate::crypto::decrypt_link_blocking;
use crate::dtos::{
    ContextShareResponse, CreateShareRequest, CreateShareResponse, EditorsCanShareRequest,
    InviteEmailDetailsDto, InviteProtonUserInvitationDto, InviteProtonUserRequest,
    InviteProtonUserResponse, ShareAbuseReportRequest, ShareMembersResponse,
    ShareMembershipSummaryDto, ShareResponse, ShareTargetType, SharedByMeResponse,
    SharedWithMeResponse, UpdatePermissionsRequest,
};
use crate::sharing::{
    AbuseCategory, MemberRole, ShareInvitation, ShareMember, ShareMembership, SharedWithMeItem,
};

impl ProtonDriveClient {
    /// Resolve the highest share through which `uid` is reached.
    ///
    /// Uses Proton's `GET volumes/{vid}/links/{lid}/context` endpoint and keeps
    /// a bounded in-memory LRU because sharing and membership-address operations
    /// commonly ask for the same node repeatedly. The read guard serializes the
    /// full lookup against context-changing moves and remote invalidations, so a
    /// completed request cannot reinsert data after an invalidation.
    pub async fn context_share_id(&self, uid: &NodeUid) -> Result<ShareId> {
        let mut timer = self.telemetry.start("context_share_id");
        let _context_guard = self.context_share_gate.read().await;

        if let Some(share_id) = self.cache.lock().await.context_share_ids.get(uid).cloned() {
            timer.attr("cache", "hit");
            timer.success();
            return Ok(share_id);
        }

        let response: ContextShareResponse = self.http.get(&context_share_path(uid)).await?;
        let share_id = response.context_share_id;
        self.cache
            .lock()
            .await
            .context_share_ids
            .put(uid.clone(), share_id.clone());
        timer.attr("cache", "miss");
        timer.success();
        Ok(share_id)
    }

    /// The nodes other users share with us, as [`NodeUid`]s.
    ///
    /// Mirrors C# `SharingOperations.EnumerateSharedWithMeNodeUidsAsync`: page
    /// `GET v2/sharedwithme` on its `AnchorID` cursor and keep only the target
    /// types the Drive client owns (folder / file / vendor) — albums and photos
    /// belong to the Photos client. Materialize the uids with
    /// [`enumerate_nodes`](Self::enumerate_nodes).
    pub async fn enumerate_shared_with_me_node_uids(&self) -> Result<Vec<NodeUid>> {
        let mut timer = self.telemetry.start("enumerate_shared_with_me_node_uids");
        let items = self.page_shared_with_me().await?;
        timer.success();
        Ok(items.into_iter().map(|item| item.uid).collect())
    }

    /// The nodes shared *with* me, each with the share it was granted through.
    ///
    /// Same listing as
    /// [`enumerate_shared_with_me_node_uids`](Self::enumerate_shared_with_me_node_uids),
    /// but keeping the `ShareID` the wire carries: a shared node is the root of
    /// the sharer's share on *their* volume, so it comes back parentless and
    /// only that share's key unlocks it. A caller that mounts shared content
    /// needs the share id to reason about it without re-deriving it from link
    /// details.
    ///
    /// Order is the API's and is preserved. Materialize the uids with
    /// [`enumerate_nodes`](Self::enumerate_nodes) — the resulting
    /// [`Node::membership`](crate::Node::membership) carries our role.
    pub async fn enumerate_shared_with_me(&self) -> Result<Vec<SharedWithMeItem>> {
        let mut timer = self.telemetry.start("enumerate_shared_with_me");
        let items = self.page_shared_with_me().await?;
        timer.success();
        Ok(items)
    }

    /// Page `v2/sharedwithme` in the order the API returns, recording each item's
    /// membership share on the way through. Returns the Drive items' uids; the
    /// share index is left in the cache for
    /// [`shared_with_me_shares`](Self::shared_with_me_shares).
    ///
    /// The index covers albums and photos too, although they are not Drive
    /// items: the Photos client needs their membership share to open them, and a
    /// key lookup never lists anything, so indexing them changes no listing.
    ///
    /// Order is the API's and is preserved: it is what a front-end lists, and a
    /// set's iteration order would reshuffle the page on every refresh.
    async fn page_shared_with_me(&self) -> Result<Vec<SharedWithMeItem>> {
        let mut items = Vec::new();
        let mut shares = HashMap::new();
        let mut anchor: Option<String> = None;

        loop {
            let path = match &anchor {
                Some(anchor_id) => format!("v2/sharedwithme?AnchorID={anchor_id}"),
                None => "v2/sharedwithme".to_string(),
            };
            let page: SharedWithMeResponse = self.http.get(&path).await?;

            for item in shared_items(&page) {
                shares.insert(item.uid, item.share_id);
            }
            items.extend(drive_items(&page));

            anchor = page.anchor_id.filter(|id| !id.is_empty());
            if !page.more || anchor.is_none() {
                break;
            }
        }

        self.cache.lock().await.shared_with_me_shares = Some(shares);
        Ok(items)
    }

    /// The membership share id behind each node shared with us, keyed by the
    /// shared node. Pages `v2/sharedwithme` on a miss; `refresh` re-pages even
    /// when the index is already cached.
    ///
    /// A shared node is the root of the share its owner granted us, so it comes
    /// back parentless on *their* volume and only that share's key unlocks it —
    /// see [`root_link_share_key`](Self::root_link_share_key).
    pub(super) async fn shared_with_me_shares(
        &self,
        refresh: bool,
    ) -> Result<HashMap<NodeUid, ShareId>> {
        if !refresh && let Some(shares) = self.cache.lock().await.shared_with_me_shares.clone() {
            return Ok(shares);
        }
        self.page_shared_with_me().await?;
        Ok(self
            .cache
            .lock()
            .await
            .shared_with_me_shares
            .clone()
            .unwrap_or_default())
    }

    /// The nodes I have shared with others, as [`NodeUid`]s.
    ///
    /// Ported from the TypeScript SDK's `iterateSharedNodeUids`: page
    /// `GET drive/v2/volumes/{vid}/shares` on its `AnchorID` cursor (the `drive/`
    /// prefix comes from the client's base route). The endpoint lists only
    /// collaborative shares that are still live — those with members, pending
    /// invitations or a public URL — so an unshared or abandoned node never
    /// appears. Materialize the uids with [`enumerate_nodes`](Self::enumerate_nodes).
    pub async fn enumerate_shared_by_me_node_uids(&self) -> Result<Vec<NodeUid>> {
        let mut timer = self.telemetry.start("enumerate_shared_by_me_node_uids");
        let volume_id = self.main_volume_id().await?;
        let uids = self.page_shared_by_me(&volume_id).await?;
        timer.success();
        Ok(uids)
    }

    /// The photos I have shared with others, as [`NodeUid`]s — the same listing
    /// as [`enumerate_shared_by_me_node_uids`](Self::enumerate_shared_by_me_node_uids)
    /// but resolved against the photos volume, mirroring C#
    /// `ProtonPhotosClient.EnumerateSharedNodeUidsAsync` (which passes
    /// `VolumeOperations.TryGetPhotosVolumeIdAsync` as the volume resolver).
    /// Empty when the account has no photos volume — C# yields nothing there
    /// rather than erroring. Exposed through
    /// [`ProtonPhotosClient`](crate::ProtonPhotosClient).
    pub(crate) async fn enumerate_photos_shared_by_me_node_uids(&self) -> Result<Vec<NodeUid>> {
        let mut timer = self
            .telemetry
            .start("enumerate_photos_shared_by_me_node_uids");
        if !self.ensure_photos().await? {
            timer.success();
            return Ok(Vec::new());
        }
        let volume_id = self
            .cache
            .lock()
            .await
            .photos_root
            .clone()
            .expect("ensure_photos populated the photos root")
            .volume_id;

        let uids = self.page_shared_by_me(&volume_id).await?;
        timer.success();
        Ok(uids)
    }

    /// Page `GET drive/v2/volumes/{vid}/shares` on its `AnchorID` cursor for one
    /// volume. Mirrors the loop in C# `SharingOperations.EnumerateSharedNodeUidsAsync`
    /// once the volume resolver has run.
    async fn page_shared_by_me(&self, volume_id: &VolumeId) -> Result<Vec<NodeUid>> {
        let mut uids = Vec::new();
        let mut anchor: Option<String> = None;

        loop {
            let path = match &anchor {
                Some(anchor_id) => {
                    format!("v2/volumes/{volume_id}/shares?AnchorID={anchor_id}")
                }
                None => format!("v2/volumes/{volume_id}/shares"),
            };
            let page: SharedByMeResponse = self.http.get(&path).await?;

            for link in &page.links {
                uids.push(NodeUid::new(volume_id.clone(), link.link_id.clone()));
            }

            anchor = page.anchor_id.filter(|id| !id.is_empty());
            if !page.more || anchor.is_none() {
                break;
            }
        }

        Ok(uids)
    }

    /// Leave a node someone shared with us, giving up access to it.
    ///
    /// Mirrors C# `SharingOperations.LeaveSharedNodeAsync`: read the node's link
    /// details, take our membership in the sharer's share, and delete it
    /// (`DELETE v2/shares/{sid}/members/{mid}`). Errors when the node is not
    /// shared with us — there is nothing to leave (C# throws `ValidationException`).
    pub async fn leave_shared_node(&self, uid: &NodeUid) -> Result<()> {
        let mut timer = self.telemetry.start("leave_shared_node");
        let details = self
            .get_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        let membership = details
            .links
            .into_iter()
            .find(|detail| detail.link.id == uid.link_id)
            .and_then(|detail| detail.membership)
            .ok_or_else(|| {
                ProtonError::invalid_operation("you can leave only an item that is shared with you")
            })?;

        self.remove_share_member(&membership.share_id, &membership.membership_id)
            .await?;
        timer.success();
        Ok(())
    }

    /// Report something shared with us to Proton.
    ///
    /// **This lets Proton read it.** The report carries the share's decrypted
    /// passphrase, which opens everything in the share, and it states that it is
    /// made in good faith. Call it only after the user has asked for exactly
    /// this. `message` is required for some categories, see
    /// [`AbuseCategory::needs_message`]; `reply_to` is an address Proton may
    /// write to.
    ///
    /// Ported from TS `SharingManagement.reportAbuse` (`POST report/share`).
    /// Refuses a node on our own volumes: nobody shared it with us.
    pub async fn report_abuse(
        &self,
        uid: &NodeUid,
        category: AbuseCategory,
        message: Option<&str>,
        reply_to: Option<&str>,
    ) -> Result<()> {
        let mut timer = self.telemetry.start("report_abuse");
        let message = message.filter(|text| !text.trim().is_empty());
        if category.needs_message() && message.is_none() {
            return Err(ProtonError::invalid_operation(
                "a report of this category needs a message",
            ));
        }
        if self.is_own_volume(&uid.volume_id).await {
            return Err(ProtonError::invalid_operation(
                "you can report only an item that is shared with you",
            ));
        }

        let share_id = self.context_share_id(uid).await?;
        let response: ShareResponse = self.http.get(&format!("shares/{share_id}")).await?;
        let keys = self
            .account
            .address_private_keys(&response.share.address_id)
            .await?;
        let passphrase = decrypt_armored_with_keys(&response.share.passphrase, &keys)?;
        let session_key = keys
            .iter()
            .find_map(|key| {
                key.recover_message_session_key(&response.share.passphrase)
                    .ok()
            })
            .map(|key| key.export())
            .transpose()?;

        let _: proton_sdk::api::ApiResponse = self
            .http
            .post(
                "report/share",
                &ShareAbuseReportRequest {
                    share_passphrase: BASE64.encode(passphrase),
                    member_session_key: session_key.map(|key| BASE64.encode(key)),
                    share_id: &share_id,
                    category: category.as_str(),
                    bona_fide: true,
                    message,
                    email: reply_to,
                    share_url: None,
                    share_url_password: None,
                    link_id: Some(&uid.link_id),
                    revision_id: None,
                },
            )
            .await?;
        timer.success();
        Ok(())
    }

    /// Share a node with one or more Proton users by email.
    ///
    /// Creates a standard share on the node if it is not shared yet, then invites
    /// each user at the given [`MemberRole`]. Ported from the TypeScript SDK's
    /// `shareNode` (the C# public SDK has no share-creation surface): the share
    /// key is generated and bound to the node + owning address, and each invite
    /// carries the share session key encrypted to the invitee's public key plus a
    /// context-bound inviter signature over it.
    ///
    /// `email_message` is an optional note included in the invitation emails.
    /// Returns the freshly created invitations. Invitees already invited or
    /// already members are skipped (this does not update their role).
    pub async fn share_node(
        &self,
        uid: &NodeUid,
        invitees: &[(String, MemberRole)],
        email_message: Option<&str>,
    ) -> Result<Vec<ShareInvitation>> {
        let mut timer = self.telemetry.start("share_node");

        let (share_id, share_session_key, inviter_email, inviter_key) =
            self.ensure_node_share(uid).await?;

        // Skip anyone who is already invited or already a member.
        let existing_invites = self.list_share_invitations_inner(&share_id).await?;
        let existing_members = self.list_share_members_inner(&share_id).await?;
        let already: std::collections::HashSet<String> = existing_invites
            .iter()
            .map(|i| i.invitee_email.to_lowercase())
            .chain(existing_members.iter().map(|m| m.email.to_lowercase()))
            .collect();

        let mut created = Vec::new();
        for (email, role) in invitees {
            if already.contains(&email.to_lowercase()) {
                tracing::info!(%email, "skipping already-invited/member for share");
                continue;
            }
            let permissions = role.to_permissions().ok_or_else(|| {
                ProtonError::invalid_operation("cannot invite a user with the inherited role")
            })?;

            let invitee_keys = self.account.public_keys(email).await;
            let invitee_pubkey = invitee_keys.first().ok_or_else(|| {
                ProtonError::invalid_operation(format!("no public key for invitee {email}"))
            })?;

            let (key_packet, key_packet_signature) =
                encrypt_invitation(&share_session_key, &inviter_key, invitee_pubkey)?;

            let request = InviteProtonUserRequest {
                invitation: InviteProtonUserInvitationDto {
                    inviter_email: inviter_email.clone(),
                    invitee_email: email.clone(),
                    permissions,
                    key_packet,
                    key_packet_signature,
                    external_invitation_id: None,
                },
                email_details: InviteEmailDetailsDto {
                    message: email_message.map(str::to_string),
                    item_name: None,
                },
            };

            let path = format!("v2/shares/{share_id}/invitations");
            let response: InviteProtonUserResponse = self.http.post(&path, &request).await?;
            created.push(invitation_from_dto(&share_id, response.invitation));
        }

        self.forget_shared_node(uid).await;
        timer.success();
        Ok(created)
    }

    /// Stop sharing a node: delete its standard share together with every
    /// member, invitation and public link on it
    /// (`DELETE shares/{sid}?Force=1`).
    ///
    /// Ported from the TypeScript SDK's `unshareNode` without settings. Does
    /// nothing when the node is not shared.
    pub async fn unshare_node(&self, uid: &NodeUid) -> Result<()> {
        let mut timer = self.telemetry.start("unshare_node");
        if let Some(share_id) = self.node_share_id(uid).await? {
            let path = format!("shares/{share_id}?Force=1");
            let _: proton_sdk::api::ApiResponse = self.http.delete(&path).await?;
            self.forget_shared_node(uid).await;
        }
        timer.success();
        Ok(())
    }

    /// Whether editors of the share on a node may share it on, or `None`
    /// when the node is not shared (`GET shares/{sid}`).
    pub async fn editors_can_share(&self, uid: &NodeUid) -> Result<Option<bool>> {
        let Some(share_id) = self.node_share_id(uid).await? else {
            return Ok(None);
        };
        let response: ShareResponse = self.http.get(&format!("shares/{share_id}")).await?;
        Ok(Some(response.editors_can_share))
    }

    /// Let editors of the share on a node invite others and manage its public
    /// link, or stop them (`PUT shares/{sid}/editors-can-share`).
    ///
    /// Ported from the TypeScript SDK's `shareNode` `editorsCanShare` setting.
    /// Only the owner and admins may change it. Errors when the node is not
    /// shared.
    pub async fn set_editors_can_share(&self, uid: &NodeUid, value: bool) -> Result<()> {
        let share_id = self
            .node_share_id(uid)
            .await?
            .ok_or_else(|| ProtonError::invalid_operation("the node is not shared"))?;
        let path = format!("shares/{share_id}/editors-can-share");
        let _: proton_sdk::api::ApiResponse = self
            .http
            .put(&path, &EditorsCanShareRequest { value })
            .await?;
        Ok(())
    }

    /// List the members (accepted invitations) of the share on a node.
    ///
    /// Returns an empty list when the node is not shared.
    pub async fn list_share_members(&self, uid: &NodeUid) -> Result<Vec<ShareMember>> {
        let mut timer = self.telemetry.start("list_share_members");
        let members = match self.node_share_id(uid).await? {
            Some(share_id) => self.list_share_members_inner(&share_id).await?,
            None => Vec::new(),
        };
        timer.success();
        Ok(members)
    }

    /// Change a member's role (`PUT v2/shares/{sid}/members/{mid}`).
    pub async fn update_member_role(&self, member: &ShareMember, role: MemberRole) -> Result<()> {
        let permissions = role.to_permissions().ok_or_else(|| {
            ProtonError::invalid_operation("cannot set a member to the inherited role")
        })?;
        let path = format!(
            "v2/shares/{}/members/{}",
            member.share_id, member.membership_id
        );
        let _: proton_sdk::api::ApiResponse = self
            .http
            .put(&path, &UpdatePermissionsRequest { permissions })
            .await?;
        Ok(())
    }

    /// Remove a member from a share, revoking their access
    /// (`DELETE v2/shares/{sid}/members/{mid}`).
    pub async fn remove_member(&self, member: &ShareMember) -> Result<()> {
        self.remove_share_member(&member.share_id, &member.membership_id)
            .await
    }

    /// The id of the standard share on a node, if it is shared.
    pub(super) async fn node_share_id(&self, uid: &NodeUid) -> Result<Option<ShareId>> {
        let details = self
            .get_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        Ok(details
            .links
            .into_iter()
            .find(|detail| detail.link.id == uid.link_id)
            .and_then(|detail| detail.sharing)
            .map(|sharing| sharing.share_id))
    }

    /// Get-or-create the standard share on a node, returning its id, passphrase
    /// session key (for inviting), and the owning address's email + signing key.
    pub(super) async fn ensure_node_share(
        &self,
        uid: &NodeUid,
    ) -> Result<(ShareId, ContentKey, String, PrivateKey)> {
        let details = self
            .get_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        let detail = details
            .links
            .into_iter()
            .find(|detail| detail.link.id == uid.link_id)
            .ok_or_else(|| ProtonError::invalid_operation("node not found"))?;
        let link = &detail.link;

        let parent_key = self.resolve_parent_key(&uid.volume_id, link).await?;
        let node_key = decrypt_link_blocking(&parent_key, link).await?.node_key;

        let (address_id, inviter_email, address_key) = self.membership_address_for(uid).await?;

        if let Some(sharing) = detail.sharing {
            // Already shared: recover the existing share's passphrase session key
            // (the passphrase is encrypted to the node key) so we can invite.
            let path = format!("shares/{}", sharing.share_id);
            let response: ShareResponse = self.http.get(&path).await?;
            let share_session_key =
                node_key.recover_message_session_key(&response.share.passphrase)?;
            return Ok((
                sharing.share_id,
                share_session_key,
                inviter_email,
                address_key,
            ));
        }

        // Not shared yet: lift the node's passphrase + name session keys, build a
        // fresh share bound to the node + owning address, and create it.
        let node_passphrase_sk = parent_key.recover_message_session_key(&link.passphrase)?;
        let node_name_sk = parent_key.recover_message_session_key(&link.name)?;
        let material = build_standard_share_material(
            &node_key,
            &node_passphrase_sk,
            &node_name_sk,
            &address_key,
        )?;

        let request = CreateShareRequest {
            root_link_id: uid.link_id.clone(),
            address_id,
            name: "New Share".to_string(),
            share_key: material.share_key_armored,
            share_passphrase: material.share_passphrase,
            share_passphrase_signature: material.share_passphrase_signature,
            passphrase_key_packet: material.passphrase_key_packet,
            name_key_packet: material.name_key_packet,
        };
        let path = format!("volumes/{}/shares", uid.volume_id);
        let response: CreateShareResponse = self.http.post(&path, &request).await?;

        Ok((
            response.share.id,
            material.share_session_key,
            inviter_email,
            address_key,
        ))
    }

    pub(super) async fn list_share_members_inner(
        &self,
        share_id: &ShareId,
    ) -> Result<Vec<ShareMember>> {
        let path = format!("v2/shares/{share_id}/members");
        let response: ShareMembersResponse = self.http.get(&path).await?;
        Ok(response
            .members
            .into_iter()
            .map(|m| ShareMember {
                share_id: share_id.clone(),
                membership_id: m.member_id,
                email: m.email,
                added_by_email: m.inviter_email,
                role: MemberRole::from_permissions(m.permissions),
                invitation_time: m.create_time,
            })
            .collect())
    }

    /// `DELETE v2/shares/{sid}/members/{mid}` — drop a membership from a share.
    /// C# `SharesApiClient.RemoveMemberAsync`.
    /// Drop a node from the entity cache after its sharing changed, so the
    /// next read sees the new `is_shared`. TS `notifyNodeChanged`.
    pub(super) async fn forget_shared_node(&self, uid: &NodeUid) {
        if let Err(error) = self.entities.remove_node(uid).await {
            tracing::warn!(%error, "could not drop the cached node after a sharing change");
        }
    }

    async fn remove_share_member(
        &self,
        share_id: &ShareId,
        membership_id: &ShareMembershipId,
    ) -> Result<()> {
        let path = format!("v2/shares/{share_id}/members/{membership_id}");
        let _: proton_sdk::api::ApiResponse = self.http.delete(&path).await?;
        Ok(())
    }

    /// The photos and albums shared *with* us, from `v2/sharedwithme`.
    ///
    /// The same listing [`enumerate_shared_with_me_node_uids`](Self::enumerate_shared_with_me_node_uids)
    /// pages, kept to the target types the Photos client owns (C#
    /// `ProtonPhotosClient.ShareTargetTypes` = Photo + Album). Exposed through
    /// [`ProtonPhotosClient`](crate::ProtonPhotosClient).
    pub(crate) async fn enumerate_photos_shared_with_me_node_uids(&self) -> Result<Vec<NodeUid>> {
        let mut timer = self
            .telemetry
            .start("enumerate_photos_shared_with_me_node_uids");
        let mut uids = Vec::new();
        let mut anchor: Option<String> = None;
        loop {
            let path = match &anchor {
                Some(anchor_id) => format!("v2/sharedwithme?AnchorID={anchor_id}"),
                None => "v2/sharedwithme".to_string(),
            };
            let page: SharedWithMeResponse = self.http.get(&path).await?;

            for link in &page.links {
                if ShareTargetType::from_raw(link.share_target_type)
                    .is_some_and(ShareTargetType::is_photos_item)
                {
                    uids.push(NodeUid::new(link.volume_id.clone(), link.link_id.clone()));
                }
            }

            anchor = page.anchor_id.filter(|id| !id.is_empty());
            if !page.more || anchor.is_none() {
                break;
            }
        }
        timer.success();
        Ok(uids)
    }
}

/// Run a request that may change node context shares.
///
/// The write guard excludes context lookups for the full request. Invalidating
/// both before and after handles ambiguous transport failures, where the server
/// may commit despite returning an error. The caller acquires the guard and
/// performs pre-invalidation before the request is detached, so cancellation
/// while waiting cannot issue the request. Once detached, the task owns the
/// guard, request, and cleanup so cancellation cannot skip post-invalidation.
pub(super) async fn run_context_share_mutation<F, T>(
    gate: Arc<RwLock<()>>,
    cache: Arc<Mutex<DriveCache>>,
    request: F,
) -> Result<T>
where
    F: Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let context_guard = gate.write_owned().await;
    cache.lock().await.context_share_ids.clear();

    tokio::spawn(async move {
        let _context_guard = context_guard;
        let result = request.await;
        cache.lock().await.context_share_ids.clear();
        result
    })
    .await
    .map_err(|error| {
        ProtonError::invalid_operation(format!("context-changing request task failed: {error}"))
    })?
}

fn context_share_path(uid: &NodeUid) -> String {
    format!("volumes/{}/links/{}/context", uid.volume_id, uid.link_id)
}

/// Copy the already-fetched wire membership into the public read model.
pub(super) fn share_membership_from_dto(dto: &ShareMembershipSummaryDto) -> ShareMembership {
    ShareMembership {
        share_id: dto.share_id.clone(),
        membership_id: dto.membership_id.clone(),
        permissions: dto.permissions,
        invite_time: dto.invite_time,
        inviter_email: dto.inviter_email.clone(),
        // Needs the inviter's keys; `verified_membership` fills it in.
        inviter_verification: None,
    }
}

/// The Drive-owned items of one `v2/sharedwithme` page, in the order the API
/// returned them.
///
/// Albums and photos belong to [`ProtonPhotosClient`](crate::ProtonPhotosClient)
/// and a `Root` target is not an item, so all three are dropped — as is a target
/// type this build does not recognise, which is safer to skip than to guess at.
/// Order is preserved: it is what a front-end lists, and reshuffling it would
/// move rows around on every refresh.
fn drive_items(page: &SharedWithMeResponse) -> Vec<SharedWithMeItem> {
    items_of(page, ShareTargetType::is_drive_item)
}

/// Every item of one `v2/sharedwithme` page that a client opens through its
/// membership share: the Drive items and the albums and photos. Only a `Root`
/// target and unknown types are dropped. This feeds the share-key index, not a
/// listing.
fn shared_items(page: &SharedWithMeResponse) -> Vec<SharedWithMeItem> {
    items_of(page, |kind| kind.is_drive_item() || kind.is_photos_item())
}

fn items_of(
    page: &SharedWithMeResponse,
    keep: impl Fn(ShareTargetType) -> bool,
) -> Vec<SharedWithMeItem> {
    page.links
        .iter()
        .filter(|link| ShareTargetType::from_raw(link.share_target_type).is_some_and(&keep))
        .map(|link| SharedWithMeItem {
            uid: NodeUid::new(link.volume_id.clone(), link.link_id.clone()),
            share_id: link.share_id.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        context_share_path, drive_items, run_context_share_mutation, share_membership_from_dto,
        shared_items,
    };
    use crate::client::DriveCache;
    use crate::dtos::{ShareMembershipSummaryDto, SharedWithMeLinkDto, SharedWithMeResponse};
    use crate::sharing::MemberRole;
    use proton_sdk::api::ResponseCode;
    use proton_sdk::error::{ProtonApiError, ProtonError};
    use proton_sdk::ids::{LinkId, NodeUid, ShareId, ShareMembershipId, VolumeId};
    use std::future::Future as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::{Mutex, Notify, RwLock};

    #[test]
    fn shared_with_me_items_keep_share_ids_order_and_drive_targets() {
        let link = |link_id: &str, share_id: &str, target_type| SharedWithMeLinkDto {
            volume_id: VolumeId::new("shared-volume"),
            share_id: ShareId::new(share_id),
            link_id: LinkId::new(link_id),
            share_target_type: target_type,
        };
        let page = SharedWithMeResponse {
            links: vec![
                link("folder", "share-folder", 1),
                link("album", "share-album", 3),
                link("file", "share-file", 2),
                link("root", "share-root", 0),
                link("vendor", "share-vendor", 5),
                link("future", "share-future", 99),
            ],
            anchor_id: None,
            more: false,
        };

        let items = drive_items(&page);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].uid.link_id, LinkId::new("folder"));
        assert_eq!(items[0].share_id, ShareId::new("share-folder"));
        assert_eq!(items[1].uid.link_id, LinkId::new("file"));
        assert_eq!(items[1].share_id, ShareId::new("share-file"));
        assert_eq!(items[2].uid.link_id, LinkId::new("vendor"));
        assert_eq!(items[2].share_id, ShareId::new("share-vendor"));

        // The share-key index also needs the albums and photos, which the
        // Photos client opens through their membership share.
        let indexed: Vec<_> = shared_items(&page)
            .into_iter()
            .map(|item| item.uid.link_id)
            .collect();
        assert_eq!(
            indexed,
            ["folder", "album", "file", "vendor"].map(LinkId::new)
        );
    }

    #[test]
    fn membership_dto_copies_raw_authority_into_the_public_shape() {
        let dto = ShareMembershipSummaryDto {
            share_id: ShareId::new("share-1"),
            membership_id: ShareMembershipId::new("membership-1"),
            permissions: 38,
            invite_time: Some(1_700_000_000),
            inviter_email: Some("owner@proton.me".into()),
            member_share_passphrase_key_packet: None,
            inviter_share_passphrase_key_packet_signature: None,
        };

        let membership = share_membership_from_dto(&dto);
        assert_eq!(membership.share_id, dto.share_id);
        assert_eq!(membership.membership_id, dto.membership_id);
        assert_eq!(membership.permissions, 38);
        assert_eq!(membership.invite_time, Some(1_700_000_000));
        assert_eq!(membership.inviter_email.as_deref(), Some("owner@proton.me"));
        assert_eq!(membership.inviter_verification, None);
        assert_eq!(membership.role(), MemberRole::Viewer);
        assert_eq!(membership.role_exact(), None);
    }

    #[tokio::test]
    async fn context_share_gate_excludes_lookups_and_mutations() {
        let gate = RwLock::new(());

        let lookup_guard = gate.read().await;
        assert!(
            gate.try_write().is_err(),
            "a lookup read guard must block a context mutation"
        );
        drop(lookup_guard);

        let _mutation_guard = gate.write().await;
        assert!(
            gate.try_read().is_err(),
            "a mutation write guard must block a context lookup"
        );
    }

    #[tokio::test]
    async fn cancelling_context_mutation_while_queued_does_not_start_request() {
        let gate = Arc::new(RwLock::new(()));
        let cache = Arc::new(Mutex::new(DriveCache::default()));
        let lookup_guard = gate.read().await;
        let request_started = Arc::new(AtomicBool::new(false));

        let mut mutation = Box::pin(run_context_share_mutation(gate.clone(), cache, {
            let request_started = request_started.clone();
            async move {
                request_started.store(true, Ordering::SeqCst);
                Ok(())
            }
        }));

        let was_pending = std::future::poll_fn(|context| {
            std::task::Poll::Ready(mutation.as_mut().poll(context).is_pending())
        })
        .await;
        assert!(was_pending, "the mutation must be queued behind the lookup");

        // If the helper detached before acquiring the gate, let that task run
        // now so it queues behind the held read guard.
        tokio::task::yield_now().await;
        drop(mutation);
        drop(lookup_guard);

        // Acquiring the gate proves no detached mutation remains queued.
        let completed_guard = gate.write().await;
        drop(completed_guard);
        assert!(
            !request_started.load(Ordering::SeqCst),
            "cancelling before gate acquisition must not start the request"
        );
    }

    #[tokio::test]
    async fn context_mutation_finishes_post_invalidation_after_caller_cancellation() {
        let gate = Arc::new(RwLock::new(()));
        let cache = Arc::new(Mutex::new(DriveCache::default()));
        let uid = NodeUid::new(VolumeId::new("volume-1"), LinkId::new("link-1"));
        cache
            .lock()
            .await
            .context_share_ids
            .put(uid.clone(), ShareId::new("before-move"));

        let request_started = Arc::new(Notify::new());
        let finish_request = Arc::new(Notify::new());
        let caller = tokio::spawn({
            let gate = gate.clone();
            let cache = cache.clone();
            let request_uid = uid.clone();
            let request_started = request_started.clone();
            let finish_request = finish_request.clone();
            async move {
                let request_cache = cache.clone();
                run_context_share_mutation(gate, cache, async move {
                    request_started.notify_one();
                    finish_request.notified().await;

                    // White-box marker: post-invalidation is otherwise
                    // observationally indistinguishable from pre-invalidation.
                    request_cache
                        .lock()
                        .await
                        .context_share_ids
                        .put(request_uid, ShareId::new("request-completed"));
                    Ok(())
                })
                .await
            }
        });

        request_started.notified().await;
        assert!(
            cache.lock().await.context_share_ids.peek(&uid).is_none(),
            "the detached mutation must invalidate before its request"
        );

        caller.abort();
        assert!(
            caller
                .await
                .expect_err("caller should be cancelled")
                .is_cancelled()
        );
        finish_request.notify_one();

        // The detached task owns the write guard until its post-invalidation.
        let completed_guard = gate.write().await;
        drop(completed_guard);
        let state = cache.lock().await;
        assert!(
            state.context_share_ids.peek(&uid).is_none(),
            "caller cancellation must not skip the post-request invalidation"
        );
    }

    #[tokio::test]
    async fn context_mutation_preserves_request_error_variant() {
        let result = run_context_share_mutation(
            Arc::new(RwLock::new(())),
            Arc::new(Mutex::new(DriveCache::default())),
            async { Err::<(), _>(api_error(ResponseCode::DoesNotExist, 422)) },
        )
        .await;

        match result.expect_err("request should fail") {
            ProtonError::Api(error) => {
                assert_eq!(error.code, ResponseCode::DoesNotExist);
                assert_eq!(error.http_status, 422);
            }
            other => panic!("expected original API error, got {other:?}"),
        }
    }

    #[test]
    fn context_share_route_matches_the_drive_api() {
        let uid = NodeUid::new(VolumeId::new("volume-1"), LinkId::new("link-1"));
        assert_eq!(
            context_share_path(&uid),
            "volumes/volume-1/links/link-1/context"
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
}
