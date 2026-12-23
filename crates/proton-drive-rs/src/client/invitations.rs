//! Invitations to a share, sent and received.

use proton_sdk::crypto::{PrivateKey, accept_invitation, encrypt_external_invitation};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{LinkId, NodeUid, ShareId, VolumeId};
use proton_sdk::telemetry::TelemetryExt;

use super::ProtonDriveClient;
use crate::dtos::{
    AcceptInvitationRequest, ExternalInvitationDto, ExternalInvitationResponseDto,
    ExternalInvitationsResponse, InvitationDetailsResponse, InvitationListItemDto,
    InvitationsListResponse, InviteEmailDetailsDto, InviteExternalUserRequest,
    InviteExternalUserResponse, ShareInvitationDto, ShareInvitationsResponse, ShareTargetType,
    UpdatePermissionsRequest, UserLinkAccessResponse,
};
use crate::sharing::{
    ExternalInvitation, ExternalInvitationState, IncomingInvitation, MemberRole, ShareInvitation,
};

impl ProtonDriveClient {
    /// List the pending Proton-user invitations of the share on a node.
    ///
    /// Returns an empty list when the node is not shared.
    pub async fn list_share_invitations(&self, uid: &NodeUid) -> Result<Vec<ShareInvitation>> {
        let mut timer = self.telemetry.start("list_share_invitations");
        let invitations = match self.node_share_id(uid).await? {
            Some(share_id) => self.list_share_invitations_inner(&share_id).await?,
            None => Vec::new(),
        };
        timer.success();
        Ok(invitations)
    }

    /// Change a pending invitation's role
    /// (`PUT v2/shares/{sid}/invitations/{iid}`).
    pub async fn update_invitation_role(
        &self,
        invitation: &ShareInvitation,
        role: MemberRole,
    ) -> Result<()> {
        let permissions = role.to_permissions().ok_or_else(|| {
            ProtonError::invalid_operation("cannot set an invitation to the inherited role")
        })?;
        let path = format!(
            "v2/shares/{}/invitations/{}",
            invitation.share_id, invitation.invitation_id
        );
        let _: proton_sdk::api::ApiResponse = self
            .http
            .put(&path, &UpdatePermissionsRequest { permissions })
            .await?;
        Ok(())
    }

    /// Revoke a pending invitation
    /// (`DELETE v2/shares/{sid}/invitations/{iid}`).
    pub async fn delete_invitation(&self, invitation: &ShareInvitation) -> Result<()> {
        let path = format!(
            "v2/shares/{}/invitations/{}",
            invitation.share_id, invitation.invitation_id
        );
        let _: proton_sdk::api::ApiResponse = self.http.delete(&path).await?;
        Ok(())
    }

    /// List invitations addressed to the current user (shared *with* me),
    /// pending accept or reject.
    ///
    /// Pages `GET v2/shares/invitations`, then fetches and decrypts each
    /// invitation's detail so the caller has the shared item's name. A single
    /// invitation that fails to load is logged and skipped rather than failing
    /// the whole listing. Mirrors JS `iterateInvitations`.
    ///
    /// Only Drive items (folders, files, vendor items) are listed: album and
    /// photo invitations belong to
    /// [`ProtonPhotosClient::list_incoming_invitations`](crate::ProtonPhotosClient::list_incoming_invitations),
    /// as in JS, where each client asks for its own `ShareTargetTypes[]`.
    pub async fn list_incoming_invitations(&self) -> Result<Vec<IncomingInvitation>> {
        let mut timer = self.telemetry.start("list_incoming_invitations");
        let invitations = self
            .incoming_invitations_of(ShareTargetType::is_drive_item)
            .await?;
        timer.success();
        Ok(invitations)
    }

    /// The pending invitations that grant the current user access to `uid`:
    /// an invitation to the node itself or to any of its ancestor folders.
    /// Mirrors JS `iterateInvitations(nodeUid)` (`GET v2/user-link-access`).
    ///
    /// Each invitation's [`node_uid`](IncomingInvitation::node_uid) is the
    /// *shared* node, which can be an ancestor of `uid`. Accepting it gives
    /// access to `uid`. Kept to Drive items like
    /// [`list_incoming_invitations`](Self::list_incoming_invitations); an
    /// invitation that fails to load is logged and skipped.
    pub async fn list_incoming_invitations_for(
        &self,
        uid: &NodeUid,
    ) -> Result<Vec<IncomingInvitation>> {
        let mut timer = self.telemetry.start("list_incoming_invitations_for");
        let invitations = self
            .node_invitations_of(uid, ShareTargetType::is_drive_item)
            .await?;
        timer.success();
        Ok(invitations)
    }

    /// Page `v2/shares/invitations` for the target types `keep` accepts and
    /// load each one. The server filters by `ShareTargetTypes[]`; `keep` is
    /// applied again to each item, as JS does, so an older server that ignores
    /// the parameter cannot leak another client's invitations in.
    pub(crate) async fn incoming_invitations_of(
        &self,
        keep: fn(ShareTargetType) -> bool,
    ) -> Result<Vec<IncomingInvitation>> {
        let filter = share_target_types_query(keep);
        let mut ids = Vec::new();
        let mut anchor: Option<String> = None;
        loop {
            let path = match &anchor {
                Some(a) => format!("v2/shares/invitations?{filter}&AnchorID={a}"),
                None => format!("v2/shares/invitations?{filter}"),
            };
            let page: InvitationsListResponse = self.http.get(&path).await?;
            ids.extend(supported_invitation_ids(page.invitations, keep));
            anchor = page.anchor_id.filter(|a| !a.is_empty());
            if !page.more || anchor.is_none() {
                break;
            }
        }
        Ok(self.load_incoming_invitations(ids).await)
    }

    /// `GET v2/user-link-access` for `uid`, kept to the target types `keep`
    /// accepts (the endpoint takes no type filter) and loaded.
    pub(crate) async fn node_invitations_of(
        &self,
        uid: &NodeUid,
        keep: fn(ShareTargetType) -> bool,
    ) -> Result<Vec<IncomingInvitation>> {
        let path = format!(
            "v2/user-link-access?VolumeID={}&LinkID={}",
            uid.volume_id, uid.link_id
        );
        let response: UserLinkAccessResponse = self.http.get(&path).await?;
        let ids = supported_invitation_ids(response.invitations, keep);
        Ok(self.load_incoming_invitations(ids).await)
    }

    /// Fetch and decrypt each invitation, skipping (and logging) any that fail.
    async fn load_incoming_invitations(&self, ids: Vec<String>) -> Vec<IncomingInvitation> {
        let mut invitations = Vec::with_capacity(ids.len());
        for id in ids {
            match self.incoming_invitation_detail(&id).await {
                Ok(inv) => invitations.push(inv),
                Err(e) => tracing::warn!(invitation = %id, "failed to load invitation: {e}"),
            }
        }
        invitations
    }

    /// Accept an invitation addressed to us, gaining access to the shared node.
    ///
    /// Fetches the invitation, decrypts its key packet with our address keys to
    /// recover the share session key, signs the key under the member context, and
    /// posts the signature. Mirrors JS `acceptInvitation`.
    pub async fn accept_invitation(&self, invitation_id: &str) -> Result<()> {
        let mut timer = self.telemetry.start("accept_invitation");
        let detail = self.get_incoming_invitation(invitation_id).await?;

        let (keys, signing_key) = self
            .own_address_keys(&detail.invitation.invitee_email)
            .await?;
        let signature = accept_invitation(&detail.invitation.key_packet, &keys, &signing_key)?;

        let path = format!("v2/shares/invitations/{invitation_id}/accept");
        let _: proton_sdk::api::ApiResponse = self
            .http
            .post(
                &path,
                &AcceptInvitationRequest {
                    session_key_signature: signature,
                },
            )
            .await?;
        timer.success();
        Ok(())
    }

    /// Reject an invitation addressed to us, declining access.
    pub async fn reject_invitation(&self, invitation_id: &str) -> Result<()> {
        let path = format!("v2/shares/invitations/{invitation_id}/reject");
        let _: proton_sdk::api::ApiResponse = self.http.post(&path, &serde_json::json!({})).await?;
        Ok(())
    }

    /// Invite a mixed set of email addresses to a node's share, routing each to
    /// the right flow: addresses that resolve to a Proton account get a normal
    /// (encrypted-key-packet) invitation via [`share_node`](Self::share_node);
    /// the rest get an [external invitation](Self::invite_external_users). Returns
    /// `(proton_invited, external_invited)` counts. Already-invited or existing
    /// members are skipped by the underlying calls.
    pub async fn invite_users(
        &self,
        uid: &NodeUid,
        invitees: &[(String, MemberRole)],
        email_message: Option<&str>,
    ) -> Result<(usize, usize)> {
        let mut proton: Vec<(String, MemberRole)> = Vec::new();
        let mut external: Vec<(String, MemberRole)> = Vec::new();
        for (email, role) in invitees {
            // A Proton account exposes at least one public key; an address with
            // none is external and cannot receive an encrypted key packet.
            if self.account.public_keys(email).await.is_empty() {
                external.push((email.clone(), *role));
            } else {
                proton.push((email.clone(), *role));
            }
        }

        let proton_invited = if proton.is_empty() {
            0
        } else {
            self.share_node(uid, &proton, email_message).await?.len()
        };
        let external_invited = if external.is_empty() {
            0
        } else {
            self.invite_external_users(uid, &external, email_message)
                .await?
                .len()
        };
        Ok((proton_invited, external_invited))
    }

    /// Invite non-Proton (external) email addresses to a node's share.
    ///
    /// The invitees have no Proton keys, so each gets an external invitation: the
    /// inviter signs `"{email}|{base64(share session key)}"` under the external
    /// context. When an invitee later signs up, the server converts the pending
    /// invitation to a normal membership. Skips anyone already invited (Proton or
    /// external) or already a member. Returns the freshly created invitations.
    pub async fn invite_external_users(
        &self,
        uid: &NodeUid,
        invitees: &[(String, MemberRole)],
        email_message: Option<&str>,
    ) -> Result<Vec<ExternalInvitation>> {
        let mut timer = self.telemetry.start("invite_external_users");

        let (share_id, share_session_key, _inviter_email, inviter_key) =
            self.ensure_node_share(uid).await?;
        let (address_id, _, _) = self.membership_address().await?;

        let already: std::collections::HashSet<String> = self
            .list_external_invitations_inner(&share_id)
            .await?
            .iter()
            .map(|i| i.invitee_email.to_lowercase())
            .chain(
                self.list_share_invitations_inner(&share_id)
                    .await?
                    .iter()
                    .map(|i| i.invitee_email.to_lowercase()),
            )
            .chain(
                self.list_share_members_inner(&share_id)
                    .await?
                    .iter()
                    .map(|m| m.email.to_lowercase()),
            )
            .collect();

        let mut created = Vec::new();
        for (email, role) in invitees {
            if already.contains(&email.to_lowercase()) {
                tracing::info!(%email, "skipping already-invited/member for external share");
                continue;
            }
            let permissions = role.to_permissions().ok_or_else(|| {
                ProtonError::invalid_operation("cannot invite a user with the inherited role")
            })?;
            let signature = encrypt_external_invitation(&share_session_key, &inviter_key, email)?;

            let request = InviteExternalUserRequest {
                external_invitation: ExternalInvitationDto {
                    inviter_address_id: address_id.clone(),
                    invitee_email: email.clone(),
                    permissions,
                    external_invitation_signature: signature,
                },
                email_details: InviteEmailDetailsDto {
                    message: email_message.map(str::to_string),
                    item_name: None,
                },
            };
            let path = format!("v2/shares/{share_id}/external-invitations");
            let response: InviteExternalUserResponse = self.http.post(&path, &request).await?;
            created.push(external_invitation_from_dto(
                &share_id,
                response.external_invitation,
            ));
        }

        timer.success();
        Ok(created)
    }

    /// List the pending external (non-Proton) invitations on a node's share.
    /// Returns an empty list when the node is not shared.
    pub async fn list_external_invitations(
        &self,
        uid: &NodeUid,
    ) -> Result<Vec<ExternalInvitation>> {
        let mut timer = self.telemetry.start("list_external_invitations");
        let invitations = match self.node_share_id(uid).await? {
            Some(share_id) => self.list_external_invitations_inner(&share_id).await?,
            None => Vec::new(),
        };
        timer.success();
        Ok(invitations)
    }

    /// Revoke a pending external invitation
    /// (`DELETE v2/shares/{sid}/external-invitations/{iid}`).
    pub async fn delete_external_invitation(&self, invitation: &ExternalInvitation) -> Result<()> {
        let path = format!(
            "v2/shares/{}/external-invitations/{}",
            invitation.share_id, invitation.invitation_id
        );
        let _: proton_sdk::api::ApiResponse = self.http.delete(&path).await?;
        Ok(())
    }

    /// Fetch a single incoming invitation's encrypted detail by id.
    async fn get_incoming_invitation(
        &self,
        invitation_id: &str,
    ) -> Result<InvitationDetailsResponse> {
        let path = format!("v2/shares/invitations/{invitation_id}");
        self.http.get(&path).await
    }

    /// Fetch and decrypt a single incoming invitation into its public form.
    async fn incoming_invitation_detail(&self, invitation_id: &str) -> Result<IncomingInvitation> {
        let detail = self.get_incoming_invitation(invitation_id).await?;
        let node_uid = NodeUid::new(
            VolumeId::from(detail.share.volume_id.clone()),
            LinkId::from(detail.link.link_id.clone()),
        );
        let node_name = self.decrypt_invitation_name(&detail).await;

        Ok(IncomingInvitation {
            invitation_id: detail.invitation.invitation_id,
            inviter_email: detail.invitation.inviter_email,
            invitee_email: detail.invitation.invitee_email,
            role: MemberRole::from_permissions(detail.invitation.permissions),
            invitation_time: detail.invitation.create_time,
            node_uid,
            node_name,
            is_folder: detail.link.link_type == 1,
        })
    }

    /// Decrypt the shared item's name from an invitation, using the invitee's own
    /// keys to unlock the share key. A failure yields `None` — the invitation is
    /// still actionable (accept/reject) without a readable name.
    async fn decrypt_invitation_name(&self, detail: &InvitationDetailsResponse) -> Option<String> {
        let (keys, _) = self
            .own_address_keys(&detail.invitation.invitee_email)
            .await
            .ok()?;
        // Unlocking the share key runs its S2K — tens of milliseconds of pure
        // CPU, and this is called once per invitation in a listing. Off the
        // reactor, like every other key unlock in the crate
        // (`crypto::decrypt_link_verified`).
        let armored_passphrase = detail.share.passphrase.clone();
        let armored_share_key = detail.share.share_key.clone();
        let armored_name = detail.link.name.clone();
        tokio::task::spawn_blocking(move || {
            let passphrase = keys
                .iter()
                .find_map(|k| k.decrypt_armored_message(&armored_passphrase).ok())?;
            let share_key = PrivateKey::from_armored(&armored_share_key, &passphrase).ok()?;
            let name_bytes = share_key.decrypt_armored_message(&armored_name).ok()?;
            String::from_utf8(name_bytes).ok()
        })
        .await
        .ok()?
    }

    /// The current user's own address keys for `email`: all its private keys (for
    /// decryption) and the primary signing key.
    pub(super) async fn own_address_keys(
        &self,
        email: &str,
    ) -> Result<(Vec<PrivateKey>, PrivateKey)> {
        let email_lc = email.to_lowercase();
        let address = self
            .account
            .addresses()
            .await?
            .into_iter()
            .find(|a| a.email.to_lowercase() == email_lc)
            .ok_or_else(|| ProtonError::invalid_operation(format!("no own address for {email}")))?;
        let keys = self.account.address_private_keys(&address.id).await?;
        let signing_key = keys
            .get(address.primary_key_index)
            .cloned()
            .ok_or_else(|| ProtonError::invalid_operation("address has no primary key"))?;
        Ok((keys, signing_key))
    }

    async fn list_external_invitations_inner(
        &self,
        share_id: &ShareId,
    ) -> Result<Vec<ExternalInvitation>> {
        let path = format!("v2/shares/{share_id}/external-invitations");
        let response: ExternalInvitationsResponse = self.http.get(&path).await?;
        Ok(response
            .external_invitations
            .into_iter()
            .map(|i| external_invitation_from_dto(share_id, i))
            .collect())
    }

    pub(super) async fn list_share_invitations_inner(
        &self,
        share_id: &ShareId,
    ) -> Result<Vec<ShareInvitation>> {
        let path = format!("v2/shares/{share_id}/invitations");
        let response: ShareInvitationsResponse = self.http.get(&path).await?;
        Ok(response
            .invitations
            .into_iter()
            .map(|i| invitation_from_dto(share_id, i))
            .collect())
    }
}

/// Build a [`ShareInvitation`] model from its wire DTO.
pub(super) fn invitation_from_dto(share_id: &ShareId, dto: ShareInvitationDto) -> ShareInvitation {
    ShareInvitation {
        share_id: share_id.clone(),
        invitation_id: dto.invitation_id,
        invitee_email: dto.invitee_email,
        inviter_email: dto.inviter_email,
        role: MemberRole::from_permissions(dto.permissions),
        invitation_time: dto.create_time,
    }
}

fn external_invitation_from_dto(
    share_id: &ShareId,
    dto: ExternalInvitationResponseDto,
) -> ExternalInvitation {
    ExternalInvitation {
        share_id: share_id.clone(),
        invitation_id: dto.external_invitation_id,
        invitee_email: dto.invitee_email,
        inviter_email: dto.inviter_email,
        role: MemberRole::from_permissions(dto.permissions),
        invitation_time: dto.create_time,
        state: ExternalInvitationState::from_raw(dto.state),
    }
}

/// The `ShareTargetTypes[]=…` query for every target type `keep` accepts
/// (JS `iterateInvitationUids`).
fn share_target_types_query(keep: fn(ShareTargetType) -> bool) -> String {
    ShareTargetType::ALL
        .into_iter()
        .filter(|kind| keep(*kind))
        .map(|kind| format!("ShareTargetTypes[]={}", kind as i32))
        .collect::<Vec<_>>()
        .join("&")
}

/// The ids of the invitations whose target type `keep` accepts; the rest are
/// logged and dropped (JS `getSupportedInvitationUid`).
fn supported_invitation_ids(
    items: Vec<InvitationListItemDto>,
    keep: fn(ShareTargetType) -> bool,
) -> Vec<String> {
    items
        .into_iter()
        .filter_map(|item| {
            if ShareTargetType::from_raw(item.share_target_type).is_some_and(keep) {
                Some(item.invitation_id)
            } else {
                tracing::debug!(
                    invitation = %item.invitation_id,
                    share_target_type = item.share_target_type,
                    "skipping invitation of another client's share target type"
                );
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{share_target_types_query, supported_invitation_ids};

    #[test]
    fn invitation_listings_ask_each_client_for_its_own_target_types() {
        use crate::dtos::ShareTargetType;
        assert_eq!(
            share_target_types_query(ShareTargetType::is_drive_item),
            "ShareTargetTypes[]=1&ShareTargetTypes[]=2&ShareTargetTypes[]=5"
        );
        assert_eq!(
            share_target_types_query(ShareTargetType::is_photos_item),
            "ShareTargetTypes[]=3&ShareTargetTypes[]=4"
        );
    }

    #[test]
    fn user_link_access_keeps_only_the_clients_target_types() {
        use crate::dtos::{ShareTargetType, UserLinkAccessResponse};
        // `v2/user-link-access` takes no type filter, and `Invitations` is
        // nullable (`LinkAccessesResponseDto`).
        let ids = |keep| {
            let response: UserLinkAccessResponse = serde_json::from_str(
                r#"{"Code":1000,"ContextShare":null,"Invitations":[
                    {"VolumeID":"v","ShareID":"s1","InvitationID":"folder","ShareTargetType":1},
                    {"VolumeID":"v","ShareID":"s2","InvitationID":"album","ShareTargetType":3},
                    {"VolumeID":"v","ShareID":"s3","InvitationID":"root","ShareTargetType":0},
                    {"VolumeID":"v","ShareID":"s4","InvitationID":"future","ShareTargetType":99}
                ]}"#,
            )
            .unwrap();
            supported_invitation_ids(response.invitations, keep)
        };
        assert_eq!(ids(ShareTargetType::is_drive_item), ["folder"]);
        assert_eq!(ids(ShareTargetType::is_photos_item), ["album"]);

        let empty: UserLinkAccessResponse =
            serde_json::from_str(r#"{"Code":1000,"Invitations":null}"#).unwrap();
        assert!(empty.invitations.is_empty());
    }
}
