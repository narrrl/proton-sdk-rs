//! Invitations to a share, sent and received.

use std::collections::HashSet;

use proton_sdk::crypto::{
    ContentKey, PrivateKey, VerificationKeyRing, VerificationStatus, accept_invitation,
    encrypt_external_invitation, encrypt_invitation, verify_external_invitation,
};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{LinkId, NodeUid, ShareId, VolumeId};
use proton_sdk::telemetry::TelemetryExt;

use super::ProtonDriveClient;
use crate::crypto::decrypt_link_blocking;
use crate::dtos::{
    AcceptInvitationRequest, ExternalInvitationDto, ExternalInvitationResponseDto,
    ExternalInvitationsResponse, InvitationDetailsResponse, InvitationListItemDto,
    InvitationsListResponse, InviteEmailDetailsDto, InviteExternalUserRequest,
    InviteExternalUserResponse, InviteProtonUserInvitationDto, InviteProtonUserRequest,
    InviteProtonUserResponse, ShareInvitationDto, ShareInvitationsResponse, ShareResponse,
    ShareTargetType, UpdatePermissionsRequest, UserLinkAccessResponse,
};
use crate::sharing::{
    ConvertedInvitations, ExternalInvitation, ExternalInvitationState, IncomingInvitation,
    MemberRole, ShareInvitation,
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

    /// Send the invitation email again
    /// (`POST v2/shares/{sid}/invitations/{iid}/sendemail`).
    pub async fn resend_invitation_email(&self, invitation: &ShareInvitation) -> Result<()> {
        let path = format!(
            "v2/shares/{}/invitations/{}/sendemail",
            invitation.share_id, invitation.invitation_id
        );
        let _: proton_sdk::api::ApiResponse = self.http.post(&path, &serde_json::json!({})).await?;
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
            // Asked anew: somebody who had no account a while ago may have one
            // now, and a lookup that failed says nothing about it.
            if self.account.fetch_public_keys(email).await?.is_empty() {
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
    /// context. When an invitee later signs up, the event feed says so with
    /// [`ExternalInvitationsConvertible`](crate::DriveEvent::ExternalInvitationsConvertible),
    /// and [`convert_external_invitations`](Self::convert_external_invitations)
    /// has to replace the invitation by a normal one. Skips anyone already invited (Proton or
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

    /// Change a pending external invitation's role
    /// (`PUT v2/shares/{sid}/external-invitations/{iid}`).
    pub async fn update_external_invitation_role(
        &self,
        invitation: &ExternalInvitation,
        role: MemberRole,
    ) -> Result<()> {
        let permissions = role.to_permissions().ok_or_else(|| {
            ProtonError::invalid_operation("cannot set an invitation to the inherited role")
        })?;
        let path = format!(
            "v2/shares/{}/external-invitations/{}",
            invitation.share_id, invitation.invitation_id
        );
        let _: proton_sdk::api::ApiResponse = self
            .http
            .put(&path, &UpdatePermissionsRequest { permissions })
            .await?;
        Ok(())
    }

    /// Send the email of an external invitation again
    /// (`POST v2/shares/{sid}/external-invitations/{iid}/sendemail`).
    pub async fn resend_external_invitation_email(
        &self,
        invitation: &ExternalInvitation,
    ) -> Result<()> {
        let path = format!(
            "v2/shares/{}/external-invitations/{}/sendemail",
            invitation.share_id, invitation.invitation_id
        );
        let _: proton_sdk::api::ApiResponse = self.http.post(&path, &serde_json::json!({})).await?;
        Ok(())
    }

    /// Replace the external invitations on `uid` whose invitee has registered
    /// by real ones, encrypted to the invitee's new key.
    ///
    /// Until an admin's client does this, the invitee has an account and still
    /// no access: nobody else holds the share key. Call it for the nodes of a
    /// [`DriveEvent::ExternalInvitationsConvertible`](crate::DriveEvent::ExternalInvitationsConvertible).
    ///
    /// Each invitation must carry the signature of somebody who still is an
    /// admin of the share. One that does not is revoked, since a server could
    /// have made it up to be let in. Whatever could not be checked, because a
    /// key lookup or a request failed, is left as it is and reported in
    /// [`left`](ConvertedInvitations::left).
    ///
    /// Ported from TS `SharingManagement.autoConvertExternalInvitations`. It
    /// diverges in one place: TS also revokes when the inviter has no public
    /// keys at all, here that invitation is left.
    pub async fn convert_external_invitations(
        &self,
        uid: &NodeUid,
    ) -> Result<ConvertedInvitations> {
        let mut timer = self.telemetry.start("convert_external_invitations");
        let mut outcome = ConvertedInvitations::default();

        let details = self
            .get_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        let Some((link, share_id)) = details
            .links
            .into_iter()
            .find(|detail| detail.link.id == uid.link_id)
            .and_then(|detail| Some((detail.link, detail.sharing?.share_id)))
        else {
            timer.success();
            return Ok(outcome);
        };
        let path = format!("v2/shares/{share_id}/external-invitations");
        let response: ExternalInvitationsResponse = self.http.get(&path).await?;
        let registered: Vec<_> = response
            .external_invitations
            .into_iter()
            .filter(|invitation| {
                ExternalInvitationState::from_raw(invitation.state)
                    == ExternalInvitationState::UserRegistered
            })
            .collect();
        if registered.is_empty() {
            timer.success();
            return Ok(outcome);
        }

        let share: ShareResponse = self.http.get(&format!("shares/{share_id}")).await?;
        let parent_key = self.resolve_parent_key(&uid.volume_id, &link).await?;
        let node_key = decrypt_link_blocking(&parent_key, &link).await?.node_key;
        let share_session_key = node_key.recover_message_session_key(&share.share.passphrase)?;
        let (_, own_email, own_key) = self.membership_address_for(uid).await?;
        let mut admins: HashSet<String> = self
            .list_share_members_inner(&share_id)
            .await?
            .into_iter()
            .filter(|member| member.role == MemberRole::Admin)
            .map(|member| member.email.to_lowercase())
            .collect();
        let creator_known = share.creator.is_some();
        admins.extend(share.creator.map(|creator| creator.to_lowercase()));

        for invitation in registered {
            let email = invitation.invitee_email.clone();
            let inviter = &invitation.inviter_email;
            let trust = if admins.contains(&inviter.to_lowercase()) {
                match self.account.fetch_public_keys(inviter).await {
                    Ok(keys) => signed_by(
                        &invitation,
                        &share_session_key,
                        &VerificationKeyRing::from_public_keys(&keys),
                    )?,
                    Err(error) => {
                        tracing::warn!(%share_id, %error, "cannot look up an inviter's keys");
                        Trust::Unknown
                    }
                }
            } else if creator_known {
                Trust::Forged
            } else {
                Trust::Unknown
            };

            let done = match trust {
                Trust::Unknown => {
                    outcome.left.push(email);
                    continue;
                }
                Trust::Forged => {
                    tracing::warn!(%share_id, "revoking an external invitation that no admin of the share signed");
                    self.delete_external_invitation(&external_invitation_from_dto(
                        &share_id, invitation,
                    ))
                    .await
                    .map(|()| &mut outcome.revoked)
                }
                Trust::Valid => self
                    .convert_external_invitation(
                        &share_id,
                        &invitation,
                        &share_session_key,
                        &own_email,
                        &own_key,
                    )
                    .await
                    .map(|()| &mut outcome.converted),
            };
            match done {
                Ok(list) => list.push(email),
                Err(error) => {
                    tracing::warn!(%share_id, %error, "an external invitation could not be converted");
                    outcome.left.push(email);
                }
            }
        }

        timer.success();
        Ok(outcome)
    }

    /// Invite the invitee of `external` as a Proton user, in its place.
    async fn convert_external_invitation(
        &self,
        share_id: &ShareId,
        external: &ExternalInvitationResponseDto,
        share_session_key: &ContentKey,
        inviter_email: &str,
        inviter_key: &PrivateKey,
    ) -> Result<()> {
        let permissions = MemberRole::from_permissions(external.permissions)
            .to_permissions()
            .ok_or_else(|| {
                ProtonError::invalid_operation("the external invitation offers no role")
            })?;
        // Past the cache: it may still say that this address has no keys.
        let keys = self
            .account
            .fetch_public_keys(&external.invitee_email)
            .await?;
        let invitee_key = keys
            .first()
            .ok_or_else(|| ProtonError::invalid_operation("the invitee has no public key yet"))?;
        let (key_packet, key_packet_signature) =
            encrypt_invitation(share_session_key, inviter_key, invitee_key)?;
        let request = InviteProtonUserRequest {
            invitation: InviteProtonUserInvitationDto {
                inviter_email: inviter_email.to_owned(),
                invitee_email: external.invitee_email.clone(),
                permissions,
                key_packet,
                key_packet_signature,
                external_invitation_id: Some(external.external_invitation_id.clone()),
            },
            email_details: InviteEmailDetailsDto {
                message: None,
                item_name: None,
            },
        };
        let path = format!("v2/shares/{share_id}/invitations");
        let _: InviteProtonUserResponse = self.http.post(&path, &request).await?;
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

/// Whether an external invitation was made by somebody allowed to.
#[derive(Debug, PartialEq, Eq)]
enum Trust {
    Valid,
    Forged,
    /// It could not be checked. Never a reason to revoke it.
    Unknown,
}

/// Check an external invitation's signature against its inviter's keys.
fn signed_by(
    invitation: &ExternalInvitationResponseDto,
    share_session_key: &ContentKey,
    ring: &VerificationKeyRing,
) -> Result<Trust> {
    let status = verify_external_invitation(
        share_session_key,
        &invitation.invitee_email,
        &invitation.signature,
        ring,
    )?;
    Ok(match status {
        VerificationStatus::Ok => Trust::Valid,
        VerificationStatus::NoVerifier => Trust::Unknown,
        _ => Trust::Forged,
    })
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
    use proton_sdk::crypto::{
        ContentKey, VerificationKeyRing, encrypt_external_invitation, generate_node_key,
    };
    use proton_sdk::ids::{LinkId, NodeUid, VolumeId};
    use serde_json::json;

    use super::{Trust, share_target_types_query, signed_by, supported_invitation_ids};
    use crate::client::test_server::client_answering;
    use crate::dtos::ExternalInvitationResponseDto;

    fn external(state: i32, signature: &str) -> serde_json::Value {
        json!({
            "ExternalInvitationID": "ext", "InviterEmail": "me@proton.me",
            "InviteeEmail": "new@example.com", "Permissions": 4, "CreateTime": 1,
            "State": state, "ExternalInvitationSignature": signature
        })
    }

    #[test]
    fn an_external_invitation_is_revoked_only_when_its_signature_is_wrong() {
        let inviter = generate_node_key().unwrap().key;
        let share = ContentKey::generate();
        let signature = encrypt_external_invitation(&share, &inviter, "new@example.com").unwrap();
        let read = |signature: &str| -> ExternalInvitationResponseDto {
            serde_json::from_value(external(2, signature)).unwrap()
        };
        let ring = VerificationKeyRing::from_private(&inviter);
        let stranger = VerificationKeyRing::from_private(&generate_node_key().unwrap().key);
        let nobody = VerificationKeyRing::from_public_keys(&[]);

        let good = read(&signature);
        assert_eq!(signed_by(&good, &share, &ring).unwrap(), Trust::Valid);
        assert_eq!(signed_by(&good, &share, &stranger).unwrap(), Trust::Forged);
        assert_eq!(signed_by(&read(""), &share, &ring).unwrap(), Trust::Forged);
        // No key to check with says nothing about the invitation.
        assert_eq!(signed_by(&good, &share, &nobody).unwrap(), Trust::Unknown);
    }

    /// Only `State` 2 means that the invitee registered: a pending (1) or a
    /// deleted (4) invitation is not touched, and no key is asked for.
    #[tokio::test]
    async fn invitations_of_people_without_an_account_are_left_alone() {
        let (client, seen) = client_answering(|line| {
            if line.contains("/external-invitations") {
                let body = json!({
                    "Code": 1000, "ExternalInvitations": [external(1, "a"), external(4, "b")]
                });
                (200, body)
            } else if line.contains("/links") {
                let link = json!({
                    "Link": {
                        "LinkID": "node", "Type": 1, "ParentLinkID": "root", "State": 1,
                        "CreateTime": 1, "ModifyTime": 2, "Name": "enc", "NodeKey": "k",
                        "NodePassphrase": "p"
                    },
                    "Folder": { "NodeHashKey": "h" },
                    "Sharing": { "ShareID": "share" }
                });
                (200, json!({ "Code": 1000, "Links": [link] }))
            } else {
                (422, json!({ "Code": 2000, "Error": "not expected" }))
            }
        })
        .await;
        let uid = NodeUid::new(VolumeId::new("volume"), LinkId::new("node"));

        let outcome = client.convert_external_invitations(&uid).await.unwrap();

        assert_eq!(outcome, Default::default());
        assert_eq!(seen.lock().unwrap().len(), 2, "{seen:?}");
    }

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
