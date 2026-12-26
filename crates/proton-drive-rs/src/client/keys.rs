//! Resolving the keys that open a node: its ancestors, shares and addresses.

use std::collections::{HashMap, HashSet};
use std::future::Future;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures::stream::{self, StreamExt};
use proton_sdk::crypto::{
    PrivateKey, SHARING_INVITER_CONTEXT, VerificationKeyRing, VerificationStatus,
    verify_detached_with_context,
};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{AddressId, AddressKeyId, LinkId, NodeUid, ShareId, VolumeId};

use super::sharing::share_membership_from_dto;
use super::{
    MAX_BATCH_COUNT, MAX_CONCURRENT_DETAIL_FETCHES, MAX_CONCURRENT_NODE_BUILDS, ProtonDriveClient,
    hmac_sha256,
};
use crate::crypto::{decrypt_link_blocking, decrypt_share_key};
use crate::dtos::{LinkDetailsDto, LinkDto, ShareMembershipSummaryDto, ShareResponse};
use crate::sharing::ShareMembership;

/// Distinct parent keys of one batch resolved at once, after the first.
const MAX_CONCURRENT_PARENT_KEYS: usize = 8;

/// The key a link is decrypted with, named by where it comes from.
///
/// A link with a parent is decrypted with that folder's node key. A parentless
/// link — My Files, a device root, a share root — is decrypted with the share
/// key of *its own* root, so two parentless links never share a key. Keying on
/// `parent_id` alone puts every root of a volume on `None`, which handed the
/// first root's share key to the rest ("missing key"; proton-sdk-rs#2). And
/// keying a root on its own id, as a bare link id, collides with its children,
/// whose parent key is that same folder's *node* key rather than its share key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum ParentKeyId {
    /// The node key of this folder: the parent of a non-root link.
    Parent(LinkId),
    /// The share key of this root: what a parentless link decrypts against.
    Root(LinkId),
}

impl ParentKeyId {
    pub(super) fn of(link: &LinkDto) -> Self {
        match &link.parent_id {
            Some(parent_id) => Self::Parent(parent_id.clone()),
            None => Self::Root(link.id.clone()),
        }
    }
}

impl ProtonDriveClient {
    /// Fetch a share by id and unlock its key, returning it with the share's
    /// membership address id. C# `ShareOperations.GetShareAsync`.
    pub(super) async fn share_key_by_id(
        &self,
        share_id: &ShareId,
    ) -> Result<(PrivateKey, AddressId)> {
        let path = format!("shares/{share_id}");
        let response: ShareResponse = self.http.get(&path).await?;
        let key = decrypt_share_key(&self.account, &response.share).await?;
        Ok((key, response.share.address_id))
    }

    /// The `AddressKeyID` of an address's primary key (write requests that bind
    /// material to an address key need it alongside the `AddressID`).
    pub(super) async fn address_primary_key_id(
        &self,
        address_id: &AddressId,
    ) -> Result<AddressKeyId> {
        Ok(self.account.address(address_id).await?.primary_key_id)
    }

    /// The membership address for the My Files share: its id, email, and
    /// primary (signing) private key.
    pub(super) async fn membership_address(&self) -> Result<(AddressId, String, PrivateKey)> {
        self.ensure_my_files().await?;
        let address_id = self
            .cache
            .lock()
            .await
            .my_files_share
            .as_ref()
            .expect("ensure_my_files populates the share")
            .address_id
            .clone();
        self.resolve_membership_address(address_id).await
    }

    /// Resolve a node's context-share membership address.
    ///
    /// The fallback is intentional and permanent: the context endpoint is newer
    /// than the My Files path and sharing must retain its previous behavior when
    /// the endpoint or context share cannot be resolved.
    pub(super) async fn membership_address_for(
        &self,
        uid: &NodeUid,
    ) -> Result<(AddressId, String, PrivateKey)> {
        let context_result = async {
            let share_id = self.context_share_id(uid).await?;
            let path = format!("shares/{share_id}");
            let response: ShareResponse = self.http.get(&path).await?;
            self.resolve_membership_address(response.share.address_id)
                .await
        }
        .await;

        match context_result {
            Ok(address) => Ok(address),
            Err(error) => {
                tracing::warn!(
                    %uid,
                    %error,
                    "failed to resolve context-share membership address; falling back to My Files"
                );
                self.membership_address().await
            }
        }
    }

    /// The membership address for the Photos share. Errors when the account has
    /// no photos volume. C# resolves this from the node's context share; here the
    /// photos share's `MembershipAddressId` is cached by [`ensure_photos`].
    pub(super) async fn photos_membership_address(
        &self,
    ) -> Result<(AddressId, String, PrivateKey)> {
        if !self.ensure_photos().await? {
            return Err(ProtonError::invalid_operation(
                "account has no photos volume",
            ));
        }
        let address_id = self
            .cache
            .lock()
            .await
            .photos_share
            .as_ref()
            .expect("ensure_photos populated the photos share")
            .address_id
            .clone();
        self.resolve_membership_address(address_id).await
    }

    /// Resolve a membership address id to its email + primary signing key.
    pub(super) async fn resolve_membership_address(
        &self,
        address_id: AddressId,
    ) -> Result<(AddressId, String, PrivateKey)> {
        // `address` names why an address whose keys did not open is missing.
        let address = self.account.address(&address_id).await?;

        let keys = self.account.address_private_keys(&address_id).await?;
        let signing_key = keys
            .get(address.primary_key_index)
            .cloned()
            .ok_or_else(|| {
                ProtonError::invalid_operation("membership address has no primary key")
            })?;

        Ok((address_id, address.email, signing_key))
    }

    /// Decrypt the parent folder's hash key (HMAC key for name hashing).
    pub(super) async fn parent_hash_key(
        &self,
        parent_uid: &NodeUid,
        parent_key: &PrivateKey,
    ) -> Result<Vec<u8>> {
        self.parent_hash_key_ctx(parent_uid, parent_key, false)
            .await
    }

    /// As [`parent_hash_key`](Self::parent_hash_key), but routes the link-details
    /// lookup to the photos volume endpoint when `for_photos`.
    pub(super) async fn parent_hash_key_ctx(
        &self,
        parent_uid: &NodeUid,
        parent_key: &PrivateKey,
        for_photos: bool,
    ) -> Result<Vec<u8>> {
        if let Some(key) = self.cache.lock().await.folder_hash_keys.get(parent_uid) {
            return Ok(key.clone());
        }
        let details = self
            .get_link_details_ctx(
                &parent_uid.volume_id,
                std::slice::from_ref(&parent_uid.link_id),
                for_photos,
            )
            .await?;
        let detail = details
            .links
            .into_iter()
            .next()
            .ok_or_else(|| ProtonError::invalid_operation("parent node is not a folder"))?;
        // An album carries its hash key in the `Album` block instead of `Folder`
        // (C# builds a synthetic `FolderDto` from `AlbumDto`), and album children
        // are hashed under it exactly as a folder's are.
        let folder = detail
            .folder_properties()
            .ok_or_else(|| ProtonError::invalid_operation("parent node is not a folder"))?;
        let hash_key = parent_key.decrypt_armored_message(folder.hash_key)?;
        self.cache
            .lock()
            .await
            .folder_hash_keys
            .put(parent_uid.clone(), hash_key.clone());
        Ok(hash_key)
    }

    /// Decrypted node key for a folder, decrypting (and caching) ancestors as
    /// needed.
    pub(super) async fn folder_node_key(&self, uid: &NodeUid) -> Result<PrivateKey> {
        if let Some(key) = self.cache.lock().await.folder_keys.get(uid) {
            return Ok(key.clone());
        }

        let details = self
            .get_link_details(&uid.volume_id, std::slice::from_ref(&uid.link_id))
            .await?;
        let link = &details
            .links
            .first()
            .ok_or_else(|| ProtonError::invalid_operation(format!("folder {uid} not found")))?
            .link;

        let parent_key = self.resolve_parent_key(&uid.volume_id, link).await?;
        let decrypted = decrypt_link_blocking(&parent_key, link).await?;

        self.cache
            .lock()
            .await
            .folder_keys
            .put(uid.clone(), decrypted.node_key.clone());
        Ok(decrypted.node_key)
    }

    /// Resolve the key used to decrypt `link` (i.e. its parent's key).
    ///
    /// Walks the ancestor chain upward until it reaches a cached folder key or
    /// the volume root (whose parent key is the share key), then decrypts back
    /// down, caching each ancestor's node key. Iterative to avoid async
    /// recursion. Mirrors `GetEntryPointKeyOrThrowAsync`.
    pub(super) async fn resolve_parent_key(
        &self,
        volume_id: &VolumeId,
        link: &LinkDto,
    ) -> Result<PrivateKey> {
        self.resolve_parent_key_ctx(volume_id, link, false).await
    }

    /// As [`resolve_parent_key`](Self::resolve_parent_key), but for `for_photos`
    /// it routes ancestor lookups to the photos endpoint and falls back to the
    /// photos share key (not My Files) at the volume root.
    ///
    /// A photo in an album shared with us comes without its parent, and an album
    /// plays that role (C# `GetAlbumNodePassphraseDecryptionKeyAsync`). It may be
    /// in albums we cannot open, so each is tried, one with a cached key first (as
    /// TS does), to not ask for the others once per photo. Unlike C#, the photo's own
    /// share comes last, for a photo that is shared by itself as well.
    pub(super) async fn resolve_parent_key_ctx(
        &self,
        volume_id: &VolumeId,
        link: &LinkDto,
        for_photos: bool,
    ) -> Result<PrivateKey> {
        if link.parent_id.is_none() {
            let mut album_ids: Vec<&LinkId> = link.album_ids.iter().collect();
            if album_ids.len() > 1 {
                let mut cache = self.cache.lock().await;
                album_ids.sort_by_key(|&album_id| {
                    let uid = NodeUid::new(volume_id.clone(), album_id.clone());
                    cache.folder_keys.get(&uid).is_none()
                });
            }
            for album_id in album_ids {
                let album = ParentKeyId::Parent(album_id.clone());
                match self.resolve_key(volume_id, album, None, for_photos).await {
                    Ok(key) => return Ok(key),
                    Err(error) => {
                        tracing::debug!(link_id = %link.id, %album_id, %error, "no key from this album");
                    }
                }
            }
        }
        let share_id = link.share_id.clone();
        self.resolve_key(volume_id, ParentKeyId::of(link), share_id, for_photos)
            .await
    }

    /// The key that `id` names, from the cache or by walking up to it. A root
    /// brings the `share_id` its link details name.
    async fn resolve_key(
        &self,
        volume_id: &VolumeId,
        id: ParentKeyId,
        share_id: Option<ShareId>,
        for_photos: bool,
    ) -> Result<PrivateKey> {
        // An already-decrypted parent key needs neither a walk nor a queue.
        if let ParentKeyId::Parent(parent_id) = &id {
            let uid = NodeUid::new(volume_id.clone(), parent_id.clone());
            if let Some(key) = self.cache.lock().await.folder_keys.get(&uid) {
                return Ok(key.clone());
            }
        }

        // Siblings resolved concurrently all want this same key, and getting it
        // means walking and decrypting the whole ancestor chain — so one of them
        // does it and the rest wait. A root's share key and the node key its
        // children want are different keys of the same link, so they must not
        // join each other's load (`ParentKeyId` tells them apart).
        let target = (volume_id.clone(), id.clone(), for_photos);
        let client = self.clone();
        let volume_id = volume_id.clone();
        self.parent_key_loads
            .run(target, async move {
                client
                    .resolve_key_walk(&volume_id, id, share_id, for_photos)
                    .await
            })
            .await
    }

    /// The ancestor walk behind [`resolve_key`](Self::resolve_key): climb to the
    /// nearest decrypted key (or the root share key) and decrypt downward from there,
    /// caching every folder key on the way.
    async fn resolve_key_walk(
        &self,
        volume_id: &VolumeId,
        id: ParentKeyId,
        mut share_id: Option<ShareId>,
        for_photos: bool,
    ) -> Result<PrivateKey> {
        let mut ancestry: Vec<LinkDto> = Vec::new();
        // The topmost link of the walk, whose share key starts it.
        let (mut current, mut root_id) = match id {
            ParentKeyId::Parent(parent_id) => (Some(parent_id.clone()), parent_id),
            ParentKeyId::Root(link_id) => (None, link_id),
        };
        let mut base_key: Option<PrivateKey> = None;

        while let Some(parent_id) = current.take() {
            let uid = NodeUid::new(volume_id.clone(), parent_id.clone());

            if let Some(key) = self.cache.lock().await.folder_keys.get(&uid) {
                base_key = Some(key.clone());
                break;
            }

            // Walk as far up as the entity cache can take us for free, then
            // fetch that whole run of ancestors in one request instead of one
            // request per level.
            let run = self.cached_ancestor_run(volume_id, &parent_id).await;
            let details = self
                .get_link_details_ctx(volume_id, &run, for_photos)
                .await?;
            let mut by_id: HashMap<LinkId, LinkDto> = details
                .links
                .into_iter()
                .map(|details| (details.link.id.clone(), details.link))
                .collect();

            for ancestor_id in &run {
                let ancestor = by_id.remove(ancestor_id).ok_or_else(|| {
                    ProtonError::invalid_operation(format!(
                        "ancestor {} not found",
                        NodeUid::new(volume_id.clone(), ancestor_id.clone())
                    ))
                })?;
                current = ancestor.parent_id.clone();
                root_id = ancestor.id.clone();
                share_id = ancestor.share_id.clone();
                ancestry.push(ancestor);
            }
        }

        // Start from the resolved base (cached ancestor key, or the share key
        // for a root) and decrypt downward toward the wanted one.
        let mut key = match base_key {
            Some(key) => key,
            None if for_photos => {
                // Usually the photos root, but an album another user shares
                // with us is parentless on *their* photos volume and wrapped
                // to the membership share we were granted.
                self.photos_root_share_key(volume_id, &root_id, share_id.as_ref())
                    .await?
            }
            None => {
                // The topmost link is a volume root. Usually that's My Files,
                // but device roots live on the same volume with their *own*
                // share key, so pick the share by matching the root link id
                // rather than assuming My Files (which would fail to decrypt: "missing key").
                self.root_link_share_key(volume_id, &root_id, share_id.as_ref())
                    .await?
            }
        };

        for ancestor in ancestry.iter().rev() {
            let decrypted = decrypt_link_blocking(&key, ancestor).await?;
            let uid = NodeUid::new(volume_id.clone(), ancestor.id.clone());
            self.cache
                .lock()
                .await
                .folder_keys
                .put(uid, decrypted.node_key.clone());
            key = decrypted.node_key;
        }

        Ok(key)
    }

    /// Unlock the folders that hold `links`, with as few requests as the tree is
    /// deep, so that resolving their parent keys afterwards needs none.
    ///
    /// One by one, each folder not seen before takes a request of its own: a
    /// search result of 150 files in 150 folders took 150. Here all of them are
    /// asked for at once, then all of their parents, up to folders whose key is
    /// known, and unlocked from the top down.
    ///
    /// Only a head start. What fails here is logged and left to
    /// [`resolve_parent_key`](Self::resolve_parent_key), which has the error to
    /// report.
    pub(super) async fn load_parent_keys(
        &self,
        volume_id: &VolumeId,
        links: &[LinkDetailsDto],
        for_photos: bool,
    ) {
        let mut parents: HashSet<LinkId> = links
            .iter()
            .filter_map(|details| details.link.parent_id.clone())
            .collect();
        self.drop_unlocked(volume_id, &mut parents).await;
        // The walk of a single folder needs no more requests than this.
        if parents.len() < 2 {
            return;
        }
        let folders = match self.locked_ancestry(volume_id, parents, for_photos).await {
            Ok(folders) => folders,
            Err(error) => {
                tracing::debug!(%error, "loading parent folders together failed");
                return;
            }
        };
        self.unlock_folders(volume_id, folders, for_photos).await;
    }

    /// Leave only the folders whose key is not cached.
    async fn drop_unlocked(&self, volume_id: &VolumeId, folders: &mut HashSet<LinkId>) {
        let cache = self.cache.lock().await;
        folders.retain(|id| {
            let uid = NodeUid::new(volume_id.clone(), id.clone());
            cache.folder_keys.peek(&uid).is_none()
        });
    }

    /// The links of `folders` and of all their ancestors, up to those whose key
    /// is cached.
    async fn locked_ancestry(
        &self,
        volume_id: &VolumeId,
        mut folders: HashSet<LinkId>,
        for_photos: bool,
    ) -> Result<Vec<LinkDto>> {
        let mut asked: HashSet<LinkId> = HashSet::new();
        let mut found: Vec<LinkDto> = Vec::new();
        while !folders.is_empty() {
            // The ancestors the entity cache can name go into the same request.
            for id in folders.clone() {
                folders.extend(self.cached_ancestor_run(volume_id, &id).await);
            }
            folders.retain(|id| asked.insert(id.clone()));
            let wanted: Vec<LinkId> = folders.drain().collect();
            let mut fetches = Vec::new();
            for chunk in wanted.chunks(MAX_BATCH_COUNT) {
                fetches.push(self.get_link_details_ctx(volume_id, chunk, for_photos));
            }
            let mut fetches = stream::iter(fetches).buffer_unordered(MAX_CONCURRENT_DETAIL_FETCHES);
            while let Some(details) = fetches.next().await {
                found.extend(details?.links.into_iter().map(|details| details.link));
            }
            folders = found
                .iter()
                .filter_map(|link| link.parent_id.clone())
                .filter(|id| !asked.contains(id))
                .collect();
            self.drop_unlocked(volume_id, &mut folders).await;
        }
        Ok(found)
    }

    /// Unlock `folders` and cache their keys, each once the key of its parent is
    /// there.
    async fn unlock_folders(
        &self,
        volume_id: &VolumeId,
        mut folders: Vec<LinkDto>,
        for_photos: bool,
    ) {
        // Kept here as well: the cache is bounded and may drop a key before the
        // folders below it are unlocked.
        let mut keys: HashMap<LinkId, PrivateKey> = HashMap::new();
        while !folders.is_empty() {
            let mut ready = Vec::new();
            let mut waiting = Vec::new();
            for folder in folders {
                let key = match &folder.parent_id {
                    None if for_photos => {
                        self.photos_root_share_key(volume_id, &folder.id, folder.share_id.as_ref())
                            .await
                    }
                    None => {
                        self.root_link_share_key(volume_id, &folder.id, folder.share_id.as_ref())
                            .await
                    }
                    Some(parent) => {
                        let uid = NodeUid::new(volume_id.clone(), parent.clone());
                        let known = match keys.get(parent) {
                            Some(key) => Some(key.clone()),
                            None => self.cache.lock().await.folder_keys.get(&uid).cloned(),
                        };
                        let Some(key) = known else {
                            waiting.push(folder);
                            continue;
                        };
                        Ok(key)
                    }
                };
                match key {
                    Ok(key) => ready.push((folder, key)),
                    Err(error) => {
                        tracing::debug!(link_id = %folder.id, %error, "no share key for a root");
                    }
                }
            }
            // The rest is below a folder that did not unlock.
            if ready.is_empty() {
                return;
            }
            let mut unlocking = Vec::with_capacity(ready.len());
            for (folder, key) in ready {
                unlocking.push(async move {
                    let unlocked = decrypt_link_blocking(&key, &folder).await;
                    (folder.id, unlocked)
                });
            }
            let mut unlocking =
                stream::iter(unlocking).buffer_unordered(MAX_CONCURRENT_NODE_BUILDS);
            while let Some((id, unlocked)) = unlocking.next().await {
                match unlocked {
                    Ok(unlocked) => {
                        let uid = NodeUid::new(volume_id.clone(), id.clone());
                        let key = unlocked.node_key;
                        self.cache.lock().await.folder_keys.put(uid, key.clone());
                        keys.insert(id, key);
                    }
                    Err(error) => {
                        tracing::debug!(link_id = %id, %error, "a parent folder did not unlock");
                    }
                }
            }
            folders = waiting;
        }
    }

    /// The run of ancestors starting at `first` that the entity cache can name
    /// without touching the network, so they can be fetched in one batch.
    ///
    /// The chain is only walked for *ids* — the cached node carries its
    /// `parent_uid`, never the encrypted material the key walk needs. It stops
    /// at the first ancestor the cache does not know, at a root, or at one whose
    /// folder key is already decrypted (the caller stops there anyway), so the
    /// returned run never contains an ancestor that would not have been fetched.
    /// With a cold entity cache it degenerates to `[first]` — exactly the
    /// one-level-at-a-time walk this replaced.
    async fn cached_ancestor_run(&self, volume_id: &VolumeId, first: &LinkId) -> Vec<LinkId> {
        let mut run = vec![first.clone()];

        let mut current = first.clone();
        while run.len() < MAX_BATCH_COUNT {
            let uid = NodeUid::new(volume_id.clone(), current.clone());
            let Ok(Some(info)) = self.entities.try_get_node(&uid).await else {
                break;
            };
            let Some(parent_uid) = info.node.parent_uid else {
                break;
            };
            if self
                .cache
                .lock()
                .await
                .folder_keys
                .get(&parent_uid)
                .is_some()
            {
                break;
            }
            current = parent_uid.link_id;
            run.push(current.clone());
        }

        run
    }

    /// A node's current name hash digest from the entity cache or the link DTO,
    /// without decrypting the name. `None` when neither source carries it.
    /// Mirrors the C# move/rename path reading `CachedNodeInfo.NameHashDigest`.
    async fn cached_original_name_hash(
        &self,
        uid: &NodeUid,
        link: &LinkDto,
    ) -> Result<Option<String>> {
        if let Some(info) = self.entities.try_get_node(uid).await?
            && !info.name_hash_digest.is_empty()
        {
            return Ok(Some(info.name_hash_digest));
        }
        Ok(link.name_hash.clone())
    }

    /// A node's current name hash digest, falling back to recomputing it from
    /// the decrypted name (HMAC-SHA256 under the parent's hash key) when neither
    /// the entity cache nor the link DTO supplies it.
    pub(super) async fn original_name_hash(
        &self,
        uid: &NodeUid,
        link: &LinkDto,
        parent_key: &PrivateKey,
        parent_hash_key: &[u8],
    ) -> Result<String> {
        if let Some(hash) = self.cached_original_name_hash(uid, link).await? {
            return Ok(hash);
        }
        let current_name = parent_key.decrypt_armored_message(&link.name)?;
        Ok(hex::encode(hmac_sha256(parent_hash_key, &current_name)))
    }

    /// Our membership in a share, with the inviter's signature over our share
    /// passphrase key packet checked against the claimed inviter's keys (C#
    /// `BuildMembershipInfoAsync` + `NodeCrypto.VerifyMembershipInviter`). The
    /// check is metadata: the outcome is recorded, never raised.
    pub(super) async fn verified_membership(
        &self,
        dto: &ShareMembershipSummaryDto,
    ) -> ShareMembership {
        let mut membership = share_membership_from_dto(dto);
        let status = match (
            &dto.member_share_passphrase_key_packet,
            &dto.inviter_share_passphrase_key_packet_signature,
        ) {
            (Some(packet), Some(signature)) => match BASE64.decode(packet) {
                Ok(packet) => {
                    let email = dto.inviter_email.as_deref().unwrap_or("");
                    let keys = if email.is_empty() {
                        Vec::new()
                    } else {
                        self.account.public_keys(email).await
                    };
                    verify_detached_with_context(
                        signature,
                        &packet,
                        &VerificationKeyRing::from_public_keys(&keys),
                        SHARING_INVITER_CONTEXT,
                    )
                }
                Err(_) => VerificationStatus::Failed,
            },
            // The invitation carries nothing to verify.
            _ => VerificationStatus::NotSigned,
        };
        membership.inviter_verification = Some(status);
        membership
    }
}

/// Resolve the parent key of every link in a batch, once per distinct
/// [`ParentKeyId`], in link order. Look a link's key up with
/// [`ParentKeyId::of`].
///
/// The first parent is resolved alone: parents usually share ancestors, and its
/// walk leaves their keys in the cache for the others. The rest then run
/// [`MAX_CONCURRENT_PARENT_KEYS`] at a time, because each one that is not cached
/// is a round trip of its own. A key that fails to resolve is logged and left
/// out, so only the links that need it are skipped.
///
/// Takes the batch as a slice rather than an iterator of links: a `map` closure
/// projecting each link, held across the awaits, gives the future a
/// higher-ranked lifetime that `tokio::spawn` rejects in callers
/// (`tests/spawnable.rs` pins it).
pub(super) async fn resolve_parent_keys<'a, K, F, Fut>(
    links: &'a [LinkDetailsDto],
    mut resolve: F,
) -> HashMap<ParentKeyId, K>
where
    F: FnMut(&'a LinkDto) -> Fut,
    Fut: Future<Output = Result<K>>,
{
    let mut seen = HashSet::new();
    let mut pending = Vec::new();
    for details in links {
        let link = &details.link;
        let id = ParentKeyId::of(link);
        if seen.insert(id.clone()) {
            let resolving = resolve(link);
            pending.push(async move { (id, &link.id, resolving.await) });
        }
    }

    let mut pending = pending.into_iter();
    let mut resolved = Vec::with_capacity(seen.len());
    if let Some(first) = pending.next() {
        resolved.push(first.await);
    }
    let mut rest = stream::iter(pending).buffer_unordered(MAX_CONCURRENT_PARENT_KEYS);
    while let Some(outcome) = rest.next().await {
        resolved.push(outcome);
    }

    let mut keys = HashMap::with_capacity(resolved.len());
    for (id, link_id, outcome) in resolved {
        match outcome {
            Ok(key) => {
                keys.insert(id, key);
            }
            Err(e) => {
                tracing::warn!(%link_id, error = %e, "skipping node: parent key unavailable");
            }
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::{ParentKeyId, resolve_parent_keys};
    use crate::dtos::{LinkDetailsDto, LinkDto};
    use proton_sdk::error::ProtonError;
    use proton_sdk::ids::LinkId;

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

    /// Resolve `links` against a fake resolver that names each key after the
    /// link it was resolved for, recording every resolution. Roots resolve to
    /// their share key, other links to their parent's node key — the two
    /// distinct keys the real resolver returns. `fail` names links whose key
    /// resolution errors.
    async fn resolve_fake_keys(
        links: &[LinkDetailsDto],
        fail: &[&str],
    ) -> (std::collections::HashMap<ParentKeyId, String>, Vec<String>) {
        let mut calls = Vec::new();
        let keys = resolve_parent_keys(links, |link: &LinkDto| {
            calls.push(link.id.to_string());
            let outcome = if fail.contains(&link.id.as_str()) {
                Err(ProtonError::invalid_operation("missing key"))
            } else {
                Ok(match &link.parent_id {
                    Some(parent_id) => format!("node-key:{parent_id}"),
                    None => format!("share-key:{}", link.id),
                })
            };
            std::future::ready(outcome)
        })
        .await;
        (keys, calls)
    }

    fn key_for<'k>(
        keys: &'k std::collections::HashMap<ParentKeyId, String>,
        details: &LinkDetailsDto,
    ) -> Option<&'k str> {
        keys.get(&ParentKeyId::of(&details.link))
            .map(String::as_str)
    }

    #[test]
    fn parent_key_id_tells_roots_from_parents() {
        let root = key_test_link("x", None).link;
        let child = key_test_link("c", Some("x")).link;

        assert_eq!(ParentKeyId::of(&root), ParentKeyId::Root(LinkId::new("x")));
        assert_eq!(
            ParentKeyId::of(&child),
            ParentKeyId::Parent(LinkId::new("x"))
        );
        // A root's share key and its children's parent key are different keys
        // of the same link; the single-flight key must keep them apart.
        assert_ne!(ParentKeyId::of(&root), ParentKeyId::of(&child));
        assert_ne!(
            ParentKeyId::of(&root),
            ParentKeyId::of(&key_test_link("y", None).link)
        );
    }

    /// proton-sdk-rs#2: several share roots on one volume, enumerated together.
    /// Each must get its own share key, not the first root's. Full and light
    /// enumeration both resolve their keys through this function.
    #[tokio::test]
    async fn parent_keys_resolve_each_root_separately() {
        let links = [
            key_test_link("a", None),
            key_test_link("b", None),
            key_test_link("c", None),
        ];
        let (keys, calls) = resolve_fake_keys(&links, &[]).await;

        assert_eq!(calls, ["a", "b", "c"]);
        assert_eq!(key_for(&keys, &links[0]), Some("share-key:a"));
        assert_eq!(key_for(&keys, &links[1]), Some("share-key:b"));
        assert_eq!(key_for(&keys, &links[2]), Some("share-key:c"));
    }

    #[tokio::test]
    async fn parent_keys_keep_a_root_apart_from_its_children() {
        let links = [key_test_link("x", None), key_test_link("c", Some("x"))];
        let (keys, calls) = resolve_fake_keys(&links, &[]).await;

        assert_eq!(calls, ["x", "c"]);
        assert_eq!(key_for(&keys, &links[0]), Some("share-key:x"));
        assert_eq!(key_for(&keys, &links[1]), Some("node-key:x"));
    }

    #[tokio::test]
    async fn parent_keys_resolve_a_shared_parent_once() {
        let links = [
            key_test_link("a", Some("p")),
            key_test_link("b", Some("p")),
            key_test_link("c", Some("q")),
            key_test_link("d", Some("p")),
        ];
        let (keys, calls) = resolve_fake_keys(&links, &[]).await;

        assert_eq!(calls, ["a", "c"], "one resolution per distinct parent");
        assert_eq!(key_for(&keys, &links[1]), Some("node-key:p"));
        assert_eq!(key_for(&keys, &links[2]), Some("node-key:q"));
        assert_eq!(key_for(&keys, &links[3]), Some("node-key:p"));
    }

    /// Every parent after the first waits for another one here, so this only
    /// ends if they are resolved side by side.
    #[tokio::test]
    async fn parent_keys_after_the_first_resolve_side_by_side() {
        let links = [
            key_test_link("a", Some("p")),
            key_test_link("b", Some("q")),
            key_test_link("c", Some("r")),
        ];
        let meet = tokio::sync::Barrier::new(2);
        let alone = std::cell::Cell::new(true);
        let resolving = resolve_parent_keys(&links, |link: &LinkDto| {
            let (meet, alone, first) = (&meet, &alone, link.id.as_str() == "a");
            async move {
                if first {
                    tokio::task::yield_now().await;
                    assert!(alone.get(), "the first parent is resolved alone");
                } else {
                    alone.set(false);
                    meet.wait().await;
                }
                Ok(())
            }
        });
        let keys = tokio::time::timeout(std::time::Duration::from_secs(5), resolving)
            .await
            .expect("resolved one after the other");
        assert_eq!(keys.len(), 3);
    }

    #[tokio::test]
    async fn parent_keys_skip_only_the_links_whose_key_failed() {
        let links = [
            key_test_link("a", None),
            key_test_link("b", None),
            key_test_link("c", None),
        ];
        let (keys, calls) = resolve_fake_keys(&links, &["b"]).await;

        assert_eq!(calls, ["a", "b", "c"]);
        assert_eq!(key_for(&keys, &links[0]), Some("share-key:a"));
        assert_eq!(key_for(&keys, &links[1]), None);
        assert_eq!(key_for(&keys, &links[2]), Some("share-key:c"));
    }
}
