//! Creating folders, finding a free name and measuring a folder.

use std::collections::HashMap;

use proton_sdk::crypto::{generate_node_hash_key, generate_node_key};
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::NodeUid;
use proton_sdk::telemetry::TelemetryExt;

use super::nodes::{path_segments, validate_node_name};
use super::{ProtonDriveClient, hmac_sha256};
use crate::dtos::{
    CommonExtendedAttributes, ExtendedAttributes, FolderCreationRequest, FolderCreationResponse,
    FolderSizeResponse, NodeNameAvailabilityRequest, NodeNameAvailabilityResponse,
};
use crate::node::{AvailableNameTarget, FolderSize};
use crate::timestamp::{ModificationTime, format_modification_time};

/// Candidate name hashes checked per `checkAvailableHashes` request (C#
/// `NodeOperations.GetAvailableNameAsync` `batchSize`).
const NAME_AVAILABILITY_BATCH: usize = 10;

impl ProtonDriveClient {
    /// Create every missing folder along `path` under `root_uid` (`mkdir -p`).
    ///
    /// Returns the uid of the deepest folder. Segments that already exist are
    /// reused — including when they were created concurrently, in which case the
    /// losing `create_folder` is retried as a lookup. A segment that exists but
    /// is a *file* is an error: the path cannot be extended through it.
    ///
    /// Beyond upstream.
    pub async fn create_folder_path(&self, root_uid: &NodeUid, path: &str) -> Result<NodeUid> {
        let mut timer = self.telemetry.start("create_folder_path");
        let mut current = root_uid.clone();

        for segment in path_segments(path) {
            if let Some(existing) = self.find_existing_folder(&current, segment).await? {
                current = existing;
                continue;
            }

            match self.create_folder(&current, segment, None).await {
                Ok(uid) => current = uid,
                // Lost a race against another writer (or the name was taken
                // between the lookup and the create) — adopt the winner.
                Err(err) => {
                    let Some(existing) = self.find_existing_folder(&current, segment).await? else {
                        return Err(err);
                    };
                    current = existing;
                }
            }
        }

        timer.success();
        Ok(current)
    }

    /// Resolve one path segment to a child uid by decrypted name.
    pub(super) async fn find_child_by_name(
        &self,
        parent_uid: &NodeUid,
        name: &str,
    ) -> Result<Option<NodeUid>> {
        let child_uids = self.enumerate_folder_children_node_uids(parent_uid).await?;
        if child_uids.is_empty() {
            return Ok(None);
        }
        let children = self.enumerate_nodes_light(&child_uids).await?;
        Ok(children
            .into_iter()
            .find(|child| child.name == name)
            .map(|child| child.uid))
    }

    /// As [`find_child_by_name`](Self::find_child_by_name), but demands a folder.
    async fn find_existing_folder(
        &self,
        parent_uid: &NodeUid,
        name: &str,
    ) -> Result<Option<NodeUid>> {
        let child_uids = self.enumerate_folder_children_node_uids(parent_uid).await?;
        if child_uids.is_empty() {
            return Ok(None);
        }
        let children = self.enumerate_nodes_light(&child_uids).await?;
        match children.into_iter().find(|child| child.name == name) {
            Some(child) if child.is_folder() => Ok(Some(child.uid)),
            Some(child) => Err(ProtonError::invalid_operation(format!(
                "Cannot create folder path: {name} exists as a file ({})",
                child.uid
            ))),
            None => Ok(None),
        }
    }

    /// The total size and number of a folder's descendants, computed by the
    /// server, so the caller does not walk the tree.
    ///
    /// Mirrors TS `ProtonDriveClient.getFolderSize`
    /// (`GET volumes/{vid}/folders/{lid}/calculate-descendents-size`). Trashed
    /// descendants count too, so this is the space the folder holds rather
    /// than what a listing shows. Folders count as descendants, and the size is
    /// encrypted bytes on storage, a little above the plaintext.
    pub async fn get_folder_size(&self, uid: &NodeUid) -> Result<FolderSize> {
        let mut timer = self.telemetry.start("get_folder_size");
        let path = format!(
            "volumes/{}/folders/{}/calculate-descendents-size",
            uid.volume_id, uid.link_id
        );
        let response: FolderSizeResponse = self.http.get(&path).await?;
        timer.success();
        Ok(FolderSize {
            size: response.descendents_size,
            descendants: response.descendents_count,
        })
    }

    /// Create a new (empty) folder named `name` under `parent_uid`, returning
    /// its [`NodeUid`]. The optional modification time preserves its UTC offset
    /// and fractional seconds.
    ///
    /// Mirrors C# `NodeOperations.CreateFolderAsync` / `FolderCreationRequest`:
    /// generate a node key plus the folder's own child-name hash key, encrypt
    /// and sign the name/passphrase/hash-key to the parent (the hash key to the
    /// folder's own node key), then POST the folder. Live validation pending.
    ///
    /// A taken name fails with [`ResponseCode::AlreadyExists`](proton_sdk::api::ResponseCode::AlreadyExists); pass the error
    /// to [`existing_node`](crate::existing_node) for the node that holds it.
    pub async fn create_folder(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        last_modification_time: Option<ModificationTime>,
    ) -> Result<NodeUid> {
        let mut timer = self.telemetry.start("create_folder");
        validate_node_name(name)?;
        let volume_id = parent_uid.volume_id.clone();

        // Resolve the parent folder key + hash key and the membership address.
        let parent_key = self.folder_node_key(parent_uid).await?;
        let parent_hash_key = self.parent_hash_key(parent_uid, &parent_key).await?;
        let (_address_id, email, signing_key) = self.membership_address().await?;

        // Generate the folder's node key and its own child-name hash key (the
        // hash key is encrypted to and signed by the folder's own node key).
        let node = generate_node_key()?;
        let node_hash_key = generate_node_hash_key(&node.key)?;

        let encrypted_name =
            parent_key.encrypt_and_sign(&signing_key, name.as_bytes(), true, false)?;
        let name_hash = hex::encode(hmac_sha256(&parent_hash_key, name.as_bytes()));
        let encrypted_passphrase = parent_key.encrypt(&node.passphrase)?;
        let passphrase_signature = signing_key.sign_detached(&node.passphrase)?;

        // C# always writes an `ExtendedAttributes` payload carrying the optional
        // modification time, encrypted to the folder's own node key and signed by
        // the address key (`key.EncryptAndSign(.., signingKey, compress)`).
        let extended_attributes = match last_modification_time {
            Some(_) => {
                let xattr = ExtendedAttributes {
                    common: CommonExtendedAttributes {
                        size: None,
                        modification_time: last_modification_time.map(format_modification_time),
                        block_sizes: None,
                        digests: None,
                    },
                    ..ExtendedAttributes::default()
                };
                let xattr_json = serde_json::to_vec(&xattr).map_err(|e| {
                    ProtonError::invalid_operation(format!("serialize folder xattr: {e}"))
                })?;
                Some(
                    node.key
                        .encrypt_and_sign(&signing_key, &xattr_json, false, true)?,
                )
            }
            None => None,
        };

        let request = FolderCreationRequest {
            name: encrypted_name,
            name_hash,
            parent_link_id: parent_uid.link_id.clone(),
            passphrase: encrypted_passphrase,
            passphrase_signature,
            key: node.locked_armored,
            node_hash_key,
            signature_email: Some(email),
            extended_attributes,
        };

        let path = format!("v2/volumes/{volume_id}/folders");
        let created: FolderCreationResponse = self.http.post(&path, &request).await?;

        timer.success();
        Ok(NodeUid::new(volume_id, created.folder.link_id))
    }

    /// Resolve a free name for a new child of `parent_uid`, starting from
    /// `name`.
    ///
    /// Mirrors C# `NodeOperations.GetAvailableNameAsync`: hash `name` and a
    /// stream of alternates under the parent folder's hash key and ask the
    /// server which hashes are free (`checkAvailableHashes`), a batch of
    /// `NAME_AVAILABILITY_BATCH` at a time, returning the first available
    /// candidate. `target` picks the alternate spelling: a file keeps its
    /// extension last (`name (1).ext`), a folder appends to the whole name
    /// (`name (1)`), so `v1.2` does not become `v1 (1).2`. Call before
    /// create/upload to dodge `NameHashDigest` collisions. Returns `name`
    /// unchanged when it is already free.
    pub async fn get_available_name(
        &self,
        parent_uid: &NodeUid,
        name: &str,
        target: AvailableNameTarget,
    ) -> Result<String> {
        let parent_key = self.folder_node_key(parent_uid).await?;
        let parent_hash_key = self.parent_hash_key(parent_uid, &parent_key).await?;
        let client_uid = self.http.session_id().to_string();

        // Candidate stream: the original name first, then its alternates.
        let alternates: Box<dyn Iterator<Item = String> + Send + '_> = match target {
            AvailableNameTarget::File => Box::new(alternate_file_names(name)),
            AvailableNameTarget::Folder => Box::new(alternate_folder_names(name)),
        };
        let mut candidates = std::iter::once(name.to_string()).chain(alternates);

        loop {
            // Build one batch of candidates and their hex name-hash digests.
            let mut by_digest: HashMap<String, String> = HashMap::new();
            let mut order: Vec<String> = Vec::new();
            for candidate in candidates.by_ref().take(NAME_AVAILABILITY_BATCH) {
                let digest = hex::encode(hmac_sha256(&parent_hash_key, candidate.as_bytes()));
                order.push(digest.clone());
                by_digest.insert(digest, candidate);
            }
            if order.is_empty() {
                // Unreachable in practice (the alternate stream is unbounded).
                return Err(ProtonError::invalid_operation(
                    "exhausted candidate names without finding a free one",
                ));
            }

            let request = NodeNameAvailabilityRequest {
                name_hashes: order,
                client_uid: vec![client_uid.clone()],
            };
            let path = format!(
                "v2/volumes/{}/links/{}/checkAvailableHashes",
                parent_uid.volume_id, parent_uid.link_id
            );
            let response: NodeNameAvailabilityResponse =
                self.http.post_query(&path, &request).await?;

            // Take the first hash the server reports free and map it back to its
            // name (C# returns `AvailableHashes[0]`).
            if let Some(digest) = response.available_hashes.into_iter().next() {
                return by_digest.remove(&digest).ok_or_else(|| {
                    ProtonError::invalid_operation("server returned an unknown name hash digest")
                });
            }
            // Whole batch taken — try the next batch of alternates.
        }
    }
}

/// Unbounded stream of alternate names for a taken file name: `name (1).ext`,
/// `name (2).ext`, … (C# `AlternateFileNameGenerator.GetFileNames`). The
/// extension is everything from the last `.`, matching .NET
/// `Path.GetFileNameWithoutExtension`.
fn alternate_file_names(original: &str) -> impl Iterator<Item = String> + Send + '_ {
    let (stem, ext) = match original.rfind('.') {
        Some(idx) => original.split_at(idx),
        None => (original, ""),
    };
    (1..).map(move |i| format!("{stem} ({i}){ext}"))
}

/// Unbounded stream of alternate names for a taken folder name: `name (1)`,
/// `name (2)`, … (C# `AlternateFileNameGenerator.GetFolderNames`). A folder has
/// no extension, so a dot in its name is kept where it is.
fn alternate_folder_names(original: &str) -> impl Iterator<Item = String> + Send + '_ {
    (1..).map(move |i| format!("{original} ({i})"))
}

#[cfg(test)]
mod tests {
    use super::{alternate_file_names, alternate_folder_names};

    #[test]
    fn alternate_file_names_keeps_extension() {
        let got: Vec<String> = alternate_file_names("report.txt").take(3).collect();
        assert_eq!(got, ["report (1).txt", "report (2).txt", "report (3).txt"]);
    }

    #[test]
    fn alternate_file_names_no_extension() {
        let got: Vec<String> = alternate_file_names("notes").take(2).collect();
        assert_eq!(got, ["notes (1)", "notes (2)"]);
    }

    #[test]
    fn alternate_file_names_uses_last_dot_only() {
        // .NET `Path.GetFileNameWithoutExtension` strips only the final segment.
        let first = alternate_file_names("archive.tar.gz").next().unwrap();
        assert_eq!(first, "archive.tar (1).gz");
    }

    #[test]
    fn alternate_folder_names_keep_dots_in_place() {
        let got: Vec<String> = alternate_folder_names("v1.2").take(2).collect();
        assert_eq!(got, ["v1.2 (1)", "v1.2 (2)"]);
    }
}
