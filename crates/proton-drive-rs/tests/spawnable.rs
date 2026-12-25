//! Compile-time guard: the transfer futures must survive `tokio::spawn`.
//!
//! `download_file`/`download_file_to`, `RevisionReader::read_at`, the upload
//! path and `enumerate_nodes` all internally drive a `futures::stream::buffered`
//! pipeline. If any stage of that pipeline borrows from a closure argument, the
//! resulting future picks up a higher-ranked lifetime and callers get
//! "implementation of `FnOnce` is not general enough" the moment they
//! `tokio::spawn` it. That error surfaces only *downstream* — this crate builds
//! fine either way — so it went unnoticed until a consumer broke.
//!
//! These never run; they only have to compile.

#![allow(dead_code)]

use std::sync::Arc;

use tokio::task::JoinHandle;

use proton_drive_rs::{ProtonDriveClient, ProtonDrivePublicLinkClient, RevisionReader};
use proton_sdk::ids::NodeUid;

/// `download_file` inside a spawned task.
fn download_file_is_spawnable(
    client: ProtonDriveClient,
    uid: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<Vec<u8>>> {
    tokio::spawn(async move { client.download_file(&uid).await })
}

/// `download_file_to` inside a spawned task, writing into an owned sink.
fn download_file_to_is_spawnable(
    client: ProtonDriveClient,
    uid: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<()>> {
    tokio::spawn(async move {
        let mut sink: Vec<u8> = Vec::new();
        client.download_file_to(&uid, &mut sink).await
    })
}

/// `download_revision_to` inside a spawned task, writing into an owned sink.
fn download_revision_to_is_spawnable(
    client: ProtonDriveClient,
    uid: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<()>> {
    tokio::spawn(async move {
        let mut sink: Vec<u8> = Vec::new();
        client
            .download_revision_to(&uid, "revision", &mut sink)
            .await
    })
}

/// `download_range` inside a spawned task.
fn download_range_is_spawnable(
    client: ProtonDriveClient,
    uid: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<Vec<u8>>> {
    tokio::spawn(async move { client.download_range(&uid, 0, 4096).await })
}

/// `upload_file` inside a spawned task: the whole encrypt/store pipeline, from
/// an in-memory plaintext.
fn upload_file_is_spawnable(
    client: ProtonDriveClient,
    parent: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<NodeUid>> {
    tokio::spawn(async move {
        client
            .upload_file(
                &parent,
                "spawned.bin",
                "application/octet-stream",
                &[0u8; 8],
            )
            .await
    })
}

/// `upload_file_from` inside a spawned task, streaming from an owned reader —
/// the shape the FUSE daemon's drain uses.
fn upload_file_from_is_spawnable(
    client: ProtonDriveClient,
    parent: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<NodeUid>> {
    tokio::spawn(async move {
        let plaintext: Vec<u8> = Vec::new();
        client
            .upload_file_from(
                &parent,
                "spawned.bin",
                "application/octet-stream",
                std::io::Cursor::new(plaintext),
                0,
                Vec::new(),
                None,
                false,
            )
            .await
    })
}

/// `upload_file_sealed` inside a spawned task.
fn upload_file_sealed_is_spawnable(
    client: ProtonDriveClient,
    parent: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<proton_drive_rs::SealedUpload>> {
    tokio::spawn(async move {
        client
            .upload_file_sealed(
                &parent,
                "spawned.bin",
                "application/octet-stream",
                std::io::empty(),
                0,
                Vec::new(),
                None,
                false,
            )
            .await
    })
}

/// `upload_new_revision_from` inside a spawned task.
fn upload_new_revision_from_is_spawnable(
    client: ProtonDriveClient,
    uid: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<()>> {
    tokio::spawn(async move {
        let plaintext: Vec<u8> = Vec::new();
        client
            .upload_new_revision_from(&uid, std::io::Cursor::new(plaintext), 0, Vec::new(), None)
            .await
    })
}

/// `enumerate_nodes` inside a spawned task: its per-node builds run through the
/// same `buffered` machinery.
fn enumerate_nodes_is_spawnable(
    client: ProtonDriveClient,
    uids: Vec<NodeUid>,
) -> JoinHandle<proton_sdk::error::Result<Vec<proton_drive_rs::Node>>> {
    tokio::spawn(async move { client.enumerate_nodes(&uids).await })
}

/// `open_revision` + a shared reader's `read_at` inside a spawned task — the
/// shape an on-demand mount uses to fetch several blocks concurrently.
fn reader_read_at_is_spawnable(
    client: ProtonDriveClient,
    uid: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<()>> {
    tokio::spawn(async move {
        let reader: Arc<RevisionReader> = Arc::new(client.open_revision(&uid).await?);
        let mut set = tokio::task::JoinSet::new();
        for i in 0..4u64 {
            let reader = reader.clone();
            set.spawn(async move { reader.read_at(i * 4096, 4096).await });
        }
        while let Some(joined) = set.join_next().await {
            joined.expect("task panicked")?;
        }
        Ok::<_, proton_sdk::error::ProtonError>(())
    })
}

/// The same guard on the visitor path, which is the one that actually matters
/// for a streaming player: `open_revision` over a public link, then several
/// concurrent `read_at`s off one shared reader inside spawned tasks.
///
/// The public client reaches this through a different route than the
/// authenticated one — its transport wraps a renewable session behind a trait
/// object — so `Send`ness has to be re-proven, not assumed.
fn public_link_reader_read_at_is_spawnable(
    client: ProtonDrivePublicLinkClient,
    uid: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<()>> {
    tokio::spawn(async move {
        let reader: Arc<RevisionReader> = Arc::new(client.open_revision(&uid).await?);
        let mut set = tokio::task::JoinSet::new();
        for i in 0..4u64 {
            let reader = reader.clone();
            set.spawn(async move { reader.read_at(i * 4096, 4096).await });
        }
        while let Some(joined) = set.join_next().await {
            joined.expect("task panicked")?;
        }
        Ok::<_, proton_sdk::error::ProtonError>(())
    })
}

/// `download_file_to` on the visitor path, which now drives the same `buffered`
/// block pipeline the authenticated one does.
fn public_link_download_file_to_is_spawnable(
    client: ProtonDrivePublicLinkClient,
    uid: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<()>> {
    tokio::spawn(async move {
        let mut sink: Vec<u8> = Vec::new();
        client.download_file_to(&uid, &mut sink).await
    })
}

/// `enumerate_nodes` on the visitor path: chunked and fanned out with
/// `buffered` over cloned clients.
fn public_link_enumerate_nodes_is_spawnable(
    client: ProtonDrivePublicLinkClient,
    uids: Vec<NodeUid>,
) -> JoinHandle<proton_sdk::error::Result<Vec<proton_drive_rs::Node>>> {
    tokio::spawn(async move { client.enumerate_nodes(&uids).await })
}

/// `enumerate_folder_children_light` inside a spawned task, as a crawl that
/// spreads its listings over the runtime's workers runs it.
fn enumerate_folder_children_light_is_spawnable(
    client: ProtonDrivePublicLinkClient,
    folder: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<Vec<proton_drive_rs::Node>>> {
    tokio::spawn(async move { client.enumerate_folder_children_light(&folder).await })
}

/// The poll loop converts invitations on its own, so both run in a task.
fn event_manager_is_spawnable(manager: proton_drive_rs::EventManager) -> JoinHandle<()> {
    tokio::spawn(async move {
        manager.run().await;
    })
}

fn convert_external_invitations_is_spawnable(
    client: ProtonDriveClient,
    uid: NodeUid,
) -> JoinHandle<proton_sdk::error::Result<proton_drive_rs::ConvertedInvitations>> {
    tokio::spawn(async move { client.convert_external_invitations(&uid).await })
}

fn enumerate_account_events_is_spawnable(
    client: ProtonDriveClient,
) -> JoinHandle<proton_sdk::error::Result<Vec<proton_drive_rs::DriveEvent>>> {
    tokio::spawn(async move { client.enumerate_account_events(None).await })
}

/// `enumerate_thumbnails_with` inside a spawned task, sending each on.
fn enumerate_thumbnails_with_is_spawnable(
    client: ProtonDriveClient,
    uids: Vec<NodeUid>,
    found: std::sync::mpsc::Sender<proton_drive_rs::FileThumbnail>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        client
            .enumerate_thumbnails_with(&uids, proton_drive_rs::ThumbnailType::Thumbnail, |t| {
                let _ = found.send(t);
            })
            .await
    })
}
