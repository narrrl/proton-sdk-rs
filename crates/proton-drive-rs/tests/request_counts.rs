//! How many requests the common operations take.
//!
//! The counts do not depend on the machine, so a change that makes one operation
//! ask per file or per folder again fails here and not on somebody's slow line.

mod server;

use std::collections::BTreeMap;
use std::time::Duration;

use proton_drive_rs::{ProtonDriveClient, ThumbnailType};
use proton_sdk::account::KeyPassphrases;
use proton_sdk::config::ProtonClientConfiguration;
use proton_sdk::crypto::{GeneratedNodeKey, generate_node_key};
use proton_sdk::ids::{LinkId, NodeUid, SessionId, UserId};
use proton_sdk::session::{PasswordMode, ProtonApiSession, ResumeParameters};
use server::{Network, Server};

const LINKS: &str = "POST drive/v2/volumes/volume/links";
const REVISION: &str = "GET drive/v2/volumes/volume/files/revisions";
const AUTHOR_KEYS: &str = "GET core/v4/keys/all";
const MIME: &str = "text/plain";

/// Without optimization the SDK's futures outgrow the stack of a test thread.
fn run(test: impl Future<Output = ()> + Send + 'static) {
    let work = move || {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        runtime.enable_all().build().unwrap().block_on(test);
    };
    let thread = std::thread::Builder::new().stack_size(16 << 20);
    if let Err(panic) = thread.spawn(work).unwrap().join() {
        std::panic::resume_unwind(panic);
    }
}

async fn server() -> (Server, GeneratedNodeKey) {
    let key = generate_node_key().unwrap();
    let instant = Network {
        round_trip: Duration::ZERO,
        speed: None,
        slow: None,
    };
    (Server::start(&key, instant).await, key)
}

/// A client with nothing cached, as after a start.
fn client(server: &Server, key: &GeneratedNodeKey) -> ProtonDriveClient {
    let session = ProtonApiSession::resume(
        ProtonClientConfiguration::new("test@1.0").with_base_url(&server.base),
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
    let mut passphrases = KeyPassphrases::new();
    passphrases.insert("key", key.passphrase.clone());
    ProtonDriveClient::with_key_passphrases(&session, passphrases)
}

fn count(requests: &BTreeMap<String, usize>, kind: &str) -> usize {
    requests.get(kind).copied().unwrap_or(0)
}

#[test]
fn files_from_many_folders_cost_requests_by_depth_and_not_by_folder() {
    run(async {
        let (server, key) = server().await;
        let writer = client(&server, &key);
        let root = writer.get_my_files_folder().await.unwrap().uid;
        let mut files = Vec::new();
        for n in 0..12 {
            let outer = writer.create_folder(&root, &format!("{n}"), None).await;
            let inner = writer.create_folder(&outer.unwrap(), "inner", None).await;
            let inner = inner.unwrap();
            files.push(
                writer
                    .upload_file(&inner, "file", MIME, b"x")
                    .await
                    .unwrap(),
            );
            // The parent of one file is an ancestor of another.
            if n == 0 {
                let deep = writer.create_folder(&inner, "deep", None).await.unwrap();
                files.push(writer.upload_file(&deep, "file", MIME, b"x").await.unwrap());
            }
        }

        let reader = client(&server, &key);
        server.take_requests();
        let nodes = reader.enumerate_nodes(&files).await.unwrap();
        assert_eq!(nodes.len(), files.len());
        let requests = server.take_requests();
        // The files, then their folders, the folders of those, and the root.
        assert!(count(&requests, LINKS) <= 4, "{requests:?}");
        assert_eq!(count(&requests, AUTHOR_KEYS), 1, "{requests:?}");
    });
}

#[test]
fn a_folder_is_listed_with_one_request_for_all_its_files() {
    run(async {
        let (server, key) = server().await;
        let writer = client(&server, &key);
        let root = writer.get_my_files_folder().await.unwrap().uid;
        let folder = writer.create_folder(&root, "folder", None).await.unwrap();
        for n in 0..20 {
            let name = format!("file {n}");
            writer
                .upload_file(&folder, &name, MIME, b"x")
                .await
                .unwrap();
        }

        let reader = client(&server, &key);
        server.take_requests();
        let children = reader.enumerate_folder_children_node_uids(&folder).await;
        let nodes = reader.enumerate_nodes(&children.unwrap()).await.unwrap();
        assert_eq!(nodes.len(), 20);
        let requests = server.take_requests();
        assert!(count(&requests, LINKS) <= 3, "{requests:?}");
        assert_eq!(count(&requests, AUTHOR_KEYS), 1, "{requests:?}");
    });
}

#[test]
fn a_file_opened_once_is_read_without_asking_the_api_again() {
    run(async {
        let (server, key) = server().await;
        let writer = client(&server, &key);
        let root = writer.get_my_files_folder().await.unwrap().uid;
        let content: Vec<u8> = (0..5 << 20).map(|n| (n % 251) as u8).collect();
        let file = writer.upload_file(&root, "file", MIME, &content).await;
        let file = file.unwrap();

        let reader = client(&server, &key);
        server.take_requests();
        let open = reader.open_revision(&file).await.unwrap();
        assert_eq!(count(&server.take_requests(), REVISION), 1);
        let middle = open.read_at(4_000_000, 1_000_000).await.unwrap();
        assert_eq!(middle, content[4_000_000..5_000_000]);
        let requests = server.take_requests();
        assert_eq!(requests, BTreeMap::from([("GET storage".into(), 2)]));
    });
}

#[test]
fn every_file_of_a_thumbnail_batch_is_reported_once() {
    run(every_file_is_reported_once(false));
}

#[test]
fn a_server_without_the_batch_is_asked_file_by_file() {
    run(every_file_is_reported_once(true));
}

async fn every_file_is_reported_once(older: bool) {
    let (server, key) = server().await;
    if older {
        server.make_older();
    }
    let writer = client(&server, &key);
    let root = writer.get_my_files_folder().await.unwrap().uid;
    let mut files = Vec::new();
    for n in 0..3 {
        let folder = writer.create_folder(&root, &format!("{n}"), None).await;
        let file = writer.upload_file(&folder.unwrap(), "f", MIME, b"x").await;
        files.push(file.unwrap());
    }
    files.push(NodeUid::new(root.volume_id.clone(), LinkId::new("gone")));

    server.take_requests();
    let mut reported = Vec::new();
    writer
        .enumerate_thumbnails_with(&files, ThumbnailType::Thumbnail, |thumbnail| {
            assert!(thumbnail.result.is_err());
            reported.push((thumbnail.file_uid.link_id, thumbnail.missing));
        })
        .await;
    reported.sort_by_key(|(id, _)| id.to_string());
    let mut expected: Vec<_> = files.iter().map(|uid| uid.link_id.clone()).collect();
    expected.sort_by_key(|id| id.to_string());
    let (ids, missing): (Vec<_>, Vec<_>) = reported.into_iter().unzip();
    assert_eq!(ids, expected);
    // Only the file that is not there may yet have a thumbnail.
    assert_eq!(missing.iter().filter(|missing| **missing).count(), 3);
    let requests = server.take_requests().values().sum::<usize>();
    assert_eq!(requests == 2, !older, "{requests}");
}
