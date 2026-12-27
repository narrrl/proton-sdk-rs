//! A server that hands out content its author did not sign.
//!
//! The wrong content here is always encrypted with the right key, so it
//! decrypts, and only the author's signature tells it from the right one.

mod server;

use proton_drive_rs::ProtonDriveClient;
use proton_sdk::crypto::GeneratedNodeKey;
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::NodeUid;
use server::{Server, client, run, server};

/// Two blocks.
const SIZE: usize = 5 << 20;

fn content() -> Vec<u8> {
    (0..SIZE).map(|n| (n % 251) as u8).collect()
}

async fn uploaded() -> (Server, GeneratedNodeKey, NodeUid) {
    let (server, key) = server().await;
    let writer = client(&server, &key);
    let root = writer.get_my_files_folder().await.unwrap().uid;
    let mime = "application/octet-stream";
    let file = writer.upload_file(&root, "file", mime, &content()).await;
    (server, key, file.unwrap())
}

/// Every way to read a file, with the content that came out of it. For a whole
/// download that is also what was written before it failed.
async fn read_all_ways(server: &Server, key: &GeneratedNodeKey, file: &NodeUid) -> [Read; 4] {
    let client = client(server, key);
    let revision = server.revision_of(file.link_id.as_str());
    let (mut active, mut named) = (Vec::new(), Vec::new());
    let whole = client.download_file_to(file, &mut active).await;
    let at_revision = client
        .download_revision_to(file, &revision, &mut named)
        .await;
    [
        (whole, active),
        (at_revision, named),
        split(client.download_range(file, 0, SIZE as u64).await),
        split(read_with_reader(&client, file).await),
    ]
}

type Read = (Result<()>, Vec<u8>);

async fn read_with_reader(client: &ProtonDriveClient, file: &NodeUid) -> Result<Vec<u8>> {
    let reader = client.open_revision(file).await?;
    reader.read_at(0, SIZE as u64).await
}

fn split(read: Result<Vec<u8>>) -> Read {
    match read {
        Ok(content) => (Ok(()), content),
        Err(e) => (Err(e), Vec::new()),
    }
}

async fn assert_refused(server: &Server, key: &GeneratedNodeKey, file: &NodeUid) {
    for (way, (result, written)) in read_all_ways(server, key, file).await.iter().enumerate() {
        let refused = matches!(result, Err(ProtonError::Integrity(_)));
        assert!(refused, "way {way}: {result:?}");
        assert!(written.is_empty(), "way {way} handed out unsigned content");
    }
}

#[test]
fn signed_content_is_read_in_every_way() {
    run(async {
        let (server, key, file) = uploaded().await;
        for (result, read) in read_all_ways(&server, &key, &file).await {
            result.unwrap();
            assert!(read == content());
        }
    });
}

#[test]
fn a_block_listed_with_a_digest_that_was_not_signed_is_refused() {
    run(async {
        let (server, key, file) = uploaded().await;
        server.swap_first_block(file.link_id.as_str(), false);
        assert_refused(&server, &key, &file).await;
    });
}

#[test]
fn a_block_that_does_not_match_its_signed_digest_is_refused() {
    run(async {
        let (server, key, file) = uploaded().await;
        server.swap_first_block(file.link_id.as_str(), true);
        assert_refused(&server, &key, &file).await;
    });
}

#[test]
fn content_that_nobody_signed_is_refused() {
    run(async {
        let (server, key, file) = uploaded().await;
        server.drop_content_signature(file.link_id.as_str());
        assert_refused(&server, &key, &file).await;
    });
}

/// A failed request is not an author without keys: the first can be tried
/// again, the second is final.
#[test]
fn a_failed_key_lookup_is_not_a_bad_signature() {
    run(async {
        let (server, key, file) = uploaded().await;
        let reader = client(&server, &key);
        // Twice: the lookup that others share, and the one that says why.
        server.fail_key_lookups(2, r#"{"Code":2000,"Error":"not now"}"#);
        let failed = reader.download_file(&file).await;
        assert!(matches!(failed, Err(ProtonError::Api(_))), "{failed:?}");
        assert!(reader.download_file(&file).await.unwrap() == content());

        let reader = client(&server, &key);
        server.fail_key_lookups(1, r#"{"Code":33102,"Error":"no such address"}"#);
        let refused = reader.download_file(&file).await;
        let is_integrity = matches!(refused, Err(ProtonError::Integrity(_)));
        assert!(is_integrity, "{refused:?}");
    });
}
