//! What a listing says about each file, whichever thread opened it.

mod server;

use proton_drive_rs::NodeKind;
use proton_sdk::crypto::VerificationStatus;
use server::{client, run, server};

#[test]
fn a_full_listing_keeps_each_file_with_its_own_claims() {
    run(async {
        let (server, key) = server().await;
        let writer = client(&server, &key);
        let root = writer.get_my_files_folder().await.unwrap().uid;
        let mut files = Vec::new();
        // More than are opened at once.
        for n in 0..30 {
            let content = vec![b'x'; n + 1];
            let name = format!("file {n}");
            let file = writer.upload_file(&root, &name, "text/plain", &content);
            files.push(file.await.unwrap());
        }
        // Not the order they were made in.
        files.reverse();

        let reader = client(&server, &key);
        let nodes = reader.enumerate_nodes(&files).await.unwrap();
        assert_eq!(nodes.len(), files.len());
        for (place, (node, uid)) in nodes.iter().zip(&files).enumerate() {
            let n = 29 - place;
            assert_eq!(&node.uid, uid);
            assert_eq!(node.name, format!("file {n}"));
            let NodeKind::File { claimed_size, .. } = &node.kind else {
                panic!("{} is a file", node.name);
            };
            assert_eq!(*claimed_size, Some(n as i64 + 1));
            let checked = &node.verification;
            assert_eq!(checked.content_key, Some(VerificationStatus::Ok));
            // This server does not know the keys of the author.
            let unknown = Some(VerificationStatus::NoVerifier);
            assert_eq!(checked.extended_attributes, unknown);
        }
    });
}
