//! Live integration: album writes on the photos volume against a real Proton
//! account.
//!
//! Skipped by default, and skipped at run time when the account has no photos
//! volume. Run against the test account with:
//!   cargo test -p proton-drive-rs --test live_albums -- --ignored --nocapture
//!
//! The test deletes the album and the photo it uploads.

mod common;

use proton_drive_rs::{PhotoUploadMetadata, ProtonPhotosClient};

#[tokio::test]
#[ignore = "live: needs test-account credentials"]
async fn photo_capture_and_modification_times_are_independent() {
    use proton_drive_rs::{ModificationTime, NodeKind};

    let Some(live) = common::live_client().await else {
        return;
    };
    let photos = ProtonPhotosClient::from_drive_client(live.client.clone());
    if photos.get_photos_root().await.unwrap().is_none() {
        return;
    }
    let modified: ModificationTime = "2026-11-05T09:55:00.1234567+08:00".parse().unwrap();
    for last_modification_time in [None, Some(modified)] {
        let suffix = common::unique_suffix();
        let content = format!("timestamp test {suffix}");
        let photo = photos
            .upload_photo(
                &format!("timestamps-{suffix}.jpg"),
                "image/jpeg",
                content.as_bytes(),
                PhotoUploadMetadata {
                    capture_time: Some(1_700_000_000),
                    last_modification_time,
                    ..Default::default()
                },
            )
            .await
            .expect("upload photo");
        let node = photos.get_node(&photo).await;
        // Clean up before asserting so a timestamp mismatch leaves no photo.
        let drive = photos.drive_client();
        let uids = [photo];
        common::log_outcomes("trash", &drive.trash_nodes(&uids).await.unwrap());
        common::log_outcomes("delete", &drive.delete_nodes(&uids).await.unwrap());

        let node = node.expect("read photo").expect("photo exists");
        assert_eq!(node.photo.unwrap().capture_time, 1_700_000_000);
        let NodeKind::File {
            claimed_modification_time,
            ..
        } = node.kind
        else {
            panic!("photo is a file");
        };
        let actual =
            claimed_modification_time.map(|time| time.parse::<ModificationTime>().unwrap());
        assert_eq!(actual, last_modification_time);
        if let Some(actual) = actual {
            assert_eq!(actual.offset(), modified.offset());
        }
    }
}

/// add → add again → cover → remove → add → delete keeping photos, on a photo
/// that is also in the timeline.
#[tokio::test]
#[ignore = "live: needs test-account credentials"]
async fn album_add_cover_remove_and_delete_keeping_photos() {
    let Some(live) = common::live_client().await else {
        return;
    };
    let photos = ProtonPhotosClient::from_drive_client(live.client.clone());
    if photos
        .get_photos_root()
        .await
        .expect("photos root")
        .is_none()
    {
        eprintln!("[albums] the account has no photos volume; skipping");
        return;
    }

    let suffix = common::unique_suffix();
    let photo = photos
        .upload_photo(
            &format!("album-ops-{suffix}.jpg"),
            "image/jpeg",
            b"\xff\xd8\xff\xe0 not really a jpeg",
            PhotoUploadMetadata {
                capture_time: Some(1_700_000_000),
                ..Default::default()
            },
        )
        .await
        .expect("upload photo");
    let album = photos
        .create_album(&format!("album-ops-{suffix}"))
        .await
        .expect("create album");

    let added = photos
        .add_photos_to_album(&album, std::slice::from_ref(&photo))
        .await
        .expect("add to album");
    assert_eq!(added.len(), 1);
    assert!(added[0].1.is_ok(), "the photo is added: {:?}", added[0].1);

    let again = photos
        .add_photos_to_album(&album, std::slice::from_ref(&photo))
        .await
        .expect("add to album again");
    eprintln!("[albums] adding twice: {:?}", again[0].1);
    assert!(
        again[0].1.is_err(),
        "a photo already in the album fails its outcome"
    );

    photos
        .set_album_cover(&album, &photo)
        .await
        .expect("set album cover");
    let items = photos.enumerate_album(&album).await.expect("list album");
    assert!(
        items.iter().any(|item| item.uid == photo),
        "the album lists the photo"
    );

    let removed = photos
        .remove_photos_from_album(&album, std::slice::from_ref(&photo))
        .await
        .expect("remove from album");
    assert!(
        removed[0].1.is_ok(),
        "the photo is removed: {:?}",
        removed[0].1
    );

    photos
        .add_photos_to_album(&album, std::slice::from_ref(&photo))
        .await
        .expect("add to album once more");
    photos
        .delete_album_saving_photos(&album)
        .await
        .expect("delete the album, keeping its photos");
    assert!(
        photos.get_node(&photo).await.expect("read photo").is_some(),
        "the photo outlives the album"
    );

    let drive = photos.drive_client();
    let uids = [photo];
    match drive.trash_nodes(&uids).await {
        Ok(outcomes) => common::log_outcomes("trash", &outcomes),
        Err(e) => eprintln!("[cleanup] trash failed: {e}"),
    }
    match drive.delete_nodes(&uids).await {
        Ok(outcomes) => common::log_outcomes("delete", &outcomes),
        Err(e) => eprintln!("[cleanup] delete failed: {e}"),
    }
}

/// The timeline names a photo's revision and tags, and the batched duplicate
/// lookup tells an active photo, a different content and a trashed photo
/// apart.
#[tokio::test]
#[ignore = "live: needs test-account credentials"]
async fn timeline_revisions_tags_and_duplicate_matches() {
    use proton_drive_rs::{
        NodeKind, PhotoDuplicateMatch, PhotoDuplicateMatchType, PhotoDuplicateQuery, PhotoTag,
    };
    use sha1::{Digest, Sha1};

    let Some(live) = common::live_client().await else {
        return;
    };
    let photos = ProtonPhotosClient::from_drive_client(live.client.clone());
    if photos.get_photos_root().await.unwrap().is_none() {
        return;
    }
    let suffix = common::unique_suffix();
    let name = format!("duplicates-{suffix}.jpg");
    let content = format!("duplicate test {suffix}");
    let photo = photos
        .upload_photo(
            &name,
            "image/jpeg",
            content.as_bytes(),
            PhotoUploadMetadata {
                capture_time: Some(1_700_000_000),
                tags: vec![PhotoTag::Favorite],
                ..Default::default()
            },
        )
        .await
        .expect("upload photo");
    let drive = photos.drive_client();

    let outcome = async {
        let timeline = photos.enumerate_timeline().await.expect("timeline");
        let item = timeline
            .iter()
            .find(|item| item.uid == photo)
            .expect("timeline lists the photo")
            .clone();
        let node = photos.get_node(&photo).await.unwrap().unwrap();
        let NodeKind::File {
            active_revision_id, ..
        } = node.kind
        else {
            panic!("photo is a file");
        };
        eprintln!(
            "[timeline] revision {:?} tags {:?}",
            item.active_revision_id, item.tags
        );
        assert_eq!(item.active_revision_id, active_revision_id);
        if let Some(tags) = &item.tags {
            assert!(tags.contains(&PhotoTag::Favorite), "{tags:?}");
        }

        let sha1 = hex::encode(Sha1::digest(content.as_bytes()));
        let queries = [
            PhotoDuplicateQuery {
                query_id: "same".into(),
                name: name.clone(),
            },
            PhotoDuplicateQuery {
                query_id: "other-content".into(),
                name: name.clone(),
            },
            PhotoDuplicateQuery {
                query_id: "other-name".into(),
                name: format!("nothing-{suffix}.jpg"),
            },
        ];
        let mut hashed = Vec::new();
        let both = [
            PhotoDuplicateMatchType::Timeline,
            PhotoDuplicateMatchType::Removed,
        ];
        let results = photos
            .find_duplicate_matches(&queries, &both, |id| {
                hashed.push(id.to_string());
                let sha1 = if id == "same" {
                    sha1.clone()
                } else {
                    hex::encode(Sha1::digest(b"something else"))
                };
                async move { Ok(sha1) }
            })
            .await
            .expect("duplicate lookup");
        let matches = |i: usize| results[i].matches.as_ref().unwrap().clone();
        assert_eq!(
            matches(0),
            vec![PhotoDuplicateMatch::Timeline {
                uid: photo.clone(),
                is_unfinished_upload: false,
                client_uid: None,
            }]
        );
        assert!(matches(1).is_empty());
        assert!(matches(2).is_empty());
        assert!(
            !hashed.contains(&"other-name".to_string()),
            "a name nobody holds is never hashed: {hashed:?}"
        );

        common::log_outcomes(
            "trash",
            &drive
                .trash_nodes(std::slice::from_ref(&photo))
                .await
                .unwrap(),
        );
        let sha1_of = |_: &str| {
            let sha1 = sha1.clone();
            async move { Ok(sha1) }
        };
        let timeline_only = photos
            .find_duplicate_matches(&queries[..1], &[PhotoDuplicateMatchType::Timeline], sha1_of)
            .await
            .expect("duplicate lookup after trash");
        assert!(timeline_only[0].matches.as_ref().unwrap().is_empty());
        let removed = photos
            .find_duplicate_matches(&queries[..1], &[PhotoDuplicateMatchType::Removed], sha1_of)
            .await
            .expect("duplicate lookup after trash");
        assert_eq!(
            removed[0].matches.as_ref().unwrap(),
            &vec![PhotoDuplicateMatch::Removed {
                uid: Some(photo.clone())
            }]
        );
    }
    .await;

    let uids = [photo];
    common::log_outcomes("trash", &drive.trash_nodes(&uids).await.unwrap());
    common::log_outcomes("delete", &drive.delete_nodes(&uids).await.unwrap());
    outcome
}
