//! Favorites: what the server is sent, and that the photo it then has in the
//! timeline can be read there.

mod server;

use proton_drive_rs::{PhotoTag, PhotoTagsUpdate, PhotoUploadMetadata, ProtonPhotosClient};
use proton_sdk::crypto::PrivateKey;
use proton_sdk::ids::{LinkId, NodeUid, VolumeId};
use server::{Server, client, run, server};

const LINKS: &str = "POST drive/photos/volumes/photos/links";

fn favorite(uid: &NodeUid) -> PhotoTagsUpdate {
    PhotoTagsUpdate {
        node_uid: uid.clone(),
        tags_to_add: vec![PhotoTag::Favorite],
        tags_to_remove: Vec::new(),
    }
}

async fn upload(photos: &ProtonPhotosClient, name: &str, main: Option<&NodeUid>) -> NodeUid {
    let metadata = PhotoUploadMetadata {
        main_photo_uid: main.cloned(),
        ..Default::default()
    };
    photos
        .upload_photo(name, "image/jpeg", name.as_bytes(), metadata)
        .await
        .unwrap()
}

/// Share an album with `uid` and its related photos: the photo as it is on
/// somebody else's volume.
async fn share(
    server: &Server,
    account: &PrivateKey,
    photos: &ProtonPhotosClient,
    uid: &NodeUid,
    related: &[NodeUid],
) -> NodeUid {
    let album = photos.create_album("shared").await.unwrap();
    let added = photos.add_photos_to_album(&album, std::slice::from_ref(uid));
    added.await.unwrap().remove(0).1.unwrap();
    for uid in related.iter().chain([uid]) {
        server.share_in_album(account, &uid.link_id.to_string());
    }
    NodeUid::new(VolumeId::new("theirs"), uid.link_id.clone())
}

/// `photos` finds the photo `link` in the timeline root, whole.
async fn assert_in_timeline(photos: &ProtonPhotosClient, link: &str, name: &str) {
    let root = photos.get_photos_root().await.unwrap().unwrap().uid;
    let uid = NodeUid::new(root.volume_id.clone(), LinkId::new(link));
    let node = photos.get_node(&uid).await.unwrap().unwrap();
    assert_eq!(node.name, name);
    assert_eq!(node.parent_uid, Some(root));
    let content = photos.download_photo(&uid).await.unwrap();
    assert_eq!(content, name.as_bytes());
}

async fn favorite_all(photos: &ProtonPhotosClient, uids: &[NodeUid]) {
    let updates: Vec<_> = uids.iter().map(favorite).collect();
    let outcomes = photos.update_photos(&updates).await.unwrap();
    assert_eq!(outcomes.len(), uids.len());
    for ((uid, outcome), expected) in outcomes.into_iter().zip(uids) {
        assert_eq!(uid, *expected);
        outcome.unwrap();
    }
}

async fn photos_server() -> (Server, ProtonPhotosClient, ProtonPhotosClient) {
    let (server, _, writer, reader) = photos_server_with_key().await;
    (server, writer, reader)
}

async fn photos_server_with_key() -> (Server, PrivateKey, ProtonPhotosClient, ProtonPhotosClient) {
    let (server, key) = server().await;
    let writer = ProtonPhotosClient::from_drive_client(client(&server, &key));
    let reader = ProtonPhotosClient::from_drive_client(client(&server, &key));
    writer.get_or_create_photos_root().await.unwrap();
    (server, key.key, writer, reader)
}

#[test]
fn timeline_photos_are_favorited_without_a_body_and_looked_up_together() {
    run(async {
        let (server, writer, reader) = photos_server().await;
        let mut uids = Vec::new();
        for n in 0..5 {
            uids.push(upload(&writer, &format!("{n}.jpg"), None).await);
        }
        reader.get_photos_root().await.unwrap();
        server.take_requests();
        favorite_all(&reader, &uids).await;
        let brought = server.take_brought();
        assert_eq!(brought.len(), 5);
        for favorite in &brought {
            assert_eq!(favorite.sent, serde_json::json!({}));
        }
        // The root's hash key, and all photos at once.
        let requests = server.take_requests();
        assert!(requests[LINKS] <= 2, "{requests:?}");
    });
}

#[test]
fn a_shared_photo_is_sent_along_with_its_related_photos() {
    run(async {
        let (server, key, writer, reader) = photos_server_with_key().await;
        let main = upload(&writer, "main.jpg", None).await;
        let live = upload(&writer, "live.mov", Some(&main)).await;
        let main = share(&server, &key, &writer, &main, &[live]).await;

        favorite_all(&reader, &[main]).await;
        let brought = server.take_brought();
        let data = &brought[0].sent["PhotoData"];
        // The photo is signed, so the server would reject a second signature.
        for photo in [data, &data["RelatedPhotos"][0]] {
            assert!(photo["Hash"].is_string() && photo["ContentHash"].is_string());
            assert!(photo.get("NodePassphraseSignature").is_none());
            assert!(photo.get("SignatureEmail").is_none());
        }
        assert_in_timeline(&reader, brought[0].link.as_ref().unwrap(), "main.jpg").await;
        assert_in_timeline(&reader, &brought[0].related[0], "live.mov").await;
    });
}

/// The server hides the parent, and lists an album that we cannot open first.
#[test]
fn a_photo_in_a_shared_album_opens() {
    run(async {
        let (server, key, writer, reader) = photos_server_with_key().await;
        let photo = upload(&writer, "shared.jpg", None).await;
        let photo = share(&server, &key, &writer, &photo, &[]).await;

        let node = reader.get_node(&photo).await.unwrap().unwrap();
        assert_eq!(node.name, "shared.jpg");
        let nodes = reader.enumerate_nodes(std::slice::from_ref(&photo));
        assert_eq!(nodes.await.unwrap()[0].name, "shared.jpg");
        let content = reader.download_photo(&photo).await.unwrap();
        assert_eq!(content, b"shared.jpg");
    });
}

#[test]
fn a_photo_of_ours_that_is_only_in_an_album_is_sent_along() {
    run(async {
        let (server, writer, reader) = photos_server().await;
        let photo = upload(&writer, "album.jpg", None).await;
        let in_timeline = upload(&writer, "timeline.jpg", None).await;
        let album = writer.create_album("album").await.unwrap();
        let added = writer.add_photos_to_album(&album, std::slice::from_ref(&photo));
        added.await.unwrap().remove(0).1.unwrap();
        server.leave_only_in_album(&photo.link_id.to_string());

        favorite_all(&reader, &[photo, in_timeline]).await;
        let brought = server.take_brought();
        assert_in_timeline(&reader, brought[0].link.as_ref().unwrap(), "album.jpg").await;
        assert_eq!(brought[1].sent, serde_json::json!({}));
    });
}

#[test]
fn an_anonymous_photo_is_signed_when_favorited_or_copied() {
    run(async {
        let (server, key, writer, reader) = photos_server_with_key().await;
        let photo = upload(&writer, "anonymous.jpg", None).await;
        server.make_anonymous(&photo.link_id.to_string());
        let photo = share(&server, &key, &writer, &photo, &[]).await;
        // Another client puts a shared photo into an album of ours.
        let album = writer.create_album("album").await.unwrap();

        favorite_all(&reader, std::slice::from_ref(&photo)).await;
        let added = reader.add_photos_to_album(&album, std::slice::from_ref(&photo));
        added.await.unwrap().remove(0).1.unwrap();

        let brought = server.take_brought();
        assert_eq!(brought.len(), 2);
        for sent in [&brought[0].sent["PhotoData"], &brought[1].sent] {
            assert!(sent["NodePassphraseSignature"].is_string());
            assert_eq!(sent["SignatureEmail"], "bench@example.com");
        }
        assert_in_timeline(&reader, brought[0].link.as_ref().unwrap(), "anonymous.jpg").await;
    });
}

#[test]
fn a_photo_that_cannot_be_favorited_does_not_stop_the_others() {
    run(async {
        let (server, writer, _) = photos_server().await;
        let photo = upload(&writer, "there.jpg", None).await;
        let gone = NodeUid::new(photo.volume_id.clone(), LinkId::new("gone"));

        let updates = [favorite(&gone), favorite(&photo)];
        let outcomes = writer.update_photos(&updates).await.unwrap();
        assert!(outcomes[0].1.is_err());
        assert!(outcomes[1].1.is_ok());
        assert_eq!(server.take_brought().len(), 1);
    });
}
