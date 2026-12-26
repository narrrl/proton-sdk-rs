//! Live integration: what another account shares with this one.
//!
//! Skipped by default. The second account shares, the first one reads:
//!   RUST_MIN_STACK=33554432 PROTON_SECOND_ACCOUNT=/path/to/second.env cargo test \
//!     -p proton-drive-rs --test live_two_accounts -- --ignored --nocapture --test-threads=1
//!
//! Without optimization the futures outgrow the default stack, hence its size.
//! The tests delete what they make. The second account keeps an empty photos
//! volume if it had none.

mod common;

use proton_drive_rs::{MemberRole, PhotoTag, PhotoTagsUpdate, PhotoUploadMetadata};
use proton_drive_rs::{PhotosTimelineItem, ProtonDriveClient, ProtonPhotosClient};
use proton_sdk::api::ResponseCode;
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::NodeUid;

async fn upload(
    photos: &ProtonPhotosClient,
    name: &str,
    main: Option<&NodeUid>,
) -> Result<NodeUid> {
    let metadata = PhotoUploadMetadata {
        capture_time: Some(1_700_000_000),
        main_photo_uid: main.cloned(),
        ..Default::default()
    };
    photos
        .upload_photo(name, "image/jpeg", name.as_bytes(), metadata)
        .await
}

async fn favorite(photos: &ProtonPhotosClient, uid: &NodeUid) -> Result<()> {
    let update = PhotoTagsUpdate {
        node_uid: uid.clone(),
        tags_to_add: vec![PhotoTag::Favorite],
        tags_to_remove: Vec::new(),
    };
    photos.update_photos(&[update]).await?.remove(0).1
}

fn check(what: &str, holds: bool) -> Result<()> {
    eprintln!("[check] {what}: {holds}");
    if holds {
        Ok(())
    } else {
        Err(ProtonError::invalid_operation(what.to_owned()))
    }
}

/// The photos called `name` in the timeline of `photos`, whole and readable.
async fn in_timeline(photos: &ProtonPhotosClient, name: &str) -> Result<Vec<PhotosTimelineItem>> {
    let root = photos.get_photos_root().await?.expect("photos root").uid;
    let found = photos.find_duplicates(name, name.as_bytes()).await?;
    let mut items = photos.enumerate_timeline().await?;
    items.retain(|item| found.contains(&item.uid));
    for item in &items {
        let node = photos.get_node(&item.uid).await?.expect("photo exists");
        check("the name can be read", node.name == name)?;
        check(
            "the photo is in the root",
            node.parent_uid == Some(root.clone()),
        )?;
        let content = photos.download_photo(&item.uid).await?;
        check("the content can be read", content == name.as_bytes())?;
        eprintln!("[check] signatures: {:?}", node.verification);
        let photo = node.photo.expect("a photo");
        eprintln!(
            "[check] tags {:?}, related {:?}",
            photo.tags, photo.related_photo_uids
        );
        check(
            "the photo is a favorite",
            photo.tags.contains(&PhotoTag::Favorite),
        )?;
        for related in &photo.related_photo_uids {
            let related = photos
                .get_node(related)
                .await?
                .expect("related photo exists");
            eprintln!("[check] related {}", related.name);
        }
    }
    Ok(items)
}

async fn delete(photos: &ProtonPhotosClient, uids: &[NodeUid]) {
    if uids.is_empty() {
        return;
    }
    let drive = photos.drive_client();
    match drive.trash_nodes(uids).await {
        Ok(outcomes) => common::log_outcomes("trash", &outcomes),
        Err(e) => eprintln!("[cleanup] trash failed: {e}"),
    }
    match drive.delete_nodes(uids).await {
        Ok(outcomes) => common::log_outcomes("delete", &outcomes),
        Err(e) => eprintln!("[cleanup] delete failed: {e}"),
    }
}

async fn delete_album(photos: &ProtonPhotosClient, album: &NodeUid) {
    if let Err(e) = photos.delete_album(album, true).await {
        eprintln!("[cleanup] deleting the album failed: {e}");
    }
}

async fn email(client: &ProtonDriveClient) -> String {
    let address = client.account().default_address().await;
    address.expect("our address").email
}

#[tokio::test]
#[ignore = "live: needs two test accounts"]
async fn a_shared_folder_opens() {
    let Some(theirs) = common::second_live_client().await else {
        return;
    };
    let Some(ours) = common::live_client().await else {
        return;
    };
    let (theirs, ours) = (&theirs.client, &ours.client);
    let invitee = [(email(ours).await, MemberRole::Viewer)];
    let root = theirs.get_my_files_folder().await.expect("their root").uid;
    let name = format!("shared-{}", common::unique_suffix());
    let folder = theirs.create_folder(&root, &name, None).await;
    let folder = folder.expect("create the folder");

    let outcome: Result<()> = async {
        let inner = theirs.create_folder(&folder, "inner", None).await?;
        let file = theirs
            .upload_file(&inner, "file", "text/plain", b"content")
            .await?;
        let invited = theirs.invite_users(&folder, &invitee, None).await?;
        check("one invitation is out", invited == (1, 0))?;
        let invitations = ours.list_incoming_invitations_for(&folder).await?;
        check("the invitation arrives", invitations.len() == 1)?;
        ours.accept_invitation(&invitations[0].invitation_id)
            .await?;

        let node = ours.get_node(&folder).await?.expect("the shared folder");
        check("the folder's name can be read", node.name == name)?;
        let children = ours.enumerate_folder_children_node_uids(&folder).await?;
        check("the folder can be listed", children == [inner])?;
        let content = ours.download_file(&file).await?;
        check("a file in it can be read", content == b"content")
    }
    .await;

    if let Err(e) = theirs.unshare_node(&folder).await {
        eprintln!("[cleanup] unsharing failed: {e}");
    }
    let theirs = ProtonPhotosClient::from_drive_client(theirs.clone());
    delete(&theirs, &[folder]).await;
    outcome.expect("shared folder");
}

#[tokio::test]
#[ignore = "live: needs two test accounts"]
async fn shared_and_album_only_photos_become_favorites() {
    let Some(theirs) = common::second_live_client().await else {
        return;
    };
    let Some(ours) = common::live_client().await else {
        return;
    };
    let theirs = ProtonPhotosClient::from_drive_client(theirs.client.clone());
    let ours = ProtonPhotosClient::from_drive_client(ours.client.clone());
    let our_email = email(ours.drive_client()).await;
    ours.get_or_create_photos_root().await.expect("our photos");
    theirs
        .get_or_create_photos_root()
        .await
        .expect("their photos");

    let suffix = common::unique_suffix();
    let names = ["main", "live", "album-only", "single"]
        .map(|name| format!("favorites-{name}-{suffix}.jpg"));
    let [main_name, live_name, album_only_name, single_name] = &names;
    let mut their_photos = Vec::new();
    let mut their_album = None;
    let mut their_single = None;
    let mut our_album = None;

    let outcome: Result<()> = async {
        let main = upload(&theirs, main_name, None).await?;
        their_photos.push(main.clone());
        their_photos.push(upload(&theirs, live_name, Some(&main)).await?);
        let album_only = upload(&theirs, album_only_name, None).await?;
        their_photos.push(album_only.clone());
        let album = theirs.create_album(&format!("favorites-{suffix}")).await?;
        their_album = Some(album.clone());
        let shared = [main.clone(), album_only.clone()];
        for (_, added) in theirs.add_photos_to_album(&album, &shared).await? {
            added?;
        }

        let invitee = [(our_email, MemberRole::Viewer)];
        // The album, and a photo by itself.
        let single = upload(&theirs, single_name, None).await?;
        their_photos.push(single.clone());
        their_single = Some(single.clone());
        for uid in [&album, &single] {
            let invited = theirs.drive_client().invite_users(uid, &invitee, None);
            check("one invitation is out", invited.await? == (1, 0))?;
            let invitations = ours.list_incoming_invitations_for(uid).await?;
            check("the invitation arrives", invitations.len() == 1)?;
            ours.accept_invitation(&invitations[0].invitation_id)
                .await?;
        }

        // On their volume.
        favorite(&ours, &main).await?;
        check(
            "one favorite in our timeline",
            in_timeline(&ours, main_name).await?.len() == 1,
        )?;

        // Shared by itself, it opens, but Proton takes no favorite of it.
        let node = ours.get_node(&single).await?.expect("the single photo");
        check(
            "the single photo's name can be read",
            node.name == *single_name,
        )?;
        let content = ours.download_photo(&single).await?;
        check(
            "the single photo can be read",
            content == single_name.as_bytes(),
        )?;
        let refused = matches!(
            favorite(&ours, &single).await,
            Err(ProtonError::Api(e)) if e.code == ResponseCode::InvalidRequirements
        );
        check("a favorite of the single photo is refused", refused)?;

        // On our volume, but only in an album.
        let album = ours.create_album(&format!("favorites-{suffix}")).await?;
        our_album = Some(album.clone());
        let copied = ours.add_photos_to_album(&album, std::slice::from_ref(&album_only));
        copied.await?.remove(0).1?;
        let copy = ours.enumerate_album(&album).await?.remove(0).uid;
        let node = ours.get_node(&copy).await?.expect("the copy exists");
        check(
            "the copy is only in the album",
            node.parent_uid == Some(album),
        )?;
        favorite(&ours, &copy).await?;
        check(
            "one favorite in our timeline",
            in_timeline(&ours, album_only_name).await?.len() == 1,
        )
    }
    .await;

    // Whatever happened, by the names only this run used.
    if let Some(album) = &our_album {
        delete_album(&ours, album).await;
    }
    for name in &names {
        match ours.find_duplicates(name, name.as_bytes()).await {
            Ok(uids) => delete(&ours, &uids).await,
            Err(e) => eprintln!("[cleanup] looking for {name} failed: {e}"),
        }
    }
    if let Some(single) = &their_single
        && let Err(e) = theirs.drive_client().unshare_node(single).await
    {
        eprintln!("[cleanup] unsharing failed: {e}");
    }
    if let Some(album) = &their_album {
        if let Err(e) = theirs.drive_client().unshare_node(album).await {
            eprintln!("[cleanup] unsharing failed: {e}");
        }
        delete_album(&theirs, album).await;
    }
    delete(&theirs, &their_photos).await;
    outcome.expect("favorites");
}
