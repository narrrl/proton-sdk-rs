//! A Proton server that is just enough for one account's My Files and Photos.
//!
//! It keeps what the client sends and hands it back, so all keys and content
//! are real and only the network is made up: every answer waits for a round
//! trip, and all bodies share one line of a given speed.
//!
//! It counts the requests by kind.

#![allow(dead_code)] // The benchmark that shares this file uses all of it.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use proton_drive_rs::ProtonDriveClient;
use proton_sdk::account::KeyPassphrases;
use proton_sdk::config::ProtonClientConfiguration;
use proton_sdk::crypto::{GeneratedNodeKey, PrivateKey, generate_node_key};
use proton_sdk::ids::{SessionId, UserId};
use proton_sdk::session::{PasswordMode, ProtonApiSession, ResumeParameters};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Without optimization the SDK's futures outgrow the stack of a test thread.
pub fn run(test: impl Future<Output = ()> + Send + 'static) {
    let work = move || {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        runtime.enable_all().build().unwrap().block_on(test);
    };
    let thread = std::thread::Builder::new().stack_size(16 << 20);
    if let Err(panic) = thread.spawn(work).unwrap().join() {
        std::panic::resume_unwind(panic);
    }
}

/// A server on a network that takes no time, with the key of its account.
pub async fn server() -> (Server, GeneratedNodeKey) {
    let key = generate_node_key().unwrap();
    let instant = Network {
        round_trip: Duration::ZERO,
        speed: None,
        slow: None,
    };
    (Server::start(&key, instant).await, key)
}

/// A client with nothing cached, as after a start.
pub fn client(server: &Server, key: &GeneratedNodeKey) -> ProtonDriveClient {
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

/// The made-up network.
#[derive(Clone, Copy)]
pub struct Network {
    pub round_trip: Duration,
    /// Bytes a second, all connections together. `None` is as fast as it goes.
    pub speed: Option<f64>,
    /// Every how many stored blocks one is slow, and by how much.
    pub slow: Option<(usize, Duration)>,
}

#[derive(Default)]
struct State {
    older: bool,
    /// The public key of the account, which signs all it uploads.
    author: String,
    base: String,
    share: Option<Value>,
    root: Option<Value>,
    photos_share: Option<Value>,
    /// What each photo was last added to an album with, and the album.
    album_entries: HashMap<String, (String, Value)>,
    brought: Vec<Brought>,
    /// What an invited account gets of the links on the volume `theirs`.
    shared: HashMap<String, Value>,
    /// The share that opens `shared` albums.
    membership: Option<Value>,
    links: HashMap<String, Value>,
    children: HashMap<String, Vec<String>>,
    blocks: HashMap<String, BTreeMap<i64, String>>,
    blobs: HashMap<String, Arc<Vec<u8>>>,
    /// What is handed out for a blob in place of its content.
    lies: HashMap<String, Arc<Vec<u8>>>,
    failed_lookups: Vec<&'static str>,
    seals: HashMap<String, Value>,
    next: usize,
    stored: usize,
    line_free: Option<Instant>,
    requests: BTreeMap<String, usize>,
}

/// A photo brought into the timeline: by a favorite, or by a copy.
pub struct Brought {
    pub sent: Value,
    /// The new link, unless the photo was in the timeline already.
    pub link: Option<String>,
    pub related: Vec<String>,
}

impl State {
    /// Put a copy of the link `id` under `parent`, with the name and passphrase
    /// that `data` brings for it.
    fn bring(&mut self, id: &str, parent: &str, data: &Value) -> String {
        let new = self.id("link");
        let mut node = self.links[id].clone();
        node["Link"]["LinkID"] = new.clone().into();
        rewrap(&mut node, parent, data);
        self.links.insert(new.clone(), node);
        new
    }

    fn id(&mut self, kind: &str) -> String {
        self.next += 1;
        format!("{kind}{}", self.next)
    }

    /// Take `bytes` of the shared line and return when they are through.
    fn send(&mut self, bytes: usize, speed: Option<f64>) -> Option<Instant> {
        let now = Instant::now();
        let start = self.line_free.map_or(now, |free| free.max(now));
        let end = start + Duration::from_secs_f64(bytes as f64 / speed?);
        self.line_free = Some(end);
        Some(end)
    }
}

pub struct Server {
    pub base: String,
    state: Arc<Mutex<State>>,
    network: Arc<Mutex<Network>>,
}

impl Server {
    pub async fn start(key: &GeneratedNodeKey, network: Network) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State {
            base: base.clone(),
            author: public_key(&key.locked_armored),
            ..State::default()
        }));
        let network = Arc::new(Mutex::new(network));
        let key = Arc::new(key.locked_armored.clone());
        let (serving, over) = (state.clone(), network.clone());
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let _ = socket.set_nodelay(true);
                tokio::spawn(serve(socket, serving.clone(), over.clone(), key.clone()));
            }
        });
        Self {
            base,
            state,
            network,
        }
    }

    /// Forget the routes that a self-hosted server may not have.
    pub fn make_older(&self) {
        self.state.lock().unwrap().older = true;
    }

    /// Share the album that `link` was added to last, as an invited account sees
    /// it on the volume `theirs`: neither has a parent, the photo names its
    /// albums, and only the album names the share that opens it.
    pub fn share_in_album(&self, account: &PrivateKey, link: &str) {
        let mut state = self.state.lock().unwrap();
        let (album, entry) = state.album_entries[link].clone();
        let mut photo = state.links[link].clone();
        rewrap(&mut photo, &album, &entry);
        photo["Link"]["ParentLinkID"] = Value::Null;
        photo["Photo"]["Albums"] = json!([
            { "AlbumLinkID": "not-ours", "AddedTime": 1 },
            { "AlbumLinkID": album, "AddedTime": 1 },
        ]);
        state.shared.insert(link.to_owned(), photo);

        let mut node = state.links[&album].clone();
        node["Link"]["ParentLinkID"] = Value::Null;
        node["Sharing"] = json!({ "ShareID": "membership" });
        state.shared.insert(album.clone(), node);

        // An album is locked to the key of the photos root, so that is the key
        // of the share, with its passphrase for the invited account.
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        let share = state.photos_share.as_ref().unwrap();
        let passphrase = account.decrypt_armored_message(&text(&share["Passphrase"]));
        let share = PrivateKey::from_armored(&text(&share["Key"]), &passphrase.unwrap()).unwrap();
        let root = &state.links["photos-root"]["Link"];
        let passphrase = share.decrypt_armored_message(&text(&root["NodePassphrase"]));
        let passphrase = passphrase.unwrap();
        state.membership = Some(json!({
            "ShareID": "membership", "VolumeID": "theirs", "LinkID": album, "Key": root["NodeKey"], "AddressID": "address",
            "Passphrase": account.encrypt(&passphrase).unwrap(),
            "PassphraseSignature": account.sign_detached(&passphrase).unwrap(),
        }));
    }

    /// Take a photo out of the timeline, so that it is only in the album it was
    /// added to last.
    pub fn leave_only_in_album(&self, link: &str) {
        let mut state = self.state.lock().unwrap();
        let (album, entry) = state.album_entries[link].clone();
        rewrap(state.links.get_mut(link).unwrap(), &album, &entry);
    }

    /// As if nobody had signed the node's passphrase.
    pub fn make_anonymous(&self, link: &str) {
        let mut state = self.state.lock().unwrap();
        let link = &mut state.links.get_mut(link).unwrap()["Link"];
        link["SignatureEmail"] = Value::Null;
        link["NodePassphraseSignature"] = Value::Null;
    }

    /// Hand out the second block of `link` in place of the first, with the
    /// digest that fits it. With `silently`, only the content is another, and
    /// the listed digest is still the one that was signed. The blocks of a file
    /// share a key, so the wrong one decrypts as well as the right one.
    pub fn swap_first_block(&self, link: &str, silently: bool) {
        let revision = self.revision_of(link);
        let mut state = self.state.lock().unwrap();
        let blocks = &state.blocks[&revision];
        let (first, second) = (blocks[&1].clone(), blocks[&2].clone());
        if silently {
            let content = state.blobs[&second].clone();
            state.lies.insert(first, content);
        } else {
            let blocks = state.blocks.get_mut(&revision).unwrap();
            blocks.insert(1, second);
        }
    }

    /// As if the author had not signed the content of `link`.
    pub fn drop_content_signature(&self, link: &str) {
        let revision = self.revision_of(link);
        let mut state = self.state.lock().unwrap();
        let seal = state.seals.get_mut(&revision).unwrap();
        seal["ManifestSignature"] = Value::Null;
    }

    /// Answer the next `times` lookups of the author's keys with the error `body`.
    pub fn fail_key_lookups(&self, times: usize, body: &'static str) {
        self.state.lock().unwrap().failed_lookups = vec![body; times];
    }

    /// The favorites and photo copies since the last call.
    pub fn take_brought(&self) -> Vec<Brought> {
        std::mem::take(&mut self.state.lock().unwrap().brought)
    }

    pub fn set_network(&self, network: Network) {
        *self.network.lock().unwrap() = network;
    }

    /// The requests since the last call, by kind.
    pub fn take_requests(&self) -> BTreeMap<String, usize> {
        std::mem::take(&mut self.state.lock().unwrap().requests)
    }

    /// The sealed revision of a file.
    pub fn revision_of(&self, link: &str) -> String {
        let state = self.state.lock().unwrap();
        let revision = &state.links[link]["File"]["ActiveRevision"]["RevisionID"];
        revision.as_str().expect("the file is sealed").to_owned()
    }
}

async fn serve(
    mut socket: TcpStream,
    state: Arc<Mutex<State>>,
    network: Arc<Mutex<Network>>,
    key: Arc<String>,
) {
    let mut pending = Vec::new();
    loop {
        let (head, length) = loop {
            if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&pending[..end]).into_owned();
                pending.drain(..end + 4);
                let length = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());
                break (head, length);
            }
            if socket.read_buf(&mut pending).await.unwrap_or(0) == 0 {
                return;
            }
        };
        while pending.len() < length {
            if socket.read_buf(&mut pending).await.unwrap_or(0) == 0 {
                return;
            }
        }
        let rest = pending.split_off(length);
        let body = std::mem::replace(&mut pending, rest);

        let network = *network.lock().unwrap();
        let mut words = head.split_whitespace();
        let method = words.next().unwrap_or_default();
        let path = words.next().unwrap_or_default();
        let (status, reply, wait, through) = {
            let mut state = state.lock().unwrap();
            let (status, reply, stored) = answer(&mut state, &key, method, path, &body);
            let mut wait = network.round_trip;
            if stored {
                state.stored += 1;
                if let Some((every, extra)) = network.slow
                    && state.stored.is_multiple_of(every)
                {
                    wait += extra;
                }
            }
            let through = state.send(body.len() + reply.len(), network.speed);
            (status, reply, wait, through)
        };
        if let Some(through) = through {
            tokio::time::sleep_until(through.into()).await;
        }
        tokio::time::sleep(wait).await;
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            reply.len()
        );
        if socket.write_all(head.as_bytes()).await.is_err()
            || socket.write_all(&reply).await.is_err()
        {
            return;
        }
    }
}

/// The path with ids left out, to count requests by.
fn kind(method: &str, path: &str) -> String {
    let path = path.split('?').next().unwrap_or_default();
    let is_id = |word: &str| word.ends_with(|c: char| c.is_ascii_digit()) && !word.starts_with('v');
    let words = path
        .split('/')
        .filter(|word| !word.is_empty() && !is_id(word));
    format!("{method} {}", words.collect::<Vec<_>>().join("/"))
}

/// Status, body, and whether the request stored a block.
fn answer(
    state: &mut State,
    key: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> (&'static str, Arc<Vec<u8>>, bool) {
    *state.requests.entry(kind(method, path)).or_default() += 1;
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let path = path.trim_start_matches('/');
    let number = |name: &str| {
        query.split('&').find_map(|part| {
            part.strip_prefix(name)?
                .strip_prefix('=')?
                .parse::<i64>()
                .ok()
        })
    };
    if let Some(id) = path.strip_prefix("storage/") {
        if method == "GET" {
            let content = state.lies.get(id).unwrap_or(&state.blobs[id]);
            return ("200 OK", content.clone(), false);
        }
        // One multipart part: its content is between its head and the last
        // boundary.
        let from = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let boundary = body.windows(2).position(|w| w == b"\r\n").unwrap();
        let to = body.len() - boundary - "\r\n--\r\n".len();
        state
            .blobs
            .insert(id.to_owned(), Arc::new(body[from..to].to_vec()));
        return ("200 OK", Arc::new(br#"{"Code":1000}"#.to_vec()), true);
    }
    let sent: Value = serde_json::from_slice(body).unwrap_or_default();
    let words: Vec<&str> = path.split('/').collect();
    let mut reply = match (method, words.as_slice()) {
        ("GET", ["core", "v4", "users"]) => json!({ "User": {
            "ID": "user", "MaxSpace": 1i64 << 40, "UsedSpace": 0,
            "Keys": [{ "ID": "key", "PrivateKey": key, "Primary": 1, "Active": 1 }],
        }}),
        ("GET", ["core", "v4", "keys", "all"]) => {
            if let Some(error) = state.failed_lookups.pop() {
                let body = Arc::new(error.as_bytes().to_vec());
                return ("422 Unprocessable Entity", body, false);
            }
            json!({ "Address": { "Keys": [{ "Flags": 3, "PublicKey": state.author }] } })
        }
        ("GET", ["core", "v4", "addresses"]) => json!({ "Addresses": [{
            "ID": "address", "Email": "bench@example.com", "Status": 1, "Order": 1,
            "Keys": [{ "ID": "key", "PrivateKey": key, "Primary": 1, "Active": 1 }],
        }]}),
        ("GET", ["drive", "v2", "shares", "my-files"]) => match (&state.share, &state.root) {
            (Some(share), Some(root)) => {
                json!({ "Volume": { "VolumeID": "volume" }, "Share": share, "Link": root })
            }
            _ => return not_found(),
        },
        ("POST", ["drive", "volumes"]) => {
            state.share = Some(json!({
                "ShareID": "share", "Key": sent["ShareKey"], "Passphrase": sent["SharePassphrase"],
                "PassphraseSignature": sent["SharePassphraseSignature"], "AddressID": "address",
            }));
            let root = json!({
                "Link": link("root", 1, Value::Null, &sent["FolderName"], &sent["FolderKey"],
                    &sent["FolderPassphrase"], &sent["FolderPassphraseSignature"]),
                "Folder": { "NodeHashKey": sent["FolderHashKey"], "XAttr": null },
                "Sharing": { "ShareID": "share" },
            });
            state.links.insert("root".into(), root.clone());
            state.root = Some(root);
            json!({})
        }
        ("GET", ["drive", "v2", "shares", "photos"]) => match &state.photos_share {
            Some(share) => json!({
                "Volume": { "VolumeID": "photos" }, "Share": share, "Link": state.links["photos-root"],
            }),
            None => return not_found(),
        },
        ("GET", ["drive", "v2", "sharedwithme"]) => json!({ "Links": [], "More": false }),
        ("POST", ["drive", "photos", "volumes"]) => {
            let mut share = sent["Share"].clone();
            share["ShareID"] = "photos-share".into();
            state.photos_share = Some(share);
            let root = &sent["Link"];
            let root = json!({
                "Link": link("photos-root", 1, Value::Null, &root["Name"], &root["NodeKey"],
                    &root["NodePassphrase"], &root["NodePassphraseSignature"]),
                "Folder": { "NodeHashKey": root["NodeHashKey"], "XAttr": null },
            });
            state.links.insert("photos-root".into(), root);
            json!({})
        }
        ("POST", ["drive", "photos", "volumes", _, "albums"]) => {
            let id = state.id("album");
            let album = &sent["Link"];
            let node = json!({
                "Link": link(&id, 3, "photos-root".into(), &album["Name"], &album["NodeKey"],
                    &album["NodePassphrase"], &album["NodePassphraseSignature"]),
                "Album": { "NodeHashKey": album["NodeHashKey"], "XAttr": null },
            });
            state.links.insert(id.clone(), node);
            json!({ "Album": { "Link": { "LinkID": id } } })
        }
        (
            "POST",
            [
                "drive",
                "photos",
                "volumes",
                _,
                "albums",
                album,
                "add-multiple",
            ],
        ) => {
            for entry in sent["AlbumData"].as_array().unwrap() {
                let id = entry["LinkID"].as_str().unwrap().to_owned();
                let entry = ((*album).to_owned(), entry.clone());
                state.album_entries.insert(id, entry);
            }
            json!({ "Responses": [] })
        }
        ("POST", ["drive", "photos", "volumes", _, "links", id, "favorite"]) => {
            let data = &sent["PhotoData"];
            bring_photo(
                state,
                id,
                "photos-root",
                data,
                &data["RelatedPhotos"],
                &sent,
            )
        }
        ("POST", ["drive", "volumes", _, "links", id, "copy"]) => {
            let parent = sent["TargetParentLinkID"].as_str().unwrap();
            let related = &sent["Photos"]["RelatedPhotos"];
            bring_photo(state, id, parent, &sent, related, &sent)
        }
        ("GET", ["drive", "shares", "membership"]) => state.membership.clone().unwrap(),
        ("POST", ["drive", "v2" | "photos", "volumes", volume, "links"]) => {
            let links = match *volume {
                "theirs" => &state.shared,
                _ => &state.links,
            };
            let asked = sent["LinkIDs"].as_array().unwrap();
            let found = asked.iter().filter_map(|id| links.get(id.as_str()?));
            json!({ "Links": found.cloned().collect::<Vec<_>>() })
        }
        ("POST", ["drive", "v2", "volumes", _, what @ ("folders" | "files")]) => {
            let id = state.id("link");
            let folder = *what == "folders";
            let mut node = json!({
                "Link": link(&id, if folder { 1 } else { 2 }, sent["ParentLinkID"].clone(), &sent["Name"],
                    &sent["NodeKey"], &sent["NodePassphrase"], &sent["NodePassphraseSignature"]),
            });
            let parent = sent["ParentLinkID"].as_str().unwrap().to_owned();
            state.children.entry(parent).or_default().push(id.clone());
            let reply = if folder {
                node["Folder"] = json!({ "NodeHashKey": sent["NodeHashKey"], "XAttr": null });
                json!({ "Folder": { "ID": id } })
            } else {
                node["File"] = json!({
                    "MediaType": sent["MIMEType"], "TotalEncryptedSize": 0,
                    "ContentKeyPacket": sent["ContentKeyPacket"],
                    "ContentKeyPacketSignature": sent["ContentKeyPacketSignature"],
                });
                json!({ "File": { "ID": id, "RevisionID": state.id("revision") } })
            };
            state.links.insert(id, node);
            reply
        }
        ("POST", ["drive", "volumes", _, "revisions", "thumbnails"]) if !state.older => {
            json!({ "Blocks": [], "Errors": [] })
        }
        ("GET", ["drive", "v2", "volumes", _, "folders", id, "children"]) => json!({
            "LinkIDs": state.children.get(*id).cloned().unwrap_or_default(),
            "AnchorID": null, "More": false,
        }),
        (
            "GET",
            [
                "drive",
                "v2",
                "volumes",
                _,
                "links",
                id,
                "revisions",
                _,
                "verification",
            ],
        ) => json!({
            "VerificationCode": BASE64.encode([7u8; 32]),
            "ContentKeyPacket": state.links[*id]["File"]["ContentKeyPacket"],
        }),
        ("POST", ["drive", "blocks"]) => {
            let revision = sent["RevisionID"].as_str().unwrap().to_owned();
            let mut links = Vec::new();
            for block in sent["BlockList"].as_array().unwrap() {
                let index = block["Index"].as_i64().unwrap();
                let blob = state.id("blob");
                links.push(json!({
                    "BareURL": format!("{}storage/{blob}", state.base), "Token": "token", "Index": index,
                }));
                state
                    .blocks
                    .entry(revision.clone())
                    .or_default()
                    .insert(index, blob);
            }
            json!({ "UploadLinks": links })
        }
        (
            "PUT",
            [
                "drive",
                "v2",
                "volumes",
                _,
                "files",
                id,
                "revisions",
                revision,
            ],
        ) => {
            state.seals.insert((*revision).to_owned(), sent.clone());
            state.links.get_mut(*id).unwrap()["File"]["ActiveRevision"] = json!({
                "RevisionID": revision, "CreateTime": 1, "State": 1, "EncryptedSize": 0,
                "SignatureEmail": sent["SignatureAddress"], "XAttr": sent["XAttr"],
            });
            // A photo is a file with a second block that says so.
            if let Some(main) = sent.get("Photo").filter(|photo| !photo.is_null()) {
                let main = main["MainPhotoLinkID"].as_str();
                let node = state.links.get_mut(*id).unwrap();
                node["Photo"] = node["File"].clone();
                node["Photo"]["RelatedPhotosLinkIDs"] = json!([]);
                if let Some(main) = main {
                    let photo = &mut state.links.get_mut(main).unwrap()["Photo"];
                    let related = photo["RelatedPhotosLinkIDs"].as_array_mut().unwrap();
                    related.push((*id).into());
                }
            }
            json!({})
        }
        (
            "GET",
            [
                "drive",
                "v2",
                "volumes",
                _,
                "files",
                _,
                "revisions",
                revision,
            ],
        ) => {
            let from = number("FromBlockIndex").unwrap_or(1);
            let size = number("PageSize").unwrap_or(50);
            let seal = state.seals.get(*revision).cloned().unwrap_or_default();
            let blocks: Vec<Value> = state.blocks.get(*revision).into_iter().flatten()
                .filter(|(index, _)| (from..from + size).contains(*index))
                .map(|(index, blob)| json!({
                    "Index": index, "BareURL": format!("{}storage/{blob}", state.base), "Token": "token",
                    "Hash": BASE64.encode(Sha256::digest(state.blobs[blob].as_slice())),
                }))
                .collect();
            json!({ "Revision": {
                "ID": revision, "ManifestSignature": seal["ManifestSignature"],
                "SignatureEmail": seal["SignatureAddress"], "XAttr": seal["XAttr"], "Blocks": blocks,
            }})
        }
        _ => {
            eprintln!("not served: {method} {path}");
            let body = br#"{"Code":404,"Error":"no such route"}"#.to_vec();
            return ("404 Not Found", Arc::new(body), false);
        }
    };
    reply["Code"] = 1000.into();
    ("200 OK", Arc::new(reply.to_string().into_bytes()), false)
}

/// Copy a photo and its related ones under `parent`. No `data` means that the
/// photo stays where it is.
fn bring_photo(
    state: &mut State,
    id: &str,
    parent: &str,
    data: &Value,
    related: &Value,
    sent: &Value,
) -> Value {
    let link = data["Name"]
        .is_string()
        .then(|| state.bring(id, parent, data));
    let related: Vec<String> = related
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| state.bring(item["LinkID"].as_str().unwrap(), parent, item))
        .collect();
    let reply = json!({ "LinkID": link.as_deref().unwrap_or(id), "VolumeID": "photos" });
    state.brought.push(Brought {
        sent: sent.clone(),
        link,
        related,
    });
    reply
}

/// Move a node under `parent`, as a client re-encrypted it for that.
fn rewrap(node: &mut Value, parent: &str, data: &Value) {
    let link = &mut node["Link"];
    link["ParentLinkID"] = parent.into();
    for field in ["Name", "NameSignatureEmail", "NodePassphrase"] {
        if data[field].is_string() {
            link[field] = data[field].clone();
        }
    }
    if data["NodePassphraseSignature"].is_string() {
        link["NodePassphraseSignature"] = data["NodePassphraseSignature"].clone();
        link["SignatureEmail"] = data["SignatureEmail"].clone();
    }
}

fn public_key(secret: &str) -> String {
    use pgp::composed::{ArmorOptions, Deserializable, SignedSecretKey};
    let (secret, _) = SignedSecretKey::from_string(secret).unwrap();
    let public = secret.to_public_key();
    public.to_armored_string(ArmorOptions::default()).unwrap()
}

fn not_found() -> (&'static str, Arc<Vec<u8>>, bool) {
    let body = br#"{"Code":2501,"Error":"not there"}"#.to_vec();
    ("422 Unprocessable Entity", Arc::new(body), false)
}

fn link(
    id: &str,
    kind: i32,
    parent: Value,
    name: &Value,
    key: &Value,
    passphrase: &Value,
    signature: &Value,
) -> Value {
    json!({
        "LinkID": id, "Type": kind, "ParentLinkID": parent, "State": 1, "CreateTime": 1,
        "ModifyTime": 1, "Name": name, "NodeKey": key, "NodePassphrase": passphrase,
        "NodePassphraseSignature": signature, "SignatureEmail": "bench@example.com",
        "NameSignatureEmail": "bench@example.com",
    })
}
