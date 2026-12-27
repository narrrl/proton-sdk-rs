//! A seekable reader over a file revision's content blocks.
//!
//! Mirrors the TypeScript SDK's `internal/download/seekableStream.ts` +
//! `blockIndex.ts`: resolve a revision's keys and block table once, then serve
//! arbitrary plaintext ranges by fetching only the blocks that overlap them.

use std::sync::Arc;

use bytes::Bytes;
use futures::stream::{self, StreamExt, TryStreamExt};
use proton_sdk::crypto::ContentKey;
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::NodeUid;

use crate::node::RevisionState;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock};

use crate::dtos::BlockDto;
use crate::integrity::SignedDigests;
use crate::transport::{BLOCK_PAGE_SIZE, RevisionTransport};

/// Content blocks fetched concurrently within a single file.
///
/// Matches the TypeScript SDK's `MAX_DOWNLOAD_BLOCK_SIZE`
/// (`internal/download/fileDownloader.ts`). Each in-flight block holds its 4 MiB
/// ciphertext and then its plaintext, so this bounds one download at roughly
/// `2 * 4 MiB * N`.
///
/// This is the *per-file* ceiling only. The host-wide one is the client's
/// in-flight block permits (`DEFAULT_MAX_INFLIGHT_BLOCKS`), without which N
/// concurrent downloads would cost N times this bound. TypeScript caps
/// concurrent files instead (`internal/download/queue.ts`).
pub(crate) const MAX_CONCURRENT_BLOCK_DOWNLOADS: usize = 10;

/// Decrypt one content block off the async runtime.
///
/// PGP block decryption is CPU-bound and takes long enough on a 4 MiB block to
/// stall every other task sharing the reactor thread — including the other block
/// fetches this download is running concurrently. Hand it to the blocking pool.
pub(crate) async fn decrypt_block_blocking(
    content_key: ContentKey,
    ciphertext: Bytes,
) -> Result<Bytes> {
    join_decrypt(tokio::task::spawn_blocking(move || {
        content_key.decrypt_block_owned(ciphertext)
    }))
    .await
}

/// As [`decrypt_block_blocking`], but first checks the SHA-256 of the
/// *ciphertext* against the digest the author signed for block `index`, so
/// nothing unauthenticated is decrypted or handed out. Hashing 4 MiB is itself
/// CPU-bound, so it rides along in the same blocking task rather than costing a
/// second hop.
pub(crate) async fn verify_and_decrypt_block_blocking(
    content_key: ContentKey,
    ciphertext: Bytes,
    digests: Arc<SignedDigests>,
    index: usize,
) -> Result<Bytes> {
    tokio::task::spawn_blocking(move || {
        if digests.get(index) != Some(Sha256::digest(&ciphertext).as_slice()) {
            return Err(ProtonError::Integrity(format!(
                "block {index} is not the one that was signed"
            )));
        }
        Ok(content_key.decrypt_block_owned(ciphertext)?)
    })
    .await
    .map_err(|e| ProtonError::invalid_operation(format!("block decrypt task failed: {e}")))?
}

/// Await a blocking decrypt task, mapping both the join failure and the crypto
/// failure into a [`ProtonError`].
async fn join_decrypt<T>(
    handle: tokio::task::JoinHandle<std::result::Result<T, proton_sdk::crypto::CryptoError>>,
) -> Result<T> {
    handle
        .await
        .map_err(|e| ProtonError::invalid_operation(format!("block decrypt task failed: {e}")))?
        .map_err(Into::into)
}

/// One entry of a file's revision history.
///
/// Mirrors C# `Proton.Drive.Sdk.Nodes.Revision` and the TypeScript SDK's
/// `DecryptedRevision`. The `claimed_*` fields come from the revision's
/// decrypted extended attributes — they are what the *uploader* asserted, not
/// something the server computed, hence the name (C# `ClaimedSize` /
/// `ClaimedModificationTime`). They are `None` when the revision carries no
/// `XAttr` or it failed to decrypt.
#[derive(Debug, Clone)]
pub struct Revision {
    /// The file this revision belongs to.
    pub file_uid: NodeUid,
    /// Server-assigned revision id, unique within the file.
    pub revision_id: String,
    pub state: RevisionState,
    /// Creation time, epoch seconds.
    pub creation_time: i64,
    /// Encrypted size on cloud storage, in bytes.
    pub size_on_storage: i64,
    /// Plaintext size as claimed by the uploader.
    pub claimed_size: Option<i64>,
    /// ISO-8601 modification time as claimed by the uploader, verbatim.
    pub claimed_modification_time: Option<String>,
    /// Lowercase-hex SHA-1 of the full plaintext, as claimed by the uploader.
    pub claimed_sha1: Option<String>,
    /// Email that signed the revision manifest; `None`/empty means the node key
    /// signed it anonymously.
    pub signature_email: Option<String>,
    /// Whether the revision carries any thumbnails.
    pub has_thumbnails: bool,
}

impl Revision {
    /// Whether this is the file's current revision.
    pub fn is_active(&self) -> bool {
        matches!(self.state, RevisionState::Active)
    }
}

/// One page of the block table, versioned so a refresh can be deduplicated: a
/// caller that hit an expired URL records the generation it saw, and only lists
/// the page again if nobody else has already replaced that generation.
#[derive(Default)]
struct BlockPage {
    /// `None` until the page is needed.
    blocks: Option<Vec<BlockDto>>,
    generation: u64,
}

/// A revision's block table plus the ability to re-mint it.
///
/// Block URLs carry their own authorization and are handed out with a
/// server-side lifetime we are never told, so any download long enough to
/// outlive one has to list its blocks again mid-flight. That recovery is
/// identical for a seekable [`RevisionReader`] and for a whole-file download, so
/// it lives here and both go through it.
///
/// The table is kept by page. A reader on a public link starts with the first
/// and the last one and loads the others when it gets there. Any other has the
/// whole table, which the author's signature covers. An expired URL costs its
/// page, not the whole table.
pub(crate) struct BlockTargets {
    transport: RevisionTransport,
    uid: NodeUid,
    revision_id: String,
    pages: Vec<RwLock<BlockPage>>,
    /// Serializes the listing of each page, so a burst of reads that miss it or
    /// meet expired URLs lists it once rather than once per block.
    listing: Vec<Mutex<()>>,
    /// How many blocks the caller resolved the revision as having. A listing
    /// that disagrees means the revision changed underneath the transfer, which
    /// no amount of retrying fixes.
    expected_blocks: usize,
}

impl BlockTargets {
    /// `blocks` are those known so far, in order and in whole pages. The pages
    /// missing from it are listed when needed.
    pub(crate) fn new(
        transport: RevisionTransport,
        uid: NodeUid,
        revision_id: String,
        blocks: Vec<BlockDto>,
        expected_blocks: usize,
    ) -> Self {
        let mut pages: Vec<BlockPage> = Vec::new();
        pages.resize_with(
            expected_blocks.div_ceil(BLOCK_PAGE_SIZE),
            BlockPage::default,
        );
        for block in blocks {
            let page = usize::try_from(block.index - 1).unwrap_or(0) / BLOCK_PAGE_SIZE;
            if let Some(page) = pages.get_mut(page) {
                page.blocks.get_or_insert_default().push(block);
            }
        }
        Self {
            transport,
            uid,
            revision_id,
            listing: pages.iter().map(|_| Mutex::new(())).collect(),
            pages: pages.into_iter().map(RwLock::new).collect(),
            expected_blocks,
        }
    }

    pub(crate) fn uid(&self) -> &NodeUid {
        &self.uid
    }

    pub(crate) fn revision_id(&self) -> &str {
        &self.revision_id
    }

    /// The storage URL and token for a block, plus the generation of the page
    /// they came from. Lists the page if it is not known yet.
    async fn location(&self, index: usize) -> Result<(String, String, u64)> {
        let missing = || {
            ProtonError::invalid_operation(format!(
                "block {index} is missing from revision {}",
                self.revision_id
            ))
        };
        let number = index / BLOCK_PAGE_SIZE;
        let page = self.pages.get(number).ok_or_else(missing)?;
        let mut known = page.read().await;
        if known.blocks.is_none() {
            let unlisted = known.generation;
            drop(known);
            self.list_page(number, unlisted).await?;
            known = page.read().await;
        }
        let block = known
            .blocks
            .as_ref()
            .and_then(|blocks| blocks.get(index % BLOCK_PAGE_SIZE))
            .ok_or_else(missing)?;
        Ok((
            block.bare_url.clone(),
            block.token.clone(),
            known.generation,
        ))
    }

    /// List page `number` for fresh block URLs, unless another task has already
    /// replaced the generation the caller saw.
    async fn list_page(&self, number: usize, seen_generation: u64) -> Result<()> {
        let _guard = self.listing[number].lock().await;

        if self.pages[number].read().await.generation != seen_generation {
            // Someone else listed it while we waited; their page is at least as
            // fresh as one we would fetch now.
            return Ok(());
        }

        let blocks = self
            .transport
            .block_page(
                &self.uid.volume_id,
                &self.uid.link_id,
                &self.revision_id,
                number,
            )
            .await?
            .blocks;

        let expected = (self.expected_blocks - number * BLOCK_PAGE_SIZE).min(BLOCK_PAGE_SIZE);
        if blocks.len() != expected {
            return Err(ProtonError::invalid_operation(format!(
                "revision {} changed block count while open (page {number}: {expected} -> {})",
                self.revision_id,
                blocks.len()
            )));
        }

        let mut page = self.pages[number].write().await;
        page.blocks = Some(blocks);
        page.generation += 1;
        Ok(())
    }

    /// Fetch one block's ciphertext, listing its page again once if its storage
    /// URL has expired.
    ///
    /// A block fetch carries a `pm-storage-token` and no session credential at
    /// all, so it cannot fail for session reasons — only the URL expires. One
    /// re-list is the whole budget: a second expiry on a URL minted seconds ago
    /// is not an expiry, and replaying it would only loop.
    pub(crate) async fn ciphertext(&self, index: usize) -> Result<Bytes> {
        let (url, token, generation) = self.location(index).await?;
        match self.transport.http().get_storage_blob(&url, &token).await {
            Ok(bytes) => Ok(bytes),
            Err(e) if is_expired_block_url(&e) => {
                self.list_page(index / BLOCK_PAGE_SIZE, generation).await?;
                let (url, token, _) = self.location(index).await?;
                self.transport.http().get_storage_blob(&url, &token).await
            }
            Err(e) => Err(e),
        }
    }
}

/// An open handle on a file revision: its content key plus the block table and
/// per-block plaintext sizes, resolved once by
/// [`ProtonDriveClient::open_revision`](crate::ProtonDriveClient::open_revision).
///
/// Reading a range costs only the block bodies it overlaps — no link details, no
/// ancestor walk, no node-key unlock, no revision listing. That makes it the
/// right shape for an on-demand mount, which reads the same file many times at
/// a granularity far below the 4 MiB block size.
///
/// A reader is pinned to the revision that was active when it was opened. If the
/// file gains a new revision, this reader keeps serving the old one; reopen to
/// follow the change.
pub struct RevisionReader {
    /// Everything the read needs from whoever opened it: block permits, an HTTP
    /// client already carrying the right route prefix, and — for a session that
    /// can die under the reader — the renewal path. Deliberately *not* a whole
    /// client, so an anonymous public-link visitor can have one too.
    transport: RevisionTransport,
    content_key: ContentKey,
    /// The block table and its expired-URL recovery, shared with the whole-file
    /// download path.
    targets: BlockTargets,
    /// What the author signed. `None` for an anonymous visitor of a public link,
    /// who cannot look up the author's keys.
    digests: Option<Arc<SignedDigests>>,
    /// Plaintext size of each block, in block order.
    block_sizes: Vec<u64>,
    file_size: u64,
}

impl RevisionReader {
    pub(crate) fn new(
        transport: RevisionTransport,
        uid: NodeUid,
        revision_id: String,
        content_key: ContentKey,
        blocks: Vec<BlockDto>,
        digests: Option<SignedDigests>,
        block_sizes: Vec<u64>,
    ) -> Self {
        let file_size = block_sizes.iter().sum();
        let targets = BlockTargets::new(
            transport.clone(),
            uid,
            revision_id,
            blocks,
            block_sizes.len(),
        );
        Self {
            transport,
            content_key,
            targets,
            digests: digests.map(Arc::new),
            block_sizes,
            file_size,
        }
    }

    /// The node this reader was opened on.
    pub fn uid(&self) -> &NodeUid {
        self.targets.uid()
    }

    /// The revision this reader is pinned to.
    pub fn revision_id(&self) -> &str {
        self.targets.revision_id()
    }

    /// Total plaintext size of the revision, summed from the block sizes
    /// recorded in its extended attributes.
    pub fn size(&self) -> u64 {
        self.file_size
    }

    /// Plaintext size of each content block, in block order. A caller that
    /// aligns its reads to these boundaries fetches each block exactly once.
    pub fn block_sizes(&self) -> &[u64] {
        &self.block_sizes
    }

    /// Read the plaintext byte range `[offset, offset + length)`.
    ///
    /// The range is clamped to the revision's length, so a read at or past EOF
    /// yields fewer bytes (or none). Only the blocks overlapping the range are
    /// fetched, and they are fetched up to
    /// `MAX_CONCURRENT_BLOCK_DOWNLOADS` at a time.
    ///
    /// Each block is checked against the digest its author signed, so a partial
    /// read is as authentic as a whole download. A reader opened through a public
    /// link cannot do that; see
    /// [`ProtonDrivePublicLinkClient::download_file`](crate::ProtonDrivePublicLinkClient::download_file).
    pub async fn read_at(&self, offset: u64, length: u64) -> Result<Vec<u8>> {
        if length == 0 || offset >= self.file_size {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(length).min(self.file_size);

        // Which blocks overlap the range, and where each one starts in the
        // plaintext — resolved up front so the fetches can run concurrently.
        let wanted = plan_blocks(&self.block_sizes, offset, end);

        // `buffered` yields in input order, so the slices append in block order.
        // The closure takes the index *by value*: a closure taking a reference
        // would give the fetch future a higher-ranked lifetime that `tokio::spawn`
        // rejects in callers ("implementation of `FnOnce` is not general enough").
        let indices: Vec<usize> = wanted.iter().map(|&(index, _)| index).collect();
        let mut blocks = stream::iter(indices.into_iter().map(|index| self.block_plaintext(index)))
            .buffered(MAX_CONCURRENT_BLOCK_DOWNLOADS);

        let mut out = Vec::with_capacity((end - offset) as usize);
        let mut next = 0_usize;
        // `permit` is the in-flight block slot; it frees at the end of each
        // iteration, once the bytes we want are copied into `out`.
        while let Some((plaintext, _permit)) = blocks.try_next().await? {
            let (_, block_start) = wanted[next];
            next += 1;

            splice_block(&mut out, &plaintext, block_start, offset, end);
        }

        Ok(out)
    }

    /// Fetch and decrypt one content block, re-listing the revision once if its
    /// storage URL has expired.
    ///
    /// Returns the permit alongside the plaintext: it is the client-wide
    /// in-flight block slot, and dropping it here rather than at the caller
    /// would let `buffered` pile up decrypted blocks that nothing is accounting
    /// for. The caller drops it once the bytes are consumed.
    async fn block_plaintext(&self, index: usize) -> Result<(Bytes, OwnedSemaphorePermit)> {
        // Held across fetch *and* decrypt: both halves are resident 4 MiB
        // buffers, and the plaintext outlives the ciphertext.
        let permit = self
            .transport
            .block_slots()
            .acquire_owned()
            .await
            .map_err(|e| ProtonError::invalid_operation(format!("block slots closed: {e}")))?;

        let ciphertext = self.targets.ciphertext(index).await?;

        let content_key = self.content_key.clone();
        let plaintext = match &self.digests {
            Some(digests) => {
                verify_and_decrypt_block_blocking(content_key, ciphertext, digests.clone(), index)
                    .await?
            }
            None => decrypt_block_blocking(content_key, ciphertext).await?,
        };
        Ok((plaintext, permit))
    }
}

/// Which blocks overlap the plaintext range `[offset, end)`, paired with where
/// each one starts in the plaintext.
///
/// A block's start is the running sum of the *preceding* blocks' sizes, so this
/// is only correct if `block_sizes` describes the revision truthfully. A vector
/// that pads a short block up to the full block size does not merely misreport
/// the file's length — it shifts the computed start of every block after it, and
/// the caller then splices those blocks at the wrong plaintext offsets. See
/// `padded_block_sizes_shift_later_blocks` below, and the guarantee
/// `ProtonDriveClient::resolve_block_sizes` has to uphold to make this sound.
fn plan_blocks(block_sizes: &[u64], offset: u64, end: u64) -> Vec<(usize, u64)> {
    let mut wanted = Vec::new();
    let mut block_start: u64 = 0;
    for (index, &block_size) in block_sizes.iter().enumerate() {
        if block_start >= end {
            break;
        }
        let block_end = block_start + block_size;
        if block_end > offset {
            wanted.push((index, block_start));
        }
        block_start = block_end;
    }
    wanted
}

/// Append the part of `plaintext` — a block beginning at `block_start` in the
/// file — that falls inside the requested range `[offset, end)`.
fn splice_block(out: &mut Vec<u8>, plaintext: &[u8], block_start: u64, offset: u64, end: u64) {
    let from = offset.saturating_sub(block_start) as usize;
    let to = ((end - block_start) as usize).min(plaintext.len());
    if from < to {
        out.extend_from_slice(&plaintext[from..to]);
    }
}

/// Whether a storage fetch failed in a way that an expired block URL would
/// produce. Block URLs carry their own authorization and are handed out with a
/// server-side lifetime we neither control nor are told, so recovery is
/// reactive: on these statuses, re-list the revision and try once more.
fn is_expired_block_url(error: &ProtonError) -> bool {
    matches!(
        error,
        ProtonError::Api(e) if matches!(e.http_status, 401 | 403 | 404)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::test_server::client_answering_at;

    /// Serve `body` as a storage block, and read it through a reader whose
    /// author signed `signed`.
    async fn read_block(key: &ContentKey, body: Vec<u8>, signed: &[u8]) -> Result<Vec<u8>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.read(&mut [0u8; 4096]).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
            }
        });
        let http = proton_sdk::http::ApiHttpClient::new(
            proton_sdk::config::ProtonClientConfiguration::new("test@1.0")
                .with_base_url(&base)
                .with_retry_policy(proton_sdk::config::RetryPolicy::disabled()),
            "session".into(),
            proton_sdk::http::Tokens {
                access_token: String::new(),
                refresh_token: String::new(),
            },
        )
        .unwrap();
        let block = BlockDto {
            index: 1,
            bare_url: format!("{base}block"),
            token: "token".into(),
            hash_digest: None,
        };
        let reader = RevisionReader::new(
            RevisionTransport::authenticated(http, Arc::new(tokio::sync::Semaphore::new(1))),
            NodeUid::new("volume".into(), "link".into()),
            "revision".into(),
            key.clone(),
            vec![block],
            Some(SignedDigests::of(&[signed])),
            vec![5],
        );
        reader.read_at(1, 3).await
    }

    /// The server can encrypt to the content key only if it has it, but a block
    /// of another revision, or one it stored twice, decrypts just as well.
    #[tokio::test]
    async fn a_range_read_refuses_a_block_its_author_did_not_sign() {
        let key = ContentKey::generate();
        let signed = key.encrypt_block(b"hello").unwrap();
        let swapped = key.encrypt_block(b"evil!").unwrap();
        assert_eq!(
            read_block(&key, signed.clone(), &signed).await.unwrap(),
            b"ell"
        );
        assert!(matches!(
            read_block(&key, swapped, &signed).await,
            Err(ProtonError::Integrity(_))
        ));
    }

    /// Assemble a read exactly as [`RevisionReader::read_at`] does: plan the
    /// blocks from what the reader *believes* the sizes are, then splice the
    /// blocks the server *actually* returns. Splitting belief from reality is
    /// the whole point — that gap is the bug.
    fn read_as_reader_would(
        believed_sizes: &[u64],
        actual_blocks: &[Vec<u8>],
        offset: u64,
        length: u64,
    ) -> Vec<u8> {
        let file_size: u64 = believed_sizes.iter().sum();
        if length == 0 || offset >= file_size {
            return Vec::new();
        }
        let end = offset.saturating_add(length).min(file_size);
        let mut out = Vec::new();
        for (index, block_start) in plan_blocks(believed_sizes, offset, end) {
            splice_block(&mut out, &actual_blocks[index], block_start, offset, end);
        }
        out
    }

    /// The file used throughout: two genuinely 3 MiB blocks, 6 MiB total, with
    /// every byte carrying its own offset so a misplaced slice is identifiable
    /// rather than just unequal.
    fn short_block_file() -> (Vec<u64>, Vec<Vec<u8>>) {
        const SHORT: usize = 3 << 20;
        let truthful = vec![SHORT as u64, SHORT as u64];
        let blocks: Vec<Vec<u8>> = (0..2)
            .map(|b| (0..SHORT).map(|i| ((b * SHORT + i) % 251) as u8).collect())
            .collect();
        (truthful, blocks)
    }

    /// The whole file's plaintext, for comparison.
    fn flatten(blocks: &[Vec<u8>]) -> Vec<u8> {
        blocks.iter().flatten().copied().collect()
    }

    /// Truthful block sizes read the file correctly — the control.
    #[test]
    fn truthful_block_sizes_read_correctly() {
        let (truthful, blocks) = short_block_file();
        let whole = flatten(&blocks);
        for (offset, length) in [(0, 1 << 20), (3 << 20, 1 << 20), (4 << 20, 1 << 20)] {
            let got = read_as_reader_would(&truthful, &blocks, offset, length);
            let want = &whole[offset as usize..(offset + length) as usize];
            assert_eq!(got, want, "offset={offset} length={length}");
        }
    }

    /// **The A1 reproduce.** `resolve_block_sizes`'s terminal fallback pads every
    /// block to the full 4 MiB. For a file whose blocks are actually shorter,
    /// that shifts each later block's computed start and the reader serves bytes
    /// from the wrong part of the file — silently, with no error and no short
    /// read to hint at it.
    #[test]
    fn padded_block_sizes_shift_later_blocks() {
        let (_, blocks) = short_block_file();
        let whole = flatten(&blocks);
        // What the fallback would produce for a 2-block file: `vec![4 MiB; 2]`.
        let padded = [4u64 << 20; 2];

        // Read 1 MiB at 4 MiB. Block 1 truly starts at 3 MiB, but the padded
        // sizes place it at 4 MiB, so the splice is off by exactly 1 MiB.
        let got = read_as_reader_would(&padded, &blocks, 4 << 20, 1 << 20);
        let want = &whole[(4 << 20)..(5 << 20)];
        let shifted = &whole[(3 << 20)..(4 << 20)];

        assert_eq!(
            got.len(),
            1 << 20,
            "full length returned: nothing looks wrong"
        );
        assert_eq!(got, shifted, "bytes come from 1 MiB earlier than requested");
        assert_ne!(got, want, "and they are not the bytes that were asked for");
    }

    /// The same padding also inflates the reported file size, so a read wholly
    /// past the real EOF returns bytes instead of nothing.
    #[test]
    fn padded_block_sizes_inflate_file_size() {
        let (truthful, _) = short_block_file();
        let padded = [4u64 << 20; 2];
        assert_eq!(truthful.iter().sum::<u64>(), 6 << 20, "the real size");
        assert_eq!(
            padded.iter().sum::<u64>(),
            8 << 20,
            "the size stat would show"
        );
    }

    /// A client of a server that has a revision with `served` blocks and answers
    /// 404 for the block `expired` until a page was listed. Returns the
    /// server's address and the pages listed so far, by their first block.
    async fn table_server(
        served: usize,
        expired: Option<usize>,
    ) -> (crate::ProtonDriveClient, String, impl Fn() -> Vec<String>) {
        let mut fresh = false;
        let (client, seen, base) = client_answering_at(move |host| move |line: &str| {
            let path = line.split(' ').nth(1).unwrap_or_default();
            if let Some(blob) = path.strip_prefix("/blob/") {
                let gone = !fresh && expired.map(|n| n.to_string()).as_deref() == Some(blob);
                return match gone {
                    true => (404, serde_json::json!({ "Code": 2501, "Error": "gone" })),
                    false => (200, serde_json::json!({ "Code": 1000, "Blob": blob })),
                };
            }
            fresh = true;
            let first: usize = path
                .split("FromBlockIndex=")
                .nth(1)
                .and_then(|rest| rest.split('&').next())
                .and_then(|first| first.parse().ok())
                .expect("a page");
            let blocks: Vec<_> = (first..first + BLOCK_PAGE_SIZE)
                .take_while(|&index| index <= served)
                .map(|index| {
                    serde_json::json!({
                        "Index": index, "BareURL": format!("{host}blob/{}", index - 1), "Token": "t",
                    })
                })
                .collect();
            (
                200,
                serde_json::json!({ "Code": 1000, "Revision": { "ID": "rev", "Blocks": blocks } }),
            )
        })
        .await;
        let listed = move || {
            let seen = seen.lock().unwrap();
            seen.iter()
                .filter_map(|line| line.split("FromBlockIndex=").nth(1))
                .map(|rest| rest.split('&').next().unwrap_or_default().to_owned())
                .collect()
        };
        (client, base, listed)
    }

    /// Targets of a revision with `count` blocks of which `known` are listed.
    async fn targets(
        count: usize,
        known: impl IntoIterator<Item = usize>,
        served: usize,
        expired: Option<usize>,
    ) -> (BlockTargets, impl Fn() -> Vec<String>) {
        let (client, base, listed) = table_server(served, expired).await;
        let blocks = known
            .into_iter()
            .map(|index| BlockDto {
                index: index as i32 + 1,
                bare_url: format!("{base}blob/{index}"),
                token: "t".into(),
                hash_digest: None,
            })
            .collect();
        let uid = NodeUid::new("vol".into(), "file".into());
        let targets = BlockTargets::new(
            client.revision_transport(),
            uid,
            "rev".into(),
            blocks,
            count,
        );
        (targets, listed)
    }

    #[tokio::test]
    async fn a_page_is_listed_when_its_first_block_is_read() {
        let (targets, listed) = targets(160, (0..50).chain(150..160), 160, None).await;
        for index in [0, 49, 150, 159] {
            targets.ciphertext(index).await.expect("a known block");
        }
        assert!(listed().is_empty());

        // Read side by side, as a player does: one listing serves them all.
        let reads = (60..70).map(|index| targets.ciphertext(index));
        for (index, bytes) in (60..70).zip(futures::future::join_all(reads).await) {
            let bytes = bytes.expect("a block of the new page");
            assert!(String::from_utf8_lossy(&bytes).contains(&format!("\"{index}\"")));
        }
        assert_eq!(listed(), ["51"]);

        assert!(targets.ciphertext(160).await.is_err(), "past the end");
        assert_eq!(listed(), ["51"]);
    }

    #[tokio::test]
    async fn a_reader_starts_with_the_first_and_the_last_page() {
        use crate::dtos::DecryptedCommonExtendedAttributes as Common;
        let sizes = |count: usize, total: i64| {
            Some(Common {
                size: Some(total),
                block_sizes: Some(vec![10; count]),
                ..Default::default()
            })
        };
        // Whole pages: the page after the last one has to be empty.
        for (count, pages, known) in [(50, "1 51", 50), (150, "1 101 151", 100)] {
            let (client, _, listed) = table_server(count, None).await;
            let transport = client.revision_transport();
            let (volume, file) = ("vol".into(), "file".into());
            let first = transport.block_page(&volume, &file, "rev", 0).await;
            let first = first.unwrap().blocks;
            let common = sizes(count, count as i64 * 10);
            let (blocks, found) = transport
                .reader_blocks(&volume, &file, "rev", first, common.as_ref())
                .await
                .unwrap();
            assert_eq!((blocks.len(), found), (known, count));
            let mut listed = listed();
            listed.sort_by_key(|page| page.parse::<usize>().unwrap());
            assert_eq!(listed.join(" "), pages);
        }

        let (client, _, listed) = table_server(160, None).await;
        let transport = client.revision_transport();
        let (volume, file) = ("vol".into(), "file".into());
        // Sizes that do not fit the table, sizes that do not add up, and none:
        // then the table is fetched whole.
        for (common, known) in [
            (sizes(160, 1600), 60),
            (sizes(159, 1590), 160),
            (sizes(200, 2000), 160),
            (sizes(150, 1500), 160),
            (sizes(50, 500), 160),
            (sizes(160, 3), 160),
            (None, 160),
        ] {
            let first = transport.block_page(&volume, &file, "rev", 0).await;
            let first = first.unwrap().blocks;
            let (blocks, count) = transport
                .reader_blocks(&volume, &file, "rev", first, common.as_ref())
                .await
                .unwrap();
            assert_eq!((blocks.len(), count), (known, 160));
            if known == 60 {
                assert_eq!(listed(), ["1", "151"]);
            }
        }
    }

    #[tokio::test]
    async fn an_expired_url_lists_only_its_own_page_again() {
        let (targets, listed) = targets(160, 0..160, 160, Some(149)).await;
        targets.ciphertext(149).await.expect("read after listing");
        assert_eq!(listed(), ["101"]);
    }

    #[tokio::test]
    async fn a_page_shorter_than_the_revision_was_said_to_be_is_refused() {
        let (targets, _) = targets(160, 0..50, 120, None).await;
        targets.ciphertext(60).await.expect("a full page");
        let error = targets.ciphertext(110).await.expect_err("half a page");
        assert!(error.to_string().contains("changed block count"), "{error}");
    }

    /// What [`BlockTargets::ciphertext`] treats as "this URL expired, re-list
    /// the revision once". A block fetch carries no session credential, so a
    /// 401/403 there cannot mean our session — it means the URL's own
    /// authorization lapsed. Anything else is a real failure and is returned
    /// unchanged rather than costing a listing round trip.
    #[test]
    fn only_authorization_statuses_count_as_an_expired_block_url() {
        use proton_sdk::api::ResponseCode;
        use proton_sdk::error::ProtonApiError;

        let api = |http_status: u16| {
            ProtonError::Api(ProtonApiError {
                code: ResponseCode::Unknown,
                http_status,
                message: String::new(),
                details: None,
            })
        };
        for status in [401, 403, 404] {
            assert!(is_expired_block_url(&api(status)), "http {status}");
        }
        for status in [400, 429, 500, 503] {
            assert!(!is_expired_block_url(&api(status)), "http {status}");
        }
        assert!(!is_expired_block_url(&ProtonError::invalid_operation(
            "bug"
        )));
    }
}
