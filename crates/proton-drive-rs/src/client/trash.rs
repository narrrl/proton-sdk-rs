//! The trash: listing it, and trashing, restoring and deleting nodes.

use std::collections::{HashSet, VecDeque};

use futures::stream;
use futures::stream::TryStreamExt;
use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{LinkId, NodeUid, VolumeId};
use proton_sdk::telemetry::TelemetryExt;

use super::nodes::NodeDetail;
use super::{MAX_BATCH_COUNT, ProtonDriveClient, aggregate_outcomes};
use crate::dtos::{AggregateLinksResponse, MultipleLinksRequest, VolumeTrashResponse};
use crate::node::TrashedNode;

/// Trashed links requested per page when enumerating the trash (C#
/// `VolumeOperations.TrashPageSize`).
const TRASH_PAGE_SIZE: usize = 500;

/// Upper bound on trash pages read in one enumeration (5 million links), so a
/// server that keeps answering full pages can never keep the loop going.
const MAX_TRASH_PAGES: usize = 10_000;

/// The links gathered while paging the trash, and whether to ask for more.
#[derive(Default)]
struct TrashPages {
    links: Vec<LinkId>,
    seen: HashSet<LinkId>,
}

impl TrashPages {
    /// Take one page. Returns whether another page may hold more links.
    ///
    /// A short page ends the listing (C# `mustTryMoreResults`). So does a page
    /// that brings nothing new: a server that ignores the page number answers
    /// the same full page every time, which would otherwise never end.
    fn push(&mut self, page: impl IntoIterator<Item = LinkId>) -> bool {
        let mut count = 0_usize;
        let mut fresh = 0_usize;
        for link_id in page {
            count += 1;
            if self.seen.insert(link_id.clone()) {
                fresh += 1;
                self.links.push(link_id);
            }
        }
        if count >= TRASH_PAGE_SIZE && fresh == 0 {
            tracing::warn!(count, "trash page repeated an earlier one; stopping");
            return false;
        }
        count >= TRASH_PAGE_SIZE
    }
}

/// Which trash-family batch endpoint a node action hits. C# has one async
/// iterator per action; the bodies differ only in route and verb.
#[derive(Debug, Clone, Copy)]
enum NodeAction {
    Trash,
    Restore,
    Delete,
}

impl NodeAction {
    fn path(self, volume_id: &VolumeId) -> String {
        match self {
            Self::Trash => format!("v2/volumes/{volume_id}/trash_multiple"),
            Self::Restore => format!("v2/volumes/{volume_id}/trash/restore_multiple"),
            Self::Delete => format!("v2/volumes/{volume_id}/trash/delete_multiple"),
        }
    }
}

impl ProtonDriveClient {
    /// As [`enumerate_nodes_light`](Self::enumerate_nodes_light), for nodes in
    /// the trash: each comes with the time it was trashed, which [`Node`](crate::Node) does
    /// not carry. The time is `None` when the server gave none.
    pub async fn enumerate_trashed_nodes_light(
        &self,
        uids: &[NodeUid],
    ) -> Result<Vec<TrashedNode>> {
        Ok(self
            .enumerate_links_detail(uids, NodeDetail::Light)
            .await?
            .into_iter()
            .map(|(node, trash_time)| TrashedNode { node, trash_time })
            .collect())
    }

    /// Enumerate the [`NodeUid`]s of the main volume's trashed nodes.
    ///
    /// Mirrors C# `VolumeOperations.EnumerateTrashAsync` (renamed to
    /// `EnumerateTrashNodeUidsAsync` on the client): page the trash listing
    /// (`GET volumes/{vid}/trash`), which groups trashed links by share, and
    /// emit a [`NodeUid`] per link. Enumeration no longer fetches share keys or
    /// decrypts — callers materialize via [`enumerate_nodes`](Self::enumerate_nodes).
    pub async fn enumerate_trash_node_uids(&self) -> Result<Vec<NodeUid>> {
        let volume_id = self.main_volume_id().await?;
        self.enumerate_volume_trash_node_uids(&volume_id).await
    }

    /// As [`enumerate_trash_node_uids`](Self::enumerate_trash_node_uids), for
    /// the trash of volume `volume_id`, e.g. the photos volume.
    pub async fn enumerate_volume_trash_node_uids(
        &self,
        volume_id: &VolumeId,
    ) -> Result<Vec<NodeUid>> {
        let volume_id = volume_id.clone();
        let mut pages = TrashPages::default();
        for page in 0..MAX_TRASH_PAGES {
            let path = format!("volumes/{volume_id}/trash?PageSize={TRASH_PAGE_SIZE}&Page={page}");
            let response: VolumeTrashResponse = self.http.get(&path).await?;
            let links = response
                .trash_by_share
                .into_iter()
                .flat_map(|group| group.link_ids);
            if !pages.push(links) {
                break;
            }
        }

        Ok(pages
            .links
            .into_iter()
            .map(|link_id| NodeUid::new(volume_id.clone(), link_id))
            .collect())
    }

    /// Move `uids` to the trash. Mirrors C# `NodeOperations.TrashAsync`
    /// (`POST v2/volumes/{vid}/trash_multiple`). Live validation pending.
    ///
    /// One outcome per node the server reported on, like [`move_nodes`](Self::move_nodes):
    /// a node the batch envelope rejects does not fail the others. The outer
    /// `Err` is reserved for a request that never produced an envelope.
    /// [`trash_nodes_streaming`](Self::trash_nodes_streaming) reports the same
    /// outcomes one at a time as each batch lands.
    pub async fn trash_nodes(&self, uids: &[NodeUid]) -> Result<Vec<(NodeUid, Result<()>)>> {
        let mut timer = self.telemetry.start("trash_nodes");
        timer.attr("node_count", uids.len());
        let outcomes = self
            .node_action_stream(NodeAction::Trash, uids)
            .try_collect()
            .await?;
        timer.success();
        Ok(outcomes)
    }

    /// [`trash_nodes`](Self::trash_nodes) as a stream: each node's outcome is
    /// yielded as soon as the batch carrying it comes back, instead of after
    /// every batch. Mirrors the C# `IAsyncEnumerable<NodeActionResult>`.
    /// A failed request yields one `Err` and ends the stream.
    pub fn trash_nodes_streaming<'a>(
        &'a self,
        uids: &[NodeUid],
    ) -> impl futures::Stream<Item = Result<(NodeUid, Result<()>)>> + 'a {
        self.node_action_stream(NodeAction::Trash, uids)
    }

    /// Restore `uids` from the trash. Mirrors C#
    /// `NodeOperations.RestoreFromTrashAsync`
    /// (`PUT v2/volumes/{vid}/trash/restore_multiple`). Live validation pending.
    /// Per-node outcomes, like [`trash_nodes`](Self::trash_nodes).
    pub async fn restore_nodes(&self, uids: &[NodeUid]) -> Result<Vec<(NodeUid, Result<()>)>> {
        let mut timer = self.telemetry.start("restore_nodes");
        timer.attr("node_count", uids.len());
        let outcomes = self
            .node_action_stream(NodeAction::Restore, uids)
            .try_collect()
            .await?;
        timer.success();
        Ok(outcomes)
    }

    /// [`restore_nodes`](Self::restore_nodes) as a stream of per-node outcomes.
    pub fn restore_nodes_streaming<'a>(
        &'a self,
        uids: &[NodeUid],
    ) -> impl futures::Stream<Item = Result<(NodeUid, Result<()>)>> + 'a {
        self.node_action_stream(NodeAction::Restore, uids)
    }

    /// Permanently delete `uids` (which must already be in the trash). Mirrors
    /// C# `NodeOperations.DeleteFromTrashAsync`
    /// (`POST v2/volumes/{vid}/trash/delete_multiple`). Live validation pending.
    /// Per-node outcomes, like [`trash_nodes`](Self::trash_nodes).
    pub async fn delete_nodes(&self, uids: &[NodeUid]) -> Result<Vec<(NodeUid, Result<()>)>> {
        let mut timer = self.telemetry.start("delete_nodes");
        timer.attr("node_count", uids.len());
        let outcomes = self
            .node_action_stream(NodeAction::Delete, uids)
            .try_collect()
            .await?;
        timer.success();
        Ok(outcomes)
    }

    /// [`delete_nodes`](Self::delete_nodes) as a stream of per-node outcomes.
    pub fn delete_nodes_streaming<'a>(
        &'a self,
        uids: &[NodeUid],
    ) -> impl futures::Stream<Item = Result<(NodeUid, Result<()>)>> + 'a {
        self.node_action_stream(NodeAction::Delete, uids)
    }

    /// The shared body of the trash-family batch operations: group by volume,
    /// chunk each group at [`MAX_BATCH_COUNT`], and yield the per-link outcomes
    /// of every batch as it returns. Mirrors the C# async iterators, including
    /// their mapping — only the links the aggregate envelope reports on produce
    /// an outcome.
    fn node_action_stream<'a>(
        &'a self,
        action: NodeAction,
        uids: &[NodeUid],
    ) -> impl futures::Stream<Item = Result<(NodeUid, Result<()>)>> + 'a {
        let batches: VecDeque<(VolumeId, Vec<LinkId>)> = group_by_volume(uids)
            .into_iter()
            .flat_map(|(volume_id, link_ids)| {
                link_ids
                    .chunks(MAX_BATCH_COUNT)
                    .map(|chunk| (volume_id.clone(), chunk.to_vec()))
                    .collect::<Vec<_>>()
            })
            .collect();

        stream::unfold(
            (batches, VecDeque::new()),
            move |(mut batches, mut pending): (VecDeque<_>, VecDeque<_>)| async move {
                loop {
                    if let Some(outcome) = pending.pop_front() {
                        return Some((Ok(outcome), (batches, pending)));
                    }
                    let (volume_id, link_ids) = batches.pop_front()?;
                    let path = action.path(&volume_id);
                    let body = MultipleLinksRequest {
                        link_ids: &link_ids,
                    };
                    let response: Result<AggregateLinksResponse> = match action {
                        NodeAction::Restore => self.http.put(&path, &body).await,
                        NodeAction::Trash | NodeAction::Delete => {
                            self.http.post(&path, &body).await
                        }
                    };
                    match response {
                        Ok(response) => {
                            for (link_id, outcome) in aggregate_outcomes(response) {
                                let uid = NodeUid::new(volume_id.clone(), link_id);
                                // The cached node still says where it was.
                                if outcome.is_ok() {
                                    self.forget_changed_node(&uid).await;
                                }
                                pending.push_back((uid, outcome));
                            }
                        }
                        // A request that never produced an envelope says nothing
                        // about its nodes: report it and stop.
                        Err(e) => return Some((Err(e), (VecDeque::new(), VecDeque::new()))),
                    }
                }
            },
        )
    }

    /// Permanently empty the main volume's trash. Mirrors C#
    /// `TrashApiClient.EmptyAsync` (`DELETE volumes/{vid}/trash`).
    ///
    /// **The empty is asynchronous.** The server answers HTTP 202 and deletes
    /// in the background, so a listing right after can still show some of the
    /// links.
    pub async fn empty_trash(&self) -> Result<()> {
        let mut timer = self.telemetry.start("empty_trash");
        let volume_id = self.main_volume_id().await?;
        let path = format!("volumes/{volume_id}/trash");
        let result: Result<proton_sdk::api::ApiResponse> = self.http.delete(&path).await;
        match result {
            Ok(_) => {}
            // HTTP 202 carries an envelope whose code is not `1000`, which the
            // generic response parser reports as an error. The server accepted
            // the request, so it is a success (same as `restore_revision`).
            Err(ProtonError::Api(e)) if e.http_status == 202 => {}
            Err(e) => return Err(e),
        }
        timer.success();
        Ok(())
    }
}

/// Group node uids by volume, preserving order, so each volume's links are
/// batched into a single request family (C# groups by `VolumeId`).
pub(super) fn group_by_volume(uids: &[NodeUid]) -> Vec<(VolumeId, Vec<LinkId>)> {
    let mut groups: Vec<(VolumeId, Vec<LinkId>)> = Vec::new();
    for uid in uids {
        match groups.iter_mut().find(|(vid, _)| *vid == uid.volume_id) {
            Some((_, link_ids)) => link_ids.push(uid.link_id.clone()),
            None => groups.push((uid.volume_id.clone(), vec![uid.link_id.clone()])),
        }
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::{NodeAction, TRASH_PAGE_SIZE, TrashPages};
    use proton_sdk::ids::{LinkId, VolumeId};

    fn trash_page(from: usize, count: usize) -> Vec<LinkId> {
        (from..from + count)
            .map(|i| LinkId::new(format!("link-{i}")))
            .collect()
    }

    #[test]
    fn trash_paging_stops_on_a_short_page() {
        let mut pages = TrashPages::default();
        assert!(pages.push(trash_page(0, TRASH_PAGE_SIZE)));
        assert!(!pages.push(trash_page(TRASH_PAGE_SIZE, 3)));
        assert_eq!(pages.links.len(), TRASH_PAGE_SIZE + 3);
    }

    #[test]
    fn trash_paging_stops_when_a_full_page_repeats() {
        let mut pages = TrashPages::default();
        assert!(pages.push(trash_page(0, TRASH_PAGE_SIZE)));
        assert!(!pages.push(trash_page(0, TRASH_PAGE_SIZE)));
        assert_eq!(pages.links.len(), TRASH_PAGE_SIZE);
    }

    #[test]
    fn trash_paging_keeps_each_link_once() {
        let mut pages = TrashPages::default();
        assert!(pages.push(trash_page(0, TRASH_PAGE_SIZE)));
        assert!(pages.push(trash_page(10, TRASH_PAGE_SIZE)));
        assert_eq!(pages.links.len(), TRASH_PAGE_SIZE + 10);
    }

    #[test]
    fn node_action_routes_match_upstream() {
        let volume = VolumeId::new("vol-1");
        assert_eq!(
            NodeAction::Trash.path(&volume),
            "v2/volumes/vol-1/trash_multiple"
        );
        assert_eq!(
            NodeAction::Restore.path(&volume),
            "v2/volumes/vol-1/trash/restore_multiple"
        );
        assert_eq!(
            NodeAction::Delete.path(&volume),
            "v2/volumes/vol-1/trash/delete_multiple"
        );
    }
}
