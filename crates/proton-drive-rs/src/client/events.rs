//! The volume event feed and what an event makes stale.

use proton_sdk::error::{ProtonError, Result};
use proton_sdk::ids::{DriveEventId, NodeUid, VolumeId};

use super::ProtonDriveClient;
use crate::dtos::{LatestVolumeEventResponse, VolumeEventDto, VolumeEventListResponse};
use crate::events::{DriveEvent, DriveEventScopeId};

impl ProtonDriveClient {
    /// The latest event id for a volume — the cursor seed for incremental sync.
    ///
    /// C# `VolumesApiClient.GetLatestEventAsync` (`GET volumes/{vid}/events/latest`).
    pub async fn latest_event_id(&self, volume_id: &VolumeId) -> Result<DriveEventId> {
        let path = format!("volumes/{volume_id}/events/latest");
        let response: LatestVolumeEventResponse = self.http.get(&path).await?;
        Ok(response.event_id)
    }

    /// Enumerate volume events from `cursor`, draining every page.
    ///
    /// Mirrors C# `VolumeOperations.EnumerateEventsAsync`:
    /// - `cursor == None` seeds the stream: returns a single
    ///   [`DriveEvent::CursorAdvanced`] carrying the latest event id; the caller
    ///   persists it and passes it as `cursor` next time.
    /// - otherwise pages `GET v2/volumes/{vid}/events/{cursor}` until `More` is
    ///   false. A `Refresh` page yields a terminal [`DriveEvent::ContinuityLost`]
    ///   (caller must resync). An empty page only emits
    ///   [`DriveEvent::CursorAdvanced`] when the server cursor moved.
    ///
    /// `scope` identifies the event scope (a node's tree, via
    /// [`Node::tree_event_scope_id`](crate::Node::tree_event_scope_id)); C# takes
    /// the same `DriveEventScopeId`. The caller persists the last returned
    /// event's [`id`](DriveEvent::id) as the next cursor.
    pub async fn enumerate_events(
        &self,
        scope: &DriveEventScopeId,
        cursor: Option<&DriveEventId>,
    ) -> Result<Vec<DriveEvent>> {
        let volume_id = scope.volume_id();
        let mut cursor = match cursor {
            Some(cursor) => cursor.clone(),
            None => {
                let id = self.latest_event_id(volume_id).await?;
                return Ok(vec![DriveEvent::CursorAdvanced { id }]);
            }
        };

        let mut events = Vec::new();
        loop {
            let path = format!("v2/volumes/{volume_id}/events/{cursor}");
            let page: VolumeEventListResponse = self.http.get(&path).await?;

            if page.refresh_required {
                events.push(DriveEvent::ContinuityLost {
                    id: page.last_event_id,
                });
                break;
            }

            if page.events.is_empty() {
                if page.last_event_id != cursor {
                    events.push(DriveEvent::CursorAdvanced {
                        id: page.last_event_id,
                    });
                }
                break;
            }

            for event in &page.events {
                events.push(to_drive_event(volume_id, event)?);
            }

            if !page.more_entries_exist {
                break;
            }
            cursor = page.last_event_id;
        }

        Ok(events)
    }

    /// Drop any cached state that a remote event may have invalidated.
    ///
    /// The in-memory `DriveCache::folder_keys` and the persistable
    /// [`DriveEntityCache`](crate::DriveEntityCache) are populated on read and otherwise never expire, so
    /// a node moved, renamed or re-keyed by another client would be served from a
    /// stale entry forever (the leak/staleness called out as SDK plan #9). An
    /// event consumer — e.g. [`EventManager`](crate::EventManager) — calls this
    /// per event so those caches converge on the server.
    ///
    /// - `NodeUpdated`: forget the node's own folder key and entity-cache entry,
    ///   and clear all context-share mappings. A move can change the context of
    ///   the node's whole subtree, while the event names only the moved root.
    /// - `NodeDeleted`: forget the node's own folder key and entity-cache entry,
    ///   and clear context-share mappings because descendants may also be gone.
    /// - `ContinuityLost` / `ScopeAccessLost`: the cursor gap means we cannot know
    ///   what changed, so drop every folder key and clear the entity cache.
    /// - `SharedWithMeUpdated`: clear context mappings because foreign-share
    ///   access may have changed. Cursor-only events invalidate nothing.
    pub async fn invalidate_caches_for_event(&self, event: &DriveEvent) -> Result<()> {
        match event {
            DriveEvent::NodeUpdated { node_uid, .. } => {
                {
                    let mut cache = self.cache.lock().await;
                    cache.folder_keys.pop(node_uid);
                    cache.folder_hash_keys.pop(node_uid);
                    cache.thumbnail_targets.pop(node_uid);
                }
                {
                    let _context_guard = self.context_share_gate.write().await;
                    self.cache.lock().await.context_share_ids.clear();
                }
                self.entities.remove_node(node_uid).await?;
            }
            DriveEvent::NodeDeleted { node_uid, .. } => {
                {
                    let mut cache = self.cache.lock().await;
                    cache.folder_keys.pop(node_uid);
                    cache.folder_hash_keys.pop(node_uid);
                    cache.thumbnail_targets.pop(node_uid);
                }
                {
                    let _context_guard = self.context_share_gate.write().await;
                    self.cache.lock().await.context_share_ids.clear();
                }
                self.entities.remove_node(node_uid).await?;
            }
            DriveEvent::ContinuityLost { .. } | DriveEvent::ScopeAccessLost { .. } => {
                {
                    let mut cache = self.cache.lock().await;
                    cache.folder_keys.clear();
                    cache.folder_hash_keys.clear();
                    cache.thumbnail_targets.clear();
                }
                {
                    let _context_guard = self.context_share_gate.write().await;
                    self.cache.lock().await.context_share_ids.clear();
                }
                self.entities.clear().await?;
            }
            DriveEvent::SharedWithMeUpdated { .. } => {
                let _context_guard = self.context_share_gate.write().await;
                self.cache.lock().await.context_share_ids.clear();
            }
            DriveEvent::CursorAdvanced { .. } => {}
        }
        Ok(())
    }
}

/// Map a wire `VolumeEventDto` to a public [`DriveEvent`]. C#
/// `VolumeEventDtoExtensions.ToDriveEvent`: Create/Update/UpdateMetadata →
/// `NodeUpdated`, Delete → `NodeDeleted`; any other type is rejected.
fn to_drive_event(volume_id: &VolumeId, event: &VolumeEventDto) -> Result<DriveEvent> {
    let node_uid = NodeUid::new(volume_id.clone(), event.link.id.clone());
    let parent_node_uid = event
        .link
        .parent_id
        .clone()
        .map(|parent| NodeUid::new(volume_id.clone(), parent));

    // VolumeEventType: 0 Delete, 1 Create, 2 Update, 3 UpdateMetadata.
    match event.event_type {
        1..=3 => Ok(DriveEvent::NodeUpdated {
            id: event.id.clone(),
            node_uid,
            parent_node_uid,
            is_trashed: event.link.is_trashed,
            is_shared: event.link.is_shared,
        }),
        0 => Ok(DriveEvent::NodeDeleted {
            id: event.id.clone(),
            node_uid,
            parent_node_uid,
        }),
        other => Err(ProtonError::invalid_operation(format!(
            "unknown volume event type {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::{DriveEvent, to_drive_event};
    use crate::dtos::{VolumeEventDto, VolumeEventLinkDto};
    use proton_sdk::ids::{DriveEventId, LinkId, VolumeId};

    fn event(event_type: i32, parent: Option<&str>) -> VolumeEventDto {
        VolumeEventDto {
            id: DriveEventId::new("evt-1"),
            event_type,
            link: VolumeEventLinkDto {
                id: LinkId::new("link-1"),
                parent_id: parent.map(LinkId::new),
                is_shared: true,
                is_trashed: true,
            },
        }
    }

    #[test]
    fn maps_update_event_to_node_updated() {
        let vid = VolumeId::new("vol-1");
        // 1 = Create, 2 = Update, 3 = UpdateMetadata all map to NodeUpdated.
        for ty in [1, 2, 3] {
            let mapped = to_drive_event(&vid, &event(ty, Some("parent-1"))).unwrap();
            match mapped {
                DriveEvent::NodeUpdated {
                    node_uid,
                    parent_node_uid,
                    is_trashed,
                    is_shared,
                    ..
                } => {
                    assert_eq!(node_uid.link_id, LinkId::new("link-1"));
                    assert_eq!(
                        parent_node_uid.map(|p| p.link_id),
                        Some(LinkId::new("parent-1"))
                    );
                    assert!(is_trashed && is_shared);
                }
                other => panic!("expected NodeUpdated, got {other:?}"),
            }
        }
    }

    #[test]
    fn maps_delete_event_to_node_deleted() {
        let vid = VolumeId::new("vol-1");
        let mapped = to_drive_event(&vid, &event(0, None)).unwrap();
        match mapped {
            DriveEvent::NodeDeleted {
                node_uid,
                parent_node_uid,
                ..
            } => {
                assert_eq!(node_uid.link_id, LinkId::new("link-1"));
                assert!(parent_node_uid.is_none());
            }
            other => panic!("expected NodeDeleted, got {other:?}"),
        }
    }

    #[test]
    fn rejects_unknown_event_type() {
        let vid = VolumeId::new("vol-1");
        assert!(to_drive_event(&vid, &event(99, None)).is_err());
    }
}
