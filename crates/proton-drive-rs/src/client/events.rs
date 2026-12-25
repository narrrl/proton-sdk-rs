//! The volume event feed and what an event makes stale.

use proton_sdk::api::ResponseCode;
use proton_sdk::error::{ProtonApiError, ProtonError, Result};
use proton_sdk::ids::{DriveEventId, NodeUid, VolumeId};

use super::ProtonDriveClient;
use crate::dtos::{
    AccountEventResponse, LatestAccountEventResponse, LatestVolumeEventResponse, VolumeEventDto,
    VolumeEventListResponse,
};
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
    /// - when the volume is gone or closed to us, the last event is
    ///   [`DriveEvent::ScopeAccessLost`]; stop polling the scope then.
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
            let page: VolumeEventListResponse = match self.http.get(&path).await {
                Ok(page) => page,
                Err(ProtonError::Api(error)) if means_access_lost(&error) => {
                    tracing::info!(%volume_id, code = ?error.code, "volume events are no longer accessible");
                    events.push(DriveEvent::ScopeAccessLost { id: cursor });
                    break;
                }
                Err(error) => return Err(error),
            };
            // After the page's own events, so that a consumer which stops
            // halfway does not store a cursor past the ones it missed.
            let convertible = convertible_invitations(volume_id, &page);

            if page.refresh_required {
                events.push(DriveEvent::ContinuityLost {
                    id: page.last_event_id,
                });
                events.extend(convertible);
                break;
            }

            if page.events.is_empty() {
                if page.last_event_id != cursor {
                    events.push(DriveEvent::CursorAdvanced {
                        id: page.last_event_id,
                    });
                }
                events.extend(convertible);
                break;
            }

            for event in &page.events {
                events.push(to_drive_event(volume_id, event)?);
            }
            events.extend(convertible);

            if !page.more_entries_exist {
                break;
            }
            cursor = page.last_event_id;
        }

        Ok(events)
    }

    /// Enumerate the account's own events from `cursor`: whether something was
    /// shared with this account or taken away from it.
    ///
    /// No volume's feed says so. The cursor belongs to this feed alone; seed it
    /// with `None` like [`enumerate_events`](Self::enumerate_events). Yields at
    /// most one event: [`DriveEvent::SharedWithMeUpdated`] when the list of
    /// shared items should be read again, [`DriveEvent::CursorAdvanced`] when
    /// only the cursor moved.
    ///
    /// Ported from TS `CoreEventManager` (`GET core/v4/events/latest`, `GET
    /// core/v5/events/{id}`). Several clients of one account do not take events
    /// away from each other.
    pub async fn enumerate_account_events(
        &self,
        cursor: Option<&DriveEventId>,
    ) -> Result<Vec<DriveEvent>> {
        let http = self.http.with_base_route("");
        let Some(start) = cursor else {
            let latest: LatestAccountEventResponse = http.get("core/v4/events/latest").await?;
            return Ok(vec![DriveEvent::CursorAdvanced {
                id: latest.event_id,
            }]);
        };

        let mut cursor = start.clone();
        let mut changed = false;
        loop {
            let page: AccountEventResponse = http.get(&format!("core/v5/events/{cursor}")).await?;
            changed |= page.refresh != 0
                || page
                    .drive_share_refresh
                    .is_some_and(|refresh| refresh.action == Some(2));
            // A feed that says there is more without moving on would never end.
            let moved = page.event_id != cursor;
            cursor = page.event_id;
            if page.more == 0 || !moved {
                break;
            }
        }

        Ok(if changed {
            vec![DriveEvent::SharedWithMeUpdated { id: cursor }]
        } else if cursor != *start {
            vec![DriveEvent::CursorAdvanced { id: cursor }]
        } else {
            Vec::new()
        })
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
    /// - `SharedWithMeUpdated`: clear context mappings and the list of shares
    ///   granted to us because foreign-share access may have changed. Cursor-only
    ///   events invalidate nothing.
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
                let mut cache = self.cache.lock().await;
                cache.context_share_ids.clear();
                cache.shared_with_me_shares = None;
            }
            DriveEvent::CursorAdvanced { .. }
            | DriveEvent::ExternalInvitationsConvertible { .. } => {}
        }
        Ok(())
    }
}

/// Whether the server refuses a volume's events because the volume is gone or no
/// longer open to us, rather than for a reason that may pass. C#
/// `VolumeOperations.ErrorMeansAccessLost`.
fn means_access_lost(error: &ProtonApiError) -> bool {
    error.http_status == 422
        && matches!(
            error.code,
            ResponseCode::NotEnoughPermissions | ResponseCode::DoesNotExist
        )
}

/// The page's external invitations that can be converted, as an event.
fn convertible_invitations(
    volume_id: &VolumeId,
    page: &VolumeEventListResponse,
) -> Option<DriveEvent> {
    if page.convertible_external_invitations.is_empty() {
        return None;
    }
    Some(DriveEvent::ExternalInvitationsConvertible {
        id: page.last_event_id.clone(),
        node_uids: page
            .convertible_external_invitations
            .iter()
            .map(|item| NodeUid::new(volume_id.clone(), item.link_id.clone()))
            .collect(),
    })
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
    use crate::client::test_server::client_answering;
    use crate::dtos::{VolumeEventDto, VolumeEventLinkDto};
    use crate::events::DriveEventScopeId;
    use proton_sdk::ids::{DriveEventId, LinkId, VolumeId};
    use serde_json::json;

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

    fn scope() -> DriveEventScopeId {
        DriveEventScopeId::new(VolumeId::new("vol"))
    }

    /// Lost access is an event, so that a poller can stop; every other refusal
    /// stays an error, so that it tries again.
    #[tokio::test]
    async fn a_closed_volume_is_reported_as_lost_access() {
        let cursor = DriveEventId::new("evt-7");
        for code in [2011, 2501] {
            let (client, _) =
                client_answering(move |_| (422, json!({ "Code": code, "Error": "no" }))).await;
            let events = client
                .enumerate_events(&scope(), Some(&cursor))
                .await
                .unwrap();
            assert!(
                matches!(&events[..], [DriveEvent::ScopeAccessLost { id }] if *id == cursor),
                "{events:?}"
            );
        }
        for (status, code) in [(422, 2000), (403, 2011), (503, 2501)] {
            let (client, _) =
                client_answering(move |_| (status, json!({ "Code": code, "Error": "no" }))).await;
            let events = client.enumerate_events(&scope(), Some(&cursor)).await;
            assert!(events.is_err(), "{status} {code}: {events:?}");
        }
    }

    /// The events read before access was lost are still delivered, and the
    /// cursor is the one the refused request asked from.
    #[tokio::test]
    async fn events_before_the_loss_are_kept() {
        let (client, _) = client_answering(|line| {
            if line.contains("/events/evt-1 ") {
                let event = json!({
                    "EventID": "evt-2", "EventType": 0, "Link": { "LinkID": "gone" }
                });
                let page = json!({
                    "Code": 1000, "EventID": "evt-2", "Events": [event],
                    "More": true, "Refresh": false
                });
                (200, page)
            } else {
                (422, json!({ "Code": 2501, "Error": "no" }))
            }
        })
        .await;
        let events = client
            .enumerate_events(&scope(), Some(&DriveEventId::new("evt-1")))
            .await
            .unwrap();
        assert!(
            matches!(
                &events[..],
                [DriveEvent::NodeDeleted { .. }, DriveEvent::ScopeAccessLost { id }]
                    if id.as_str() == "evt-2"
            ),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn convertible_invitations_come_after_the_page_they_were_on() {
        let (client, _) = client_answering(|_| {
            let event = json!({
                "EventID": "evt-2", "EventType": 3,
                "Link": { "LinkID": "node", "ParentLinkID": "root" }
            });
            let page = json!({
                "Code": 1000, "EventID": "evt-2", "Events": [event], "More": false,
                "Refresh": false, "ConvertibleExternalInvitations": [{ "LinkID": "node" }]
            });
            (200, page)
        })
        .await;
        let events = client
            .enumerate_events(&scope(), Some(&DriveEventId::new("evt-1")))
            .await
            .unwrap();
        let [
            DriveEvent::NodeUpdated { node_uid, .. },
            DriveEvent::ExternalInvitationsConvertible { id, node_uids },
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(id.as_str(), "evt-2");
        assert_eq!(node_uids, std::slice::from_ref(node_uid));
    }

    #[tokio::test]
    async fn the_account_feed_says_when_shares_changed() {
        let (client, seen) = client_answering(|line| {
            let body = if line.contains("core/v4/events/latest") {
                json!({ "Code": 1000, "EventID": "a" })
            } else if line.contains("core/v5/events/a ") {
                json!({
                    "Code": 1000, "EventID": "b", "Refresh": 0, "More": 1,
                    "DriveShareRefresh": { "Action": 2 }
                })
            } else {
                json!({ "Code": 1000, "EventID": "c", "Refresh": 0, "More": 0 })
            };
            (200, body)
        })
        .await;

        let seed = client.enumerate_account_events(None).await.unwrap();
        let [DriveEvent::CursorAdvanced { id }] = &seed[..] else {
            panic!("{seed:?}");
        };
        // The change was on the first of two pages; the cursor is the last's.
        let changed = client.enumerate_account_events(Some(id)).await.unwrap();
        let [DriveEvent::SharedWithMeUpdated { id }] = &changed[..] else {
            panic!("{changed:?}");
        };
        assert_eq!(id.as_str(), "c");
        assert!(
            client
                .enumerate_account_events(Some(id))
                .await
                .unwrap()
                .is_empty()
        );
        // The account's routes are not below `drive/`.
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .all(|line| line.starts_with("GET /core/")),
            "{seen:?}"
        );
    }

    #[test]
    fn rejects_unknown_event_type() {
        let vid = VolumeId::new("vol-1");
        assert!(to_drive_event(&vid, &event(99, None)).is_err());
    }
}
