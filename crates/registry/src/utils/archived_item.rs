/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::schema::prelude::{ArchivedItem, UTCDateTime};
use types::{blob::BlobId, id::Id};

impl ArchivedItem {
    pub fn account_id(&self) -> Id {
        match self {
            ArchivedItem::Email(i) => i.account_id,
            ArchivedItem::FileNode(i) => i.account_id,
            ArchivedItem::CalendarEvent(i) => i.account_id,
            ArchivedItem::ContactCard(i) => i.account_id,
            ArchivedItem::SieveScript(i) => i.account_id,
        }
    }

    pub fn blob_id(&self) -> &BlobId {
        match self {
            ArchivedItem::Email(i) => &i.blob_id,
            ArchivedItem::FileNode(i) => &i.blob_id,
            ArchivedItem::CalendarEvent(i) => &i.blob_id,
            ArchivedItem::ContactCard(i) => &i.blob_id,
            ArchivedItem::SieveScript(i) => &i.blob_id,
        }
    }

    pub fn archived_until(&self) -> UTCDateTime {
        match self {
            ArchivedItem::Email(i) => i.archived_until,
            ArchivedItem::FileNode(i) => i.archived_until,
            ArchivedItem::CalendarEvent(i) => i.archived_until,
            ArchivedItem::ContactCard(i) => i.archived_until,
            ArchivedItem::SieveScript(i) => i.archived_until,
        }
    }

    pub fn created_at(&self) -> UTCDateTime {
        match self {
            ArchivedItem::Email(i) => i.received_at,
            ArchivedItem::FileNode(i) => i.created_at,
            ArchivedItem::CalendarEvent(i) => i.created_at,
            ArchivedItem::ContactCard(i) => i.created_at,
            ArchivedItem::SieveScript(i) => i.created_at,
        }
    }

    pub fn set_account_id(&mut self, value: Id) {
        match self {
            ArchivedItem::Email(i) => i.account_id = value,
            ArchivedItem::FileNode(i) => i.account_id = value,
            ArchivedItem::CalendarEvent(i) => i.account_id = value,
            ArchivedItem::ContactCard(i) => i.account_id = value,
            ArchivedItem::SieveScript(i) => i.account_id = value,
        }
    }

    pub fn set_archived_until(&mut self, value: UTCDateTime) {
        match self {
            ArchivedItem::Email(i) => i.archived_until = value,
            ArchivedItem::FileNode(i) => i.archived_until = value,
            ArchivedItem::CalendarEvent(i) => i.archived_until = value,
            ArchivedItem::ContactCard(i) => i.archived_until = value,
            ArchivedItem::SieveScript(i) => i.archived_until = value,
        }
    }

    pub fn into_blob_id(self) -> BlobId {
        match self {
            ArchivedItem::Email(i) => i.blob_id,
            ArchivedItem::FileNode(i) => i.blob_id,
            ArchivedItem::CalendarEvent(i) => i.blob_id,
            ArchivedItem::ContactCard(i) => i.blob_id,
            ArchivedItem::SieveScript(i) => i.blob_id,
        }
    }
}
