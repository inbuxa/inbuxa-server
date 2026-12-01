/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! inbuxa: which legal holds cover an account (audit-hold-lock spec, LH-2,
//! LH-11), for the paths that destroy data. Read from the store every time,
//! not cached: a hold placed on one node must bind every node at once, and
//! there are few holds.

use crate::Server;
use ahash::AHashMap;
use inbuxa_features::undelete::data::{self as undelete_data, KeptAccount};
use inbuxa_features::{
    hold::{self, HELD_UNTIL, Hold, Keeping, Member, is_held_until},
    undelete::records,
};
use registry::{
    pickle::PickledStream,
    schema::{
        prelude::{ObjectInner, ObjectType},
        structs::ArchivedItem,
    },
};
use store::{registry::RegistryQuery, write::now};
use trc::AddContext;
use types::id::Id;

/// The grace a released item gets at least (LH-10): a release made in error
/// can be undone by placing a new hold within it.
const RELEASE_GRACE: u64 = 30 * 86_400;

/// What a settle pass changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Settled {
    pub frozen: usize,
    pub released: usize,
    /// Deleted accounts kept by a hold, or let go by a release (LH-8, LH-10).
    pub accounts_frozen: usize,
    pub accounts_released: usize,
}

/// What one hold keeps (LH-9).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HoldSummary {
    pub accounts: u64,
    pub items: u64,
    pub size: u64,
}

/// A kept account as it was when deleted, for a hold's scope: its record
/// still names its domain, groups and tenant.
pub fn kept_member(account_id: u32, kept: &KeptAccount) -> Member {
    PickledStream::new(&kept.record)
        .and_then(|mut stream| ObjectInner::unpickle(ObjectType::Account, &mut stream))
        .and_then(|inner| Member::of(account_id, &inner))
        .unwrap_or(Member {
            account: account_id,
            ..Default::default()
        })
}

/// An account lookup's result, with "no such account" as None. Every other
/// error, such as a store that can't be read, is passed on: a hold check that
/// can't tell must stop what it guards, never read as "no holds".
fn existing<T>(result: trc::Result<T>) -> trc::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.matches(trc::EventType::Auth(trc::AuthEvent::Error)) => Ok(None),
        Err(err) => Err(err.caused_by(trc::location!())),
    }
}

impl Server {
    /// What decides whether a hold reaches a live account; None if it's gone.
    /// An error if the account can't be read.
    pub async fn member_of(&self, account_id: u32) -> trc::Result<Option<Member>> {
        let Some(account) = existing(self.account(account_id).await)? else {
            return Ok(None);
        };
        let mut domains = account
            .addresses
            .iter()
            .map(|address| address.domain_id)
            .collect::<Vec<_>>();
        domains.sort_unstable();
        domains.dedup();
        Ok(Some(Member {
            account: account_id,
            domains,
            groups: account.id_member_of.iter().copied().collect(),
            tenant: account.id_tenant,
        }))
    }

    /// LH-9, the console's "what's held": per active hold, the accounts it
    /// covers now (deleted ones it keeps included), and the archived items
    /// it keeps with their size. One pass over accounts and archive.
    pub async fn hold_summaries(&self) -> trc::Result<AHashMap<u32, HoldSummary>> {
        let data = self.store();
        let registry = self.registry();
        let holds = hold::active(data).await?;
        let mut summaries: AHashMap<u32, HoldSummary> = holds
            .iter()
            .map(|h| (h.id, HoldSummary::default()))
            .collect();
        if holds.is_empty() {
            return Ok(summaries);
        }
        let mut members: AHashMap<u32, Member> = AHashMap::new();
        for id in registry
            .query::<Vec<Id>>(RegistryQuery::new(ObjectType::Account))
            .await
            .caused_by(trc::location!())?
        {
            if let Some(member) = self.member_of(id.document_id()).await? {
                members.insert(id.document_id(), member);
            }
        }
        for (account_id, kept) in undelete_data::kept_accounts(data).await? {
            members.insert(account_id, kept_member(account_id, &kept));
        }
        for member in members.values() {
            for hold in holds.iter().filter(|h| h.scope.covers(member)) {
                summaries.entry(hold.id).or_default().accounts += 1;
            }
        }
        for id in records::all(data, registry).await? {
            let Some(item) = registry.object::<ArchivedItem>(id).await? else {
                continue;
            };
            if !is_held_until(item.archived_until().timestamp().max(0) as u64) {
                continue;
            }
            let Some(member) = members.get(&item.account_id().document_id()) else {
                continue;
            };
            let size = match &item {
                ArchivedItem::Email(email) => email.size,
                ArchivedItem::FileNode(_) => match undelete_data::extra(data, id).await? {
                    Some(inbuxa_features::undelete::data::Extra::FileNode { size, .. }) => {
                        size as u64
                    }
                    _ => 0,
                },
                _ => 0,
            };
            for hold in holds.iter().filter(|h| h.scope.covers(member)) {
                let summary = summaries.entry(hold.id).or_default();
                summary.items += 1;
                summary.size += size;
            }
        }
        Ok(summaries)
    }

    /// The active holds covering `account_id`, through its own name, its
    /// addresses' domains, its groups or its tenant. Empty for an account
    /// that no longer exists: a deleted one is kept by LH-8's own check. An
    /// error, never empty, if the account can't be read: the paths that
    /// destroy data then stop instead of treating it as unheld.
    pub async fn holds_on(&self, account_id: u32) -> trc::Result<Vec<Hold>> {
        match self.member_of(account_id).await? {
            Some(member) => hold::covering(self.store(), &member).await,
            None => Ok(Vec::new()),
        }
    }

    /// How `account_id`'s deleted items are kept: its holds' ranges and the
    /// undelete period in force now (LH-4, UD-6a).
    pub async fn keeping(&self, account_id: u32) -> trc::Result<Keeping> {
        let retention = inbuxa_features::undelete::settings::retention(self.registry())
            .await?
            .items;
        Ok(Keeping::new(retention, &self.holds_on(account_id).await?))
    }

    /// LH-6, LH-10, LH-11: brings the whole archive in line with the active
    /// holds. An archived item a hold covers is frozen (no deadline), its
    /// old deadline noted; a frozen one no hold covers any more gets that
    /// deadline back, or release plus 30 days if later. Run after every
    /// change to a hold; it changes nothing twice.
    pub async fn settle_archive(&self) -> trc::Result<Settled> {
        let data = self.store();
        let registry = self.registry();
        let any_active = !hold::active(data).await?.is_empty();
        let now = now();
        let mut keeping: AHashMap<u32, Option<Keeping>> = AHashMap::new();
        let mut settled = Settled::default();
        // LH-8: the accounts undelete still keeps after deletion. A gone account
        // can't be looked up to find its domain or tenant, so its kept record
        // carries them; its archived items have to follow the holds all the same.
        let kept_items_retention = inbuxa_features::undelete::settings::retention(registry)
            .await?
            .items;
        let kept_accounts: AHashMap<u32, KeptAccount> = undelete_data::kept_accounts(data)
            .await?
            .into_iter()
            .collect();
        for id in records::all(data, registry).await? {
            let Some(item) = registry.object::<ArchivedItem>(id).await? else {
                continue;
            };
            let account_id = item.account_id().document_id();
            if !keeping.contains_key(&account_id) {
                let known = existing(self.account(account_id).await)?.is_some();
                let value = if known {
                    Some(self.keeping(account_id).await?)
                } else if let Some(kept) = kept_accounts.get(&account_id) {
                    // Gone but kept by undelete: follow the holds through the
                    // domain and tenant the kept record carries, so its items
                    // freeze and release just like a live account's (LH-8).
                    let ranges = hold::covering(data, &kept_member(account_id, kept)).await?;
                    Some(Keeping::new(kept_items_retention, &ranges))
                } else {
                    // Gone and not kept: leave items as they are. The None
                    // branch below releases them once no hold is active.
                    None
                };
                keeping.insert(account_id, value);
            }
            let until = item.archived_until().timestamp().max(0) as u64;
            let held = is_held_until(until);
            let covered = match keeping.get(&account_id).and_then(Option::as_ref) {
                Some(keeping) => match &item {
                    ArchivedItem::Email(email) => {
                        keeping.covers(Some(email.received_at.timestamp().max(0) as u64))
                    }
                    ArchivedItem::CalendarEvent(event) => {
                        keeping.covers_event(event.start_time.map(|t| t.timestamp().max(0) as u64))
                    }
                    _ => keeping.covers(None),
                },
                // Gone: release only once no hold is active anywhere
                None => held && any_active,
            };
            if covered && !held {
                hold::set_original_deadline(data, id.id(), Some(until)).await?;
                records::set_deadline(data, registry, id, &item, HELD_UNTIL).await?;
                settled.frozen += 1;
            } else if !covered && held {
                let original = hold::original_deadline(data, id.id()).await?.unwrap_or(0);
                records::set_deadline(data, registry, id, &item, original.max(now + RELEASE_GRACE))
                    .await?;
                hold::set_original_deadline(data, id.id(), None).await?;
                settled.released += 1;
            }
        }

        // LH-8, LH-10: deleted accounts kept by undelete follow the holds
        // too. Their DestroyAccount task defers itself while they're kept.
        let retention = inbuxa_features::undelete::settings::retention(registry)
            .await?
            .accounts;
        for (account_id, mut kept) in undelete_data::kept_accounts(data).await? {
            let covered = !hold::covering(data, &kept_member(account_id, &kept))
                .await?
                .is_empty();
            let held = is_held_until(kept.kept_until);
            let until = if covered && !held {
                settled.accounts_frozen += 1;
                HELD_UNTIL
            } else if !covered && held {
                settled.accounts_released += 1;
                (kept.deleted_at + retention.unwrap_or(0)).max(now + RELEASE_GRACE)
            } else {
                continue;
            };
            kept.kept_until = until;
            let mut batch = store::write::BatchBuilder::new();
            undelete_data::set_kept_account(&mut batch, account_id, &kept)?;
            data.write(batch.build_all())
                .await
                .caused_by(trc::location!())?;
        }
        Ok(settled)
    }

    /// LH-8: whether a hold covers a deleted account undelete keeps.
    pub async fn is_kept_held(&self, account_id: u32, kept: &KeptAccount) -> trc::Result<bool> {
        Ok(
            !hold::covering(self.store(), &kept_member(account_id, kept))
                .await?
                .is_empty(),
        )
    }

    /// Every account an active hold covers now. Empty, without looking at
    /// accounts, when nothing is held.
    pub async fn held_accounts(&self) -> trc::Result<ahash::AHashSet<u32>> {
        let mut held = ahash::AHashSet::new();
        if hold::active(self.store()).await?.is_empty() {
            return Ok(held);
        }
        for id in self
            .registry()
            .query::<Vec<Id>>(RegistryQuery::new(ObjectType::Account))
            .await
            .caused_by(trc::location!())?
        {
            let account_id = id.document_id();
            if self.is_held(account_id).await? {
                held.insert(account_id);
            }
        }
        // LH-6, AU-7: accounts deleted while undelete keeps them can still be
        // held, through the domain and tenant their kept record carries. They
        // have dropped out of the live-account scan above, so fold them in --
        // otherwise a purge that keeps a held account's records (audit, journal)
        // would drop a deleted-but-held account's, the exact case a hold is for.
        for (account_id, kept) in undelete_data::kept_accounts(self.store()).await? {
            if self.is_kept_held(account_id, &kept).await? {
                held.insert(account_id);
            }
        }
        Ok(held)
    }

    /// Whether any active hold covers `account_id` at all.
    pub async fn is_held(&self, account_id: u32) -> trc::Result<bool> {
        Ok(!self.holds_on(account_id).await?.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::existing;

    #[test]
    fn only_a_missing_account_reads_as_gone() {
        assert_eq!(existing(Ok(7)).unwrap(), Some(7));
        let gone: trc::Result<u32> = Err(trc::AuthEvent::Error
            .into_err()
            .details("Account not found."));
        assert_eq!(existing(gone).unwrap(), None);
        // A store that can't be read is an error, never "no such account"
        let unreadable: trc::Result<u32> = Err(trc::StoreEvent::DataCorruption.into_err());
        assert!(existing(unreadable).is_err());
        let failed: trc::Result<u32> = Err(trc::StoreEvent::UnexpectedError.into_err());
        assert!(existing(failed).is_err());
    }
}
