/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::{Server, cache::invalidate::CacheInvalidationBuilder, ipc::CacheInvalidation};
use ahash::AHashSet;
use registry::{schema::prelude::ObjectType, types::id::ObjectId};
use trc::AddContext;
use types::acl::AclGrant;

/// inbuxa: the accounts whose rights differ between two versions of an
/// item's shares: added, removed, or given other rights.
pub fn changed_grantees(new: &[AclGrant], current: &[AclGrant]) -> Vec<u32> {
    let differs = |a: &AclGrant, others: &[AclGrant]| {
        others
            .iter()
            .find(|b| b.account_id == a.account_id)
            .is_none_or(|b| b.grants != a.grants)
    };
    let mut changed = new
        .iter()
        .filter(|grant| differs(grant, current))
        .chain(current.iter().filter(|grant| differs(grant, new)))
        .map(|grant| grant.account_id)
        .collect::<Vec<_>>();
    changed.sort_unstable();
    changed.dedup();
    changed
}

impl Server {
    /// inbuxa: `grantees` read their rights again. Call it once the shares are
    /// saved: rights read between the two would be the old ones, and stay. A
    /// group's rights are also in the access tokens of its members.
    pub async fn refresh_grantees(&self, grantees: Vec<u32>) -> trc::Result<()> {
        let mut changed = CacheInvalidationBuilder::default();
        for account_id in grantees.into_iter().collect::<AHashSet<_>>() {
            changed.invalidate(CacheInvalidation::AccessToken(account_id));
            match self
                .registry()
                .linked_objects(ObjectId::new(ObjectType::Account, account_id.into()))
                .await
            {
                Ok(linked) => {
                    for member in linked {
                        if member.object() == ObjectType::Account {
                            changed.invalidate(CacheInvalidation::AccessToken(
                                member.id().document_id(),
                            ));
                        }
                    }
                }
                Err(err) => {
                    // Who its members are isn't known: everybody's are dropped
                    trc::error!(err.caused_by(trc::location!()));
                    changed.invalidate(CacheInvalidation::AllAccessTokens);
                }
            }
        }
        self.invalidate_caches(changed)
            .await
            .caused_by(trc::location!())
    }
}

#[cfg(test)]
mod tests {
    use super::changed_grantees;
    use types::acl::{Acl, AclGrant};
    use utils::map::bitmap::Bitmap;

    fn grant(account_id: u32, rights: &[Acl]) -> AclGrant {
        AclGrant {
            account_id,
            grants: Bitmap::from_iter(rights.iter().copied()),
        }
    }

    #[test]
    fn grantees_whose_rights_change() {
        let current = [
            grant(1, &[Acl::Read]),
            grant(2, &[Acl::Read, Acl::Share]),
            grant(3, &[Acl::Read]),
        ];
        let new = [
            grant(3, &[Acl::Read]),
            grant(2, &[Acl::Read]),
            grant(4, &[Acl::Read]),
        ];
        assert_eq!(changed_grantees(&new, &current), [1, 2, 4]);
        assert_eq!(changed_grantees(&new, &[]), [2, 3, 4]);
        assert!(changed_grantees(&current, &current).is_empty());
    }
}
