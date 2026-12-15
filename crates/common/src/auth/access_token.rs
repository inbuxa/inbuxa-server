/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::AccessToken;
use crate::{
    Server,
    auth::{
        AccessScope, AccessTo, AccessTokenInner, AccountTenantIds, Permissions, RECOVERY_ADMIN_ID,
        permissions::{BuildPermissions, PermissionsListBuilder},
    },
    network::limiter::{ConcurrencyLimiter, LimiterResult},
};
use ahash::AHasher;
use registry::{
    schema::{
        enums::Permission,
        structs::{self, Account, Roles, UserRoles},
    },
    types::EnumImpl,
};
use std::{
    hash::{Hash, Hasher},
    net::IpAddr,
    sync::Arc,
};
use store::{query::acl::AclQuery, rand, write::now};
use tinyvec::TinyVec;
use trc::{AddContext, StoreEvent};
use types::{acl::Acl, collection::Collection};
use utils::map::bitmap::{Bitmap, BitmapItem};
use xxhash_rust::xxh3;

impl Server {
    /// inbuxa: MA-C: whether people in `owner`'s tenant may share their mail
    /// (the server's switch, narrowed by the tenant's).
    pub async fn mail_sharing_allowed(&self, owner: u32) -> trc::Result<bool> {
        let tenant_id = self
            .account(owner)
            .await
            .ok()
            .and_then(|account| account.id_tenant);
        Ok(
            inbuxa_features::security::sharing_policy::effective_for(self.store(), tenant_id)
                .await
                .caused_by(trc::location!())?
                .mail_sharing,
        )
    }

    /// inbuxa: MA-C: whether `owner`'s mail shares give access now. A locked
    /// account's or shared mailbox's grants are an administrator's and always
    /// do; anyone else's only while their tenant allows mail sharing.
    pub async fn mail_shares_honored(&self, owner: u32) -> trc::Result<bool> {
        if inbuxa_features::lock::get(self.store(), owner)
            .await
            .caused_by(trc::location!())?
            .is_some()
        {
            return Ok(true);
        }
        self.mail_sharing_allowed(owner).await
    }

    async fn build_access_token(
        &self,
        account: Account,
        account_id: u32,
        revision: u64,
        revision_account: u64,
    ) -> trc::Result<AccessTokenInner> {
        let mut token = self
            .build_access_token_inner(account, account_id, revision, revision_account)
            .await?;
        // inbuxa: K-S4: the account's revoked OAuth tokens are cached with
        // it, so revoking one only has to drop this entry on every node
        token.revoked_tokens = self
            .revoked_oauth_tokens(account_id)
            .await
            .caused_by(trc::location!())?;
        Ok(token.update_size())
    }

    async fn build_access_token_inner(
        &self,
        account: Account,
        account_id: u32,
        revision: u64,
        revision_account: u64,
    ) -> trc::Result<AccessTokenInner> {
        // inbuxa: AL-2, AL-5: whether this account is locked, and which
        // locked accounts are handed to it. The token is their cache: every
        // change to a lock invalidates the tokens it touches.
        let lock_kind = inbuxa_features::lock::get(self.store(), account_id)
            .await
            .caused_by(trc::location!())?
            .map(|lock| lock.kind);
        let locked = lock_kind.is_some();
        let shared_mailbox = lock_kind == Some(inbuxa_features::lock::Kind::SharedMailbox);
        let now_secs = now();
        let delegations: Box<[super::Delegation]> =
            inbuxa_features::lock::delegated_to(self.store(), account_id)
                .await
                .caused_by(trc::location!())?
                .into_iter()
                .filter(|(_, delegate, _)| delegate.is_current(now_secs))
                .map(|(locked_id, delegate, kind)| super::Delegation {
                    account_id: locked_id,
                    kind,
                    access: delegate.access,
                    send_as: delegate.send_as,
                    until: delegate.until,
                })
                .collect();
        match account {
            Account::User(account) => {
                let tenant_id = account.member_tenant_id.map(|t| t.id() as u32);
                let permissions = self
                    .effective_permissions(
                        &account.permissions,
                        match &account.roles {
                            UserRoles::User => {
                                self.core.network.security.default_role_ids_user.as_slice()
                            }
                            UserRoles::Admin => {
                                if tenant_id.is_none() {
                                    self.core.network.security.default_role_ids_admin.as_slice()
                                } else {
                                    self.core
                                        .network
                                        .security
                                        .default_role_ids_tenant
                                        .as_slice()
                                }
                            }
                            UserRoles::Custom(custom_roles) => custom_roles.role_ids.as_slice(),
                        },
                        tenant_id,
                    )
                    .await?;

                let member_of = account
                    .member_group_ids
                    .iter()
                    .map(|m| m.id() as u32)
                    .collect::<TinyVec<[u32; 3]>>();
                let mut access_to: Vec<AccessTo> = Vec::new();
                // inbuxa: MA-C: whether an owner's mail shares are honored,
                // looked up once per owner
                let mut mail_shares_honored: Vec<(u32, bool)> = Vec::new();
                for grant_account_id in [account_id].into_iter().chain(member_of.iter().copied()) {
                    for acl_item in self
                        .store()
                        .acl_query(AclQuery::HasAccess { grant_account_id })
                        .await
                        .caused_by(trc::location!())?
                    {
                        if acl_item.to_account_id != account_id
                            && !member_of.contains(&acl_item.to_account_id)
                        {
                            let acl = Bitmap::<Acl>::from(acl_item.permissions);
                            let collection = acl_item.to_collection;
                            if !collection.is_valid() {
                                return Err(trc::StoreEvent::DataCorruption
                                    .ctx(trc::Key::Reason, "Corrupted collection found in ACL key.")
                                    .details(format!("{acl_item:?}"))
                                    .account_id(grant_account_id)
                                    .caused_by(trc::location!()));
                            }

                            // inbuxa: MA-C: a mail share from an account whose
                            // tenant (or server) has mail sharing off gives
                            // nothing while it is off. It stays stored, so it
                            // comes back when sharing does. A lock's and a
                            // shared mailbox's grants are an administrator's,
                            // and always count.
                            if collection == Collection::Mailbox {
                                let owner = acl_item.to_account_id;
                                let honored =
                                    match mail_shares_honored.iter().find(|(id, _)| *id == owner) {
                                        Some((_, honored)) => *honored,
                                        None => {
                                            let honored = self.mail_shares_honored(owner).await?;
                                            mail_shares_honored.push((owner, honored));
                                            honored
                                        }
                                    };
                                if !honored {
                                    continue;
                                }
                            }

                            let mut collections: Bitmap<Collection> = Bitmap::new();
                            if acl.contains(Acl::Read) {
                                collections.insert(collection);
                            }
                            if acl.contains(Acl::ReadItems)
                                && let Some(child_col) = collection.child_collection()
                            {
                                collections.insert(child_col);
                            }

                            if !collections.is_empty() {
                                if let Some(idx) = access_to
                                    .iter()
                                    .position(|a| a.account_id == acl_item.to_account_id)
                                {
                                    access_to[idx].collections.union(&collections);
                                } else {
                                    access_to.push(AccessTo {
                                        account_id: acl_item.to_account_id,
                                        collections,
                                    });
                                }
                            }
                        }
                    }
                }
                // inbuxa: AL-7: a delegate reaches the whole locked account,
                // mail, calendars, contacts and files, even a kind it holds
                // none of yet, so an empty one reads as empty rather than
                // refused. What it may see or change there is still each
                // container's grant.
                for delegation in delegations.iter() {
                    let whole: Bitmap<Collection> = Bitmap::from_iter([
                        Collection::Mailbox,
                        Collection::Email,
                        Collection::Calendar,
                        Collection::CalendarEvent,
                        Collection::AddressBook,
                        Collection::ContactCard,
                        Collection::FileNode,
                    ]);
                    match access_to
                        .iter_mut()
                        .find(|a| a.account_id == delegation.account_id)
                    {
                        Some(entry) => entry.collections.union(&whole),
                        None => access_to.push(AccessTo {
                            account_id: delegation.account_id,
                            collections: whole,
                        }),
                    }
                }

                let now = now();
                let mut credential_version = 0;
                let mut credential_scopes = Vec::with_capacity(account.credentials.len());

                credential_scopes.push(AccessScope::new(permissions.finalize(), u32::MAX));

                for credential in account.credentials {
                    match credential {
                        structs::Credential::Password(credential) => {
                            credential_version = xxh3::xxh3_64(credential.secret.as_bytes()).max(1);

                            if credential.expires_at.is_some() || !credential.allowed_ips.is_empty()
                            {
                                let credential_scope = &mut credential_scopes[0];
                                credential_scope.expires_at = credential
                                    .expires_at
                                    .map(|v| v.timestamp() as u64)
                                    .unwrap_or(u64::MAX);
                                credential_scope.allowed_ips =
                                    credential.allowed_ips.into_inner().into_boxed_slice();
                            }
                        }
                        structs::Credential::ApiKey(credential)
                        | structs::Credential::AppPassword(credential) => {
                            let credential_id = credential.credential_id.document_id();
                            let expires_at = credential
                                .expires_at
                                .map(|v| v.timestamp() as u64)
                                .unwrap_or(u64::MAX);
                            if expires_at > now {
                                let permissions = &credential_scopes[0].permissions;
                                let permissions = match credential.permissions {
                                    structs::CredentialPermissions::Inherit => permissions.clone(),
                                    structs::CredentialPermissions::Disable(list) => {
                                        let mut permissions = permissions.clone();
                                        permissions.clear_many(&Permissions::from_permission(
                                            list.permissions.as_slice(),
                                        ));
                                        permissions
                                    }
                                    structs::CredentialPermissions::Replace(list) => {
                                        let mut replace_permissions = Permissions::from_permission(
                                            list.permissions.as_slice(),
                                        );
                                        replace_permissions.intersection(permissions);
                                        replace_permissions
                                    }
                                };
                                credential_scopes.push(AccessScope {
                                    credential_id,
                                    permissions,
                                    expires_at,
                                    allowed_ips: credential
                                        .allowed_ips
                                        .into_inner()
                                        .into_boxed_slice(),
                                })
                            }
                        }
                    }
                }

                // inbuxa: passkeys spec, PK-15: removing a passkey moves the
                // credential version, as a password change does
                let credential_version = inbuxa_features::passkey::credential_version(
                    credential_version,
                    inbuxa_features::passkey::epoch(self.store(), account_id)
                        .await
                        .caused_by(trc::location!())?,
                );

                Ok(AccessTokenInner {
                    concurrent_imap_requests: self
                        .core
                        .imap
                        .rate_concurrent
                        .map(ConcurrencyLimiter::new),
                    concurrent_http_requests: self
                        .core
                        .jmap
                        .request_max_concurrent
                        .map(ConcurrencyLimiter::new),
                    concurrent_uploads: self
                        .core
                        .jmap
                        .upload_max_concurrent
                        .map(ConcurrencyLimiter::new),
                    obj_size: 0,
                    locked,
                    shared_mailbox,
                    delegations: delegations.clone(),
                    revoked_tokens: Default::default(),
                    revision,
                    revision_account,
                    credential_version,
                    account_id,
                    tenant_id,
                    member_of,
                    access_to: access_to.into_boxed_slice(),
                    scopes: []
                        .into_iter()
                        .chain(credential_scopes.into_iter().map(|mut scope| {
                            // inbuxa: AL-2: no credential of a locked
                            // account authenticates; receiving mail isn't
                            // signing in, so EmailReceive stays
                            if locked {
                                scope.permissions.clear(Permission::Authenticate as usize);
                            }
                            scope
                        }))
                        .collect::<Box<[AccessScope]>>(),
                }
                .update_size())
            }
            Account::Group(account) => {
                let tenant_id = account.member_tenant_id.map(|t| t.id() as u32);
                let permissions = self
                    .effective_permissions(
                        &account.permissions,
                        account.roles.role_ids().unwrap_or(
                            self.core.network.security.default_role_ids_group.as_slice(),
                        ),
                        tenant_id,
                    )
                    .await?;

                Ok(AccessTokenInner {
                    concurrent_imap_requests: self
                        .core
                        .imap
                        .rate_concurrent
                        .map(ConcurrencyLimiter::new),
                    concurrent_http_requests: self
                        .core
                        .jmap
                        .request_max_concurrent
                        .map(ConcurrencyLimiter::new),
                    concurrent_uploads: self
                        .core
                        .jmap
                        .upload_max_concurrent
                        .map(ConcurrencyLimiter::new),
                    obj_size: 0,
                    locked,
                    shared_mailbox,
                    delegations: delegations.clone(),
                    revoked_tokens: Default::default(),
                    revision,
                    revision_account,
                    credential_version: 0,
                    account_id,
                    tenant_id,
                    member_of: Default::default(),
                    access_to: Default::default(),
                    scopes: Box::new([AccessScope::new(permissions.finalize(), u32::MAX)]),
                }
                .update_size())
            }
        }
    }

    pub async fn access_token(&self, account_id: u32) -> trc::Result<Arc<AccessTokenInner>> {
        match self
            .inner
            .cache
            .access_tokens
            .get_value_or_guard_async(&account_id)
            .await
        {
            Ok(token) => {
                trc::event!(
                    Store(StoreEvent::CacheHit),
                    Key = account_id,
                    Collection = "accessToken",
                );

                Ok(token)
            }
            Err(guard) => {
                trc::event!(
                    Store(StoreEvent::CacheMiss),
                    Key = account_id,
                    Collection = "accessToken",
                );

                let mut token: AccessTokenInner = if let Some(account) =
                    self.registry().object::<Account>(account_id.into()).await?
                {
                    let revision = rand::random::<u64>();
                    let revision_account = hash_account(&account);
                    self.build_access_token(account, account_id, revision, revision_account)
                        .await?
                } else if account_id == RECOVERY_ADMIN_ID
                    // inbuxa: only while the recovery administrator exists,
                    // which is in bootstrap and recovery mode (the registry
                    // drops it otherwise); a token minted for it then is no
                    // credential once the server runs normally again
                    && self.registry().recovery_admin().is_some()
                {
                    AccessTokenInner::new_admin()
                } else {
                    return Err(trc::SecurityEvent::Unauthorized
                        .into_err()
                        .details("Account not found")
                        .account_id(account_id)
                        .caused_by(trc::location!()));
                };

                if account_id == RECOVERY_ADMIN_ID {
                    // inbuxa: K-S4: the recovery admin's tokens can be revoked too
                    token.revoked_tokens = self
                        .revoked_oauth_tokens(account_id)
                        .await
                        .caused_by(trc::location!())?;
                    token = token.update_size();
                }
                let token: Arc<AccessTokenInner> = token.into();

                let _ = guard.insert(token.clone());
                Ok(token)
            }
        }
    }

    pub(crate) async fn access_token_from_account(
        &self,
        account_id: u32,
        account: Account,
    ) -> trc::Result<Arc<AccessTokenInner>> {
        let revision_account = hash_account(&account);
        match self
            .inner
            .cache
            .access_tokens
            .get_value_or_guard_async(&account_id)
            .await
        {
            Ok(token) => {
                if token.revision_account == revision_account {
                    trc::event!(
                        Store(StoreEvent::CacheHit),
                        Key = account_id,
                        Collection = "accessToken",
                    );

                    Ok(token)
                } else {
                    // Token is stale, rebuild it
                    trc::event!(
                        Store(StoreEvent::CacheStale),
                        Key = account_id,
                        Collection = "accessToken",
                    );

                    debug_assert!(
                        false,
                        "Token is stale, invalidation should have been triggered"
                    );
                    let revision = rand::random::<u64>();
                    let token: Arc<AccessTokenInner> = self
                        .build_access_token(account, account_id, revision, revision_account)
                        .await?
                        .into();
                    self.inner
                        .cache
                        .access_tokens
                        .update(account_id, token.clone());
                    Ok(token)
                }
            }
            Err(guard) => {
                trc::event!(
                    Store(StoreEvent::CacheMiss),
                    Key = account_id,
                    Collection = "accessToken",
                );

                let revision = rand::random::<u64>();
                let token: Arc<AccessTokenInner> = self
                    .build_access_token(account, account_id, revision, revision_account)
                    .await?
                    .into();
                let _ = guard.insert(token.clone());
                Ok(token)
            }
        }
    }
}

impl Server {
    /// inbuxa: a long-lived session's access token as it stands now. A
    /// session outlives the sign-in that opened it, so this fails once the
    /// bearer token it signed in with expires or is revoked, the account is
    /// locked or removed, its password changes, or the app password or API
    /// key it used goes; and for an impersonation, once the master may no
    /// longer impersonate. The token returned carries the account's current
    /// permissions and shares.
    pub async fn renew_session_token(
        &self,
        signed_in: &AccessToken,
        remote_ip: IpAddr,
    ) -> trc::Result<AccessToken> {
        if signed_in
            .expires_at
            .is_some_and(|expires_at| expires_at <= now())
        {
            return Err(trc::AuthEvent::TokenExpired.into_err());
        }
        let inner = self.access_token(signed_in.account_id()).await?;
        if inner.is_locked() {
            return Err(trc::AuthEvent::Failed
                .into_err()
                .details("Account is locked"));
        }
        if signed_in
            .oauth_token_id
            .is_some_and(|token_id| inner.is_oauth_token_revoked(token_id))
        {
            return Err(trc::AuthEvent::TokenExpired
                .into_err()
                .details("Token revoked"));
        }

        let renewed = if let Some(inbuxa_features::audit::Via::Master { account_id, .. }) =
            signed_in.origin()
        {
            // The impersonated account's own credentials weren't used, so
            // what must still hold is the master's right to sign in as it
            if let Some(master_id) = account_id {
                let master = AccessToken::new(self.access_token(*master_id).await?, remote_ip)?;
                if master.is_locked()
                    || !master.has_permission(Permission::Impersonate)
                    || !master.has_permission(Permission::Authenticate)
                {
                    return Err(trc::SecurityEvent::Unauthorized
                        .into_err()
                        .account_id(*master_id)
                        .details("Impersonation no longer allowed"));
                }
            }
            AccessToken::new_maybe_invalid(inner)
        } else {
            // A session that signed in with an app password or API key ends
            // when that credential goes, which renewing it below checks
            if signed_in.scope_idx == 0
                && inner.credential_version != signed_in.inner.credential_version
            {
                return Err(trc::AuthEvent::TokenExpired
                    .into_err()
                    .details("Credentials changed"));
            }
            AccessToken::renew(inner, signed_in.credential_id(), remote_ip)?
        };

        Ok(renewed
            .with_origin_arc(signed_in.origin_arc())
            .with_expires_at(signed_in.expires_at)
            .with_oauth_token_id(signed_in.oauth_token_id))
    }

    /// inbuxa: as `renew_session_token`, for a session that keeps acting
    /// with the token it signed in with (IMAP, POP3, ManageSieve, an
    /// EventSource stream). It also fails when the account may no longer
    /// sign in or has lost anything the session holds, so the session ends
    /// instead of acting on permissions or shares that are gone.
    pub async fn assert_session_current(
        &self,
        signed_in: &AccessToken,
        remote_ip: IpAddr,
    ) -> trc::Result<()> {
        let current = self.renew_session_token(signed_in, remote_ip).await?;
        if !current.has_permission(Permission::Authenticate) {
            Err(trc::AuthEvent::Failed
                .into_err()
                .account_id(current.account_id())
                .details("Account may no longer sign in"))
        } else if current.has_lost_access_since(signed_in) {
            Err(trc::SecurityEvent::Unauthorized
                .into_err()
                .account_id(current.account_id())
                .details("Permissions or shares changed"))
        } else {
            Ok(())
        }
    }
}

impl AccessToken {
    pub fn new(inner: Arc<AccessTokenInner>, remote_ip: IpAddr) -> trc::Result<Self> {
        AccessToken {
            scope_idx: 0,
            origin: None,
            expires_at: None,
            oauth_token_id: None,
            inner,
        }
        .assert_is_valid(remote_ip)
    }

    pub fn new_maybe_invalid(inner: Arc<AccessTokenInner>) -> Self {
        AccessToken {
            scope_idx: 0,
            origin: None,
            expires_at: None,
            oauth_token_id: None,
            inner,
        }
    }

    pub fn new_scoped(
        inner: Arc<AccessTokenInner>,
        credential_id: u32,
        remote_ip: IpAddr,
    ) -> trc::Result<Self> {
        inner
            .scopes
            .iter()
            .position(|scope| scope.credential_id == credential_id)
            .ok_or_else(|| {
                trc::SecurityEvent::Unauthorized
                    .into_err()
                    .ctx(trc::Key::AccountId, inner.account_id)
                    .ctx(trc::Key::Id, credential_id)
                    .reason("Credential expired or removed.")
            })
            .map(|scope_idx| AccessToken {
                scope_idx,
                inner,
                origin: None,
                expires_at: None,
                oauth_token_id: None,
            })
            .and_then(|token| token.assert_is_valid(remote_ip))
    }

    pub fn renew(
        inner: Arc<AccessTokenInner>,
        credential_id: Option<u32>,
        remote_ip: IpAddr,
    ) -> trc::Result<Self> {
        if let Some(credential_id) = credential_id {
            Self::new_scoped(inner, credential_id, remote_ip)
        } else {
            AccessToken {
                scope_idx: 0,
                origin: None,
                expires_at: None,
                oauth_token_id: None,
                inner,
            }
            .assert_is_valid(remote_ip)
        }
    }

    pub fn state(&self) -> u32 {
        // Hash state
        let mut s = AHasher::default();
        self.inner.member_of.hash(&mut s);
        self.inner.access_to.hash(&mut s);
        s.finish() as u32
    }

    #[inline(always)]
    pub fn account_id(&self) -> u32 {
        self.inner.account_id
    }

    #[inline(always)]
    pub fn tenant_id(&self) -> Option<u32> {
        self.inner.tenant_id
    }

    pub fn secondary_ids(&self) -> impl Iterator<Item = &u32> {
        self.inner
            .member_of
            .iter()
            .chain(self.inner.access_to.iter().map(|a| &a.account_id))
    }

    pub fn member_ids(&self) -> impl Iterator<Item = u32> {
        [self.inner.account_id]
            .into_iter()
            .chain(self.inner.member_of.iter().copied())
    }

    pub fn all_ids(&self) -> impl Iterator<Item = u32> {
        [self.inner.account_id]
            .into_iter()
            .chain(self.inner.member_of.iter().copied())
            .chain(self.inner.access_to.iter().map(|a| a.account_id))
    }

    pub fn all_ids_by_collection(&self, collection: Collection) -> impl Iterator<Item = u32> {
        [self.inner.account_id]
            .into_iter()
            .chain(self.inner.member_of.iter().copied())
            .chain(self.inner.access_to.iter().filter_map(move |a| {
                if a.collections.contains(collection) {
                    Some(a.account_id)
                } else {
                    None
                }
            }))
    }

    pub fn is_member(&self, account_id: u32) -> bool {
        self.inner.account_id == account_id
            || self.inner.member_of.contains(&account_id)
            || self.has_permission(Permission::Impersonate)
    }

    /// inbuxa: AU-1.6: whether the whole account is the token's without
    /// impersonation: its own, or a group's it belongs to. A share doesn't
    /// count. It grants some folders or calendars, not the account, and an
    /// `Impersonate` holder reaches everything else in it unchecked, so
    /// their access to a sharing account is audited too (GHSA-m992-gp7g-wc2j).
    pub fn is_member_directly(&self, account_id: u32) -> bool {
        self.inner.account_id == account_id || self.inner.member_of.contains(&account_id)
    }

    /// inbuxa: #186: an account that shared something with this token and
    /// isn't its own or a group's it belongs to. Reads there go through the
    /// share even for an `Impersonate` holder, so an administrator sees what
    /// was shared with them, with the share's rights, like anyone else.
    /// Writes still follow `is_member`.
    pub fn reads_through_share(&self, account_id: u32) -> bool {
        !self.is_member_directly(account_id)
            && self
                .inner
                .access_to
                .iter()
                .any(|a| a.account_id == account_id)
    }

    /// inbuxa: #186: reads see the whole account (see `reads_through_share`).
    pub fn reads_as_owner(&self, account_id: u32) -> bool {
        self.is_member(account_id) && !self.reads_through_share(account_id)
    }

    /// inbuxa: MA-D0: in the account only because it is a group this token
    /// belongs to. Such a member has the group's mailbox but may not share it
    /// on: who is in a group is an administrator's decision, and a share
    /// would let anyone in.
    pub fn is_group_member_only(&self, account_id: u32) -> bool {
        self.inner.account_id != account_id
            && self.inner.member_of.contains(&account_id)
            && !self.has_permission(Permission::Impersonate)
    }

    pub fn is_account_id(&self, account_id: u32) -> bool {
        self.inner.account_id == account_id
    }

    pub fn personal_id(&self, account_id: u32, collection: Collection) -> u32 {
        let child_collection = collection.child_collection();
        if self.is_account_id(account_id)
            || self.inner.member_of.contains(&account_id)
            || self.inner.access_to.iter().any(|a| {
                a.account_id == account_id
                    && (a.collections.contains(collection)
                        || child_collection.is_some_and(|child| a.collections.contains(child)))
            })
        {
            self.inner.account_id
        } else {
            account_id
        }
    }

    #[inline(always)]
    pub fn has_permission(&self, permission: Permission) -> bool {
        self.inner
            .scopes
            .get(self.scope_idx)
            .is_some_and(|scope| scope.permissions.get(permission as usize))
    }

    pub fn assert_is_valid(self, remote_ip: IpAddr) -> trc::Result<Self> {
        if let Some(scope) = self.inner.scopes.get(self.scope_idx) {
            let has_expired = scope.expires_at <= now();
            let is_valid_ip = scope.allowed_ips.is_empty()
                || scope
                    .allowed_ips
                    .iter()
                    .any(|ip_mask| ip_mask.matches(&remote_ip));

            let mut access_token = self;
            if has_expired {
                if access_token.scope_idx > 0 {
                    return Err(trc::AuthEvent::CredentialExpired
                        .into_err()
                        .ctx(trc::Key::AccountId, access_token.inner.account_id)
                        .reason("Credential expired."));
                } else {
                    trc::event!(
                        Auth(trc::AuthEvent::CredentialExpired),
                        AccountId = access_token.inner.account_id,
                        Reason = "Main credential expired, downgrading permissions.",
                    );
                }

                // Downgrade permissions to allow password change
                let mut scopes = Vec::with_capacity(access_token.inner.scopes.len());
                for (idx, scope) in access_token.inner.scopes.iter().enumerate() {
                    if idx == 0 {
                        let mut permissions = Permissions::new();

                        for permission in [
                            Permission::Authenticate,
                            Permission::AuthenticateWithAlias,
                            Permission::SysAccountPasswordGet,
                            Permission::SysAccountPasswordUpdate,
                            Permission::EmailReceive,
                        ] {
                            if scope.permissions.get(permission as usize) {
                                permissions.set(permission as usize);
                            }
                        }

                        scopes.push(AccessScope {
                            permissions,
                            credential_id: scope.credential_id,
                            expires_at: u64::MAX,
                            allowed_ips: scope.allowed_ips.clone(),
                        });
                    } else {
                        scopes.push(scope.clone());
                    }
                }
                let old_inner = &access_token.inner;
                let inner = AccessTokenInner {
                    scopes: scopes.into_boxed_slice(),
                    account_id: old_inner.account_id,
                    tenant_id: old_inner.tenant_id,
                    member_of: old_inner.member_of.clone(),
                    access_to: old_inner.access_to.clone(),
                    concurrent_http_requests: old_inner.concurrent_http_requests.clone(),
                    concurrent_imap_requests: old_inner.concurrent_imap_requests.clone(),
                    concurrent_uploads: old_inner.concurrent_uploads.clone(),
                    revision_account: old_inner.revision_account,
                    revision: old_inner.revision,
                    credential_version: old_inner.credential_version,
                    obj_size: old_inner.obj_size,
                    locked: old_inner.locked,
                    shared_mailbox: old_inner.shared_mailbox,
                    delegations: old_inner.delegations.clone(),
                    revoked_tokens: old_inner.revoked_tokens.clone(),
                };

                access_token = AccessToken {
                    scope_idx: access_token.scope_idx,
                    origin: access_token.origin.clone(),
                    expires_at: access_token.expires_at,
                    oauth_token_id: access_token.oauth_token_id,
                    inner: Arc::new(inner),
                };
            }

            if is_valid_ip {
                Ok(access_token)
            } else {
                Err(trc::SecurityEvent::IpUnauthorized
                    .into_err()
                    .ctx(trc::Key::AccountId, access_token.inner.account_id)
                    .reason("IP address not allowed."))
            }
        } else {
            Err(trc::SecurityEvent::Unauthorized
                .into_err()
                .ctx(trc::Key::AccountId, self.inner.account_id)
                .reason("Credential not valid."))
        }
    }

    #[inline(always)]
    pub fn credential_id(&self) -> Option<u32> {
        self.inner
            .scopes
            .get(self.scope_idx)
            .map(|scope| scope.credential_id)
    }

    #[inline(always)]
    pub fn revision(&self) -> u64 {
        self.inner.revision
    }

    pub fn assert_has_permissions(self, permissions: &[Permission]) -> trc::Result<Self> {
        for permission in permissions {
            if !self.has_permission(*permission) {
                return Err(trc::SecurityEvent::Unauthorized
                    .into_err()
                    .details(permission.as_str())
                    .account_id(self.account_id()));
            }
        }

        Ok(self)
    }

    pub fn assert_has_permission(self, permission: Permission) -> trc::Result<Self> {
        if self.has_permission(permission) {
            Ok(self)
        } else {
            Err(trc::SecurityEvent::Unauthorized
                .into_err()
                .details(permission.as_str())
                .account_id(self.account_id()))
        }
    }

    /// inbuxa: as `assert_has_permission`, for a permission that decides
    /// whether the account may sign in at all (`authenticate`, or a
    /// protocol's own). It fails as a wrong password does, as a locked
    /// account does (AL-2): the client gets a plain "no" instead of a
    /// dropped connection, and a right password learns nothing (#792).
    /// The missing permission is kept in the reason, for the log.
    pub fn assert_may_sign_in(self, permission: Permission) -> trc::Result<Self> {
        if self.has_permission(permission) {
            Ok(self)
        } else {
            Err(trc::AuthEvent::Failed
                .into_err()
                .account_id(self.account_id())
                .reason(format_args!("Missing permission {}", permission.as_str())))
        }
    }

    pub fn enforce_permission(&self, permission: Permission) -> trc::Result<()> {
        if self.has_permission(permission) {
            Ok(())
        } else {
            Err(trc::SecurityEvent::Unauthorized
                .into_err()
                .details(permission.as_str())
                .account_id(self.account_id()))
        }
    }

    pub fn permissions(&self) -> Vec<Permission> {
        if let Some(scope) = self.inner.scopes.get(self.scope_idx) {
            scope.permissions.build_permissions_list()
        } else {
            vec![]
        }
    }

    #[inline(always)]
    pub fn access_scope(&self) -> Option<&AccessScope> {
        self.inner.scopes.get(self.scope_idx)
    }

    pub(crate) fn permissions_bits(&self) -> &Permissions {
        &self
            .inner
            .scopes
            .get(self.scope_idx)
            .unwrap_or(&self.inner.scopes[0])
            .permissions
    }

    pub fn account_permissions(&self) -> &Permissions {
        &self.inner.scopes[0].permissions
    }

    pub fn is_shared(&self, account_id: u32) -> bool {
        !self.is_member(account_id)
            && self
                .inner
                .access_to
                .iter()
                .any(|a| a.account_id == account_id)
    }

    pub fn shared_accounts(&self, collection: Collection) -> impl Iterator<Item = &u32> {
        self.inner
            .member_of
            .iter()
            .chain(self.inner.access_to.iter().filter_map(move |a| {
                if a.collections.contains(collection) {
                    Some(&a.account_id)
                } else {
                    None
                }
            }))
    }

    pub fn has_access(&self, to_account_id: u32, to_collection: impl Into<Collection>) -> bool {
        let to_collection = to_collection.into();
        self.is_member(to_account_id)
            || self
                .inner
                .access_to
                .iter()
                .any(|a| a.account_id == to_account_id && a.collections.contains(to_collection))
    }

    pub fn has_account_access(&self, to_account_id: u32) -> bool {
        self.is_member(to_account_id)
            || self
                .inner
                .access_to
                .iter()
                .any(|a| a.account_id == to_account_id)
    }

    pub fn is_http_request_allowed(&self) -> LimiterResult {
        self.inner
            .concurrent_http_requests
            .as_ref()
            .map_or(LimiterResult::Disabled, |limiter| limiter.is_allowed())
    }

    pub fn concurrent_http_requests(&self) -> u64 {
        self.inner
            .concurrent_http_requests
            .as_ref()
            .map(|limiter| limiter.max_concurrent())
            .unwrap_or(0)
    }

    pub fn is_imap_request_allowed(&self) -> LimiterResult {
        self.inner
            .concurrent_imap_requests
            .as_ref()
            .map_or(LimiterResult::Disabled, |limiter| limiter.is_allowed())
    }

    pub fn is_upload_allowed(&self) -> LimiterResult {
        self.inner
            .concurrent_uploads
            .as_ref()
            .map_or(LimiterResult::Disabled, |limiter| limiter.is_allowed())
    }

    pub fn concurrent_uploads(&self) -> u64 {
        self.inner
            .concurrent_uploads
            .as_ref()
            .map(|limiter| limiter.max_concurrent())
            .unwrap_or(0)
    }

    pub fn account_tenant_ids(&self) -> AccountTenantIds {
        AccountTenantIds {
            account_id: self.account_id(),
            tenant_id: self.tenant_id(),
        }
    }

    /// inbuxa: AL-2: the account is locked.
    pub fn is_locked(&self) -> bool {
        self.inner.locked
    }

    /// inbuxa: MA-S: the account is a shared mailbox (a lock of that kind).
    pub fn is_shared_mailbox(&self) -> bool {
        self.inner.shared_mailbox
    }

    /// inbuxa: MA-S: this account's delegation into `account_id` is to a
    /// shared mailbox, not a locked account.
    pub fn delegated_shared_mailbox(&self, account_id: u32) -> bool {
        self.delegation(account_id)
            .is_some_and(|d| d.kind == inbuxa_features::lock::Kind::SharedMailbox)
    }

    /// inbuxa: AL-5: this account's delegation into a locked account, if it
    /// has one that hasn't ended.
    /// inbuxa: AL-6, AL-7: a delegate at organize or full, who may add to
    /// the locked account as its owner could, top-level folders included.
    pub fn delegate_may_write(&self, account_id: u32) -> bool {
        self.delegation(account_id)
            .is_some_and(|d| d.access != inbuxa_features::lock::Access::Read)
    }

    /// inbuxa: #643: a member of the shared mailbox `account_id` at the
    /// full level, who manages its filters (sorting only, unless they are
    /// also an administrator).
    pub fn is_full_shared_mailbox_delegate(&self, account_id: u32) -> bool {
        self.delegation(account_id).is_some_and(|d| {
            d.kind == inbuxa_features::lock::Kind::SharedMailbox
                && d.access == inbuxa_features::lock::Access::Full
        })
    }

    /// inbuxa: #643: may read and change the Sieve scripts of `account_id`:
    /// its owner, a group member, an `Impersonate` holder, or a full member
    /// of a shared mailbox.
    pub fn manages_sieve(&self, account_id: u32) -> bool {
        self.is_member(account_id) || self.is_full_shared_mailbox_delegate(account_id)
    }

    pub fn delegation(&self, account_id: u32) -> Option<&super::Delegation> {
        let now = now();
        self.inner
            .delegations
            .iter()
            .find(|d| d.account_id == account_id && d.until.is_none_or(|until| until > now))
    }

    /// inbuxa: AL-5: every current delegation this account holds.
    pub fn delegations(&self) -> impl Iterator<Item = &super::Delegation> {
        let now = now();
        self.inner
            .delegations
            .iter()
            .filter(move |d| d.until.is_none_or(|until| until > now))
    }

    /// inbuxa: how this session signed in (AU-5).
    pub fn origin(&self) -> Option<&inbuxa_features::audit::Via> {
        self.origin.as_deref()
    }

    /// inbuxa: whether this session signed in with an app password or an
    /// API key, which act with that credential's own permissions.
    pub fn is_app_credential(&self) -> bool {
        self.scope_idx > 0
            || matches!(
                self.origin(),
                Some(
                    inbuxa_features::audit::Via::AppPassword { .. }
                        | inbuxa_features::audit::Via::ApiKey { .. }
                )
            )
    }

    /// inbuxa: records how this session signed in (AU-5).
    pub fn with_origin(mut self, origin: inbuxa_features::audit::Via) -> Self {
        self.origin = Some(Arc::new(origin));
        self
    }

    pub fn origin_arc(&self) -> Option<Arc<inbuxa_features::audit::Via>> {
        self.origin.clone()
    }

    /// inbuxa: restores how a cached session signed in (AU-5).
    pub fn with_origin_arc(mut self, origin: Option<Arc<inbuxa_features::audit::Via>>) -> Self {
        self.origin = origin;
        self
    }

    /// inbuxa: when the bearer token this session signed in with expires,
    /// in seconds since the Unix epoch. None when it signed in otherwise.
    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    /// inbuxa: records when the bearer token this session signed in with
    /// expires.
    pub fn with_expires_at(mut self, expires_at: Option<u64>) -> Self {
        self.expires_at = expires_at;
        self
    }

    /// inbuxa: the version of the account's password this session's
    /// credentials go with; it changes with the password.
    pub fn credential_version(&self) -> u64 {
        self.inner.credential_version
    }

    /// inbuxa: the OAuth access token this session signed in with, as its
    /// revocation list names it (RFC 7009). None when it signed in otherwise.
    pub fn oauth_token_id(&self) -> Option<u128> {
        self.oauth_token_id
    }

    /// inbuxa: records the OAuth access token this session signed in with.
    pub fn with_oauth_token_id(mut self, oauth_token_id: Option<u128>) -> Self {
        self.oauth_token_id = oauth_token_id;
        self
    }

    /// inbuxa: whether this token, the account as it stands now, lacks
    /// anything `before` had: a permission, a group, a share or a
    /// delegation, or the account or tenant it was for. Gaining something
    /// isn't a loss.
    fn has_lost_access_since(&self, before: &AccessToken) -> bool {
        if Arc::ptr_eq(&self.inner, &before.inner) && self.scope_idx == before.scope_idx {
            return false;
        }
        let (now, then) = (&self.inner, &before.inner);
        let lost_permission = match (
            now.scopes.get(self.scope_idx),
            then.scopes.get(before.scope_idx),
        ) {
            (Some(now_scope), Some(then_scope)) => {
                let mut lost = then_scope.permissions.clone();
                lost.clear_many(&now_scope.permissions);
                !lost.is_empty()
            }
            (None, Some(_)) => true,
            _ => false,
        };
        lost_permission
            || now.account_id != then.account_id
            || now.tenant_id != then.tenant_id
            || then.member_of.iter().any(|id| !now.member_of.contains(id))
            || then.access_to.iter().any(|had| {
                !now.access_to.iter().any(|has| {
                    let mut kept = had.collections;
                    kept.intersection(&has.collections);
                    has.account_id == had.account_id && kept == had.collections
                })
            })
            || then
                .delegations
                .iter()
                .any(|delegation| !now.delegations.contains(delegation))
    }

    pub fn new_admin() -> AccessToken {
        AccessToken {
            scope_idx: 0,
            origin: None,
            expires_at: None,
            oauth_token_id: None,
            inner: Arc::new(AccessTokenInner::new_admin()),
        }
    }

    pub fn from_permissions(
        account_id: u32,
        set_permissions: impl IntoIterator<Item = Permission>,
    ) -> AccessToken {
        let mut permissions = Permissions::new();
        for permission in set_permissions {
            permissions.set(permission as usize);
        }
        AccessToken {
            scope_idx: 0,
            origin: None,
            expires_at: None,
            oauth_token_id: None,
            inner: Arc::new(AccessTokenInner {
                account_id,
                tenant_id: Default::default(),
                member_of: Default::default(),
                access_to: Default::default(),
                scopes: Box::new([AccessScope::new(permissions, u32::MAX)]),
                concurrent_http_requests: Default::default(),
                concurrent_imap_requests: Default::default(),
                concurrent_uploads: Default::default(),
                revision: Default::default(),
                revision_account: Default::default(),
                credential_version: Default::default(),
                obj_size: Default::default(),
                locked: false,
                shared_mailbox: false,
                delegations: Default::default(),
                revoked_tokens: Default::default(),
            }),
        }
    }

    pub fn from_id_maybe_invalid(account_id: u32) -> Self {
        AccessToken::new_maybe_invalid(Arc::new(AccessTokenInner::from_id(account_id)))
    }
}

impl AccessTokenInner {
    /// inbuxa: AL-2: the account is locked.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// inbuxa: how many HTTP requests the account has in flight, so a test
    /// can wait for its requests to hold the slots before it probes the limit
    pub fn in_flight_http_requests(&self) -> u64 {
        self.concurrent_http_requests
            .as_ref()
            .map_or(0, |limiter| limiter.num_concurrent())
    }

    /// inbuxa: how many uploads the account has in flight, as above
    pub fn in_flight_uploads(&self) -> u64 {
        self.concurrent_uploads
            .as_ref()
            .map_or(0, |limiter| limiter.num_concurrent())
    }

    /// inbuxa: SCIM-27: the account's own effective permission, from its
    /// roles, its own settings and its tenant, before a credential narrows it
    pub fn account_has_permission(&self, permission: Permission) -> bool {
        self.scopes
            .first()
            .is_some_and(|scope| scope.permissions.get(permission as usize))
    }

    pub fn from_id(account_id: u32) -> Self {
        Self {
            account_id,
            ..Default::default()
        }
    }

    pub fn with_tenant_id(mut self, tenant_id: Option<u32>) -> Self {
        self.tenant_id = tenant_id;
        self
    }

    /// inbuxa: K-S4: whether this OAuth token of the account was revoked.
    pub fn is_oauth_token_revoked(&self, token_id: u128) -> bool {
        self.revoked_tokens.binary_search(&token_id).is_ok()
    }

    pub fn update_size(mut self) -> Self {
        self.obj_size = (std::mem::size_of::<AccessToken>()
            + (self.member_of.len() * std::mem::size_of::<u32>())
            + (self.access_to.len() * (std::mem::size_of::<u32>() + std::mem::size_of::<u64>()))
            + (self.scopes.len() * std::mem::size_of::<AccessScope>())
            + (self.revoked_tokens.len() * std::mem::size_of::<u128>()))
            as u64;
        self
    }

    pub fn new_admin() -> Self {
        AccessTokenInner {
            account_id: RECOVERY_ADMIN_ID,
            tenant_id: Default::default(),
            member_of: Default::default(),
            access_to: Default::default(),
            scopes: Box::new([AccessScope::new(Permissions::all(), u32::MAX)]),
            concurrent_http_requests: Default::default(),
            concurrent_imap_requests: Default::default(),
            concurrent_uploads: Default::default(),
            revision: Default::default(),
            revision_account: Default::default(),
            credential_version: Default::default(),
            obj_size: Default::default(),
            locked: false,
            shared_mailbox: false,
            delegations: Default::default(),
            revoked_tokens: Default::default(),
        }
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn revision_account(&self) -> u64 {
        self.revision_account
    }

    pub fn credential_version(&self) -> u64 {
        self.credential_version
    }
}

impl AccessScope {
    pub fn new(permissions: Permissions, credential_id: u32) -> Self {
        Self {
            permissions,
            credential_id,
            expires_at: u64::MAX,
            allowed_ips: Default::default(),
        }
    }
}

fn hash_account(account: &Account) -> u64 {
    let mut s = AHasher::default();

    match account {
        Account::User(account) => {
            account.member_tenant_id.hash(&mut s);
            match &account.roles {
                UserRoles::User => {
                    0u8.hash(&mut s);
                }
                UserRoles::Admin => {
                    1u8.hash(&mut s);
                }
                UserRoles::Custom(custom_roles) => {
                    2u8.hash(&mut s);
                    custom_roles.role_ids.as_slice().hash(&mut s);
                }
            }
            hash_permissions(&mut s, &account.permissions);
            for credential in account
                .credentials
                .iter()
                .filter_map(|credential| credential.as_secondary_credential())
            {
                credential.credential_id.hash(&mut s);
                credential.expires_at.hash(&mut s);
                hash_credential_permissions(&mut s, &credential.permissions);
            }
            for group_id in account.member_group_ids.iter() {
                group_id.hash(&mut s);
            }
        }
        Account::Group(account) => {
            account.member_tenant_id.hash(&mut s);
            match &account.roles {
                Roles::Default => {}
                Roles::Custom(custom_roles) => {
                    custom_roles.role_ids.as_slice().hash(&mut s);
                }
            }
            hash_permissions(&mut s, &account.permissions);
        }
    }

    s.finish()
}

fn hash_permissions(hasher: &mut AHasher, permissions: &structs::Permissions) {
    match permissions {
        structs::Permissions::Inherit => {
            0u8.hash(hasher);
        }
        structs::Permissions::Merge(permissions) => {
            2u8.hash(hasher);
            permissions.enabled_permissions.as_slice().hash(hasher);
            permissions.disabled_permissions.as_slice().hash(hasher);
        }
        structs::Permissions::Replace(permissions) => {
            3u8.hash(hasher);
            permissions.enabled_permissions.as_slice().hash(hasher);
            permissions.disabled_permissions.as_slice().hash(hasher);
        }
    }
}

fn hash_credential_permissions(hasher: &mut AHasher, permissions: &structs::CredentialPermissions) {
    match permissions {
        structs::CredentialPermissions::Inherit => {
            0u8.hash(hasher);
        }
        structs::CredentialPermissions::Disable(permissions) => {
            2u8.hash(hasher);
            permissions.permissions.as_slice().hash(hasher);
        }
        structs::CredentialPermissions::Replace(permissions) => {
            3u8.hash(hasher);
            permissions.permissions.as_slice().hash(hasher);
        }
    }
}
