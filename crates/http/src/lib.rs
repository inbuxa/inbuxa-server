/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

// inbuxa: composite stores (sharded members, read replicas) nest store
// futures deeply enough to pass rustc's default query depth
#![recursion_limit = "512"]
#![warn(clippy::large_futures)]

pub mod api;
pub mod auth;
pub mod branding; // inbuxa: branding
pub mod client_ip; // inbuxa: trusted proxies
pub mod form;
pub mod live; // inbuxa: monitoring (MON-20 to MON-24)
pub mod request;
pub mod scim; // inbuxa: SCIM 2.0 provisioning
pub mod security_headers; // inbuxa: L-2, default security headers
pub mod source; // inbuxa: /.well-known/source-offer
pub mod timeouts; // inbuxa: HTTP-JMAP-PREAUTH-1, stalled clients

use common::Inner;
use std::sync::Arc;

#[derive(Clone)]
pub struct HttpSessionManager {
    pub inner: Arc<Inner>,
}

impl HttpSessionManager {
    pub fn new(inner: Arc<Inner>) -> Self {
        Self { inner }
    }
}
