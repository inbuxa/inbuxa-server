/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use ::store::query::log::Query;
use imap_proto::ResponseCode;

pub mod acl;
pub mod append;
pub mod authenticate;
pub mod capability;
pub mod close;
pub mod copy_move;
pub mod create;
pub mod delete;
pub mod enable;
pub mod expunge;
pub mod fetch;
pub mod idle;
pub mod list;
pub mod login;
pub mod logout;
pub mod namespace;
pub mod noop;
pub mod quota;
pub mod rename;
pub mod search;
pub mod select;
pub mod status;
pub mod store;
pub mod subscribe;
pub mod thread;
pub mod uidbatches;

// inbuxa: how often a change that another session got in the way of is made
// again
const MAX_WRITE_RETRIES: u32 = 10;

trait FromModSeq {
    fn from_modseq(modseq: u64) -> Self;
}

trait ToModSeq {
    fn to_modseq(&self) -> u64;
}

impl FromModSeq for Query {
    fn from_modseq(modseq: u64) -> Self {
        if modseq > 0 {
            Query::Since(modseq - 1)
        } else {
            Query::All
        }
    }
}

impl ToModSeq for u64 {
    fn to_modseq(&self) -> u64 {
        if *self > 0 { *self + 1 } else { 0 }
    }
}

#[macro_export]
macro_rules! spawn_op {
    ($data:expr, $permit:expr, $($code:tt)*) => {
        {
        // inbuxa: the operation holds the permit the handler took from the
        // session's gate until it finishes
        let permit: $crate::core::gate::OpPermit = $permit;
        // inbuxa: ST-6: the operation keeps its read scope
        tokio::spawn(store::backend::scaleout::replica::carry(async move {
            let _permit = permit;
            let data = &($data);

            if let Err(err) = (async {
                $($code)*
            })
            .await
            {
                let _ = data.write_error(err).await;
            }
        }));

        Ok(())}
    };
}
pub trait ImapContext<T> {
    fn imap_ctx(self, tag: &str, location: &'static str) -> trc::Result<T>;
}

impl<T> ImapContext<T> for trc::Result<T> {
    fn imap_ctx(self, tag: &str, location: &'static str) -> trc::Result<T> {
        match self {
            Ok(value) => Ok(value),
            Err(err) => Err(
                if !err.matches(trc::EventType::Imap(trc::ImapEvent::Error)) {
                    err.ctx(trc::Key::Id, tag.to_string())
                        .ctx(trc::Key::Details, "Internal Server Error")
                        .ctx(trc::Key::Code, ResponseCode::ContactAdmin)
                        .ctx(trc::Key::CausedBy, location)
                } else {
                    err.ctx(trc::Key::Id, tag.to_string())
                },
            ),
        }
    }
}
