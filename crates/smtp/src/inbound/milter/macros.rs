/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use std::{borrow::Cow, net::IpAddr};

use super::{Macro, Macros};

pub trait IntoMacroValue<'x> {
    fn into_macro_value(self) -> Cow<'x, [u8]>;
}

impl<'x> Macros<'x> {
    pub fn new() -> Self {
        Macros::default()
    }

    pub fn with_cmd_code(mut self, cmd_code: u8) -> Self {
        self.cmdcode = cmd_code;
        self
    }

    pub fn with_macro(mut self, name: &'static [u8], value: impl IntoMacroValue<'x>) -> Self {
        self.macros.push(Macro {
            name,
            value: value.into_macro_value(),
        });
        self
    }

    pub fn with_local_hostname(self, my_hostname: impl IntoMacroValue<'x>) -> Self {
        self.with_macro(b"j", my_hostname)
    }

    pub fn with_sasl_login_name(self, sasl_login_name: impl IntoMacroValue<'x>) -> Self {
        self.with_macro(b"{auth_authen}", sasl_login_name)
    }

    pub fn with_client_address(self, client_address: impl IntoMacroValue<'x>) -> Self {
        self.with_macro(b"{client_addr}", client_address)
    }

    pub fn with_client_port(self, client_port: impl IntoMacroValue<'x>) -> Self {
        self.with_macro(b"{client_port}", client_port)
    }

    pub fn with_client_ptr(self, client_ptr: impl IntoMacroValue<'x>) -> Self {
        self.with_macro(b"{client_ptr}", client_ptr)
    }

    pub fn with_cipher(self, cipher: impl IntoMacroValue<'x>) -> Self {
        self.with_macro(b"{cipher}", cipher)
    }

    pub fn with_daemon_name(self, daemon_name: impl IntoMacroValue<'x>) -> Self {
        self.with_macro(b"{daemon_name}", daemon_name)
    }

    pub fn with_mail_address(self, mail_address: impl IntoMacroValue<'x>) -> Self {
        self.with_macro(b"{mail_addr}", mail_address)
    }

    pub fn with_rcpt_address(self, rcpt_address: impl IntoMacroValue<'x>) -> Self {
        self.with_macro(b"{rcpt_addr}", rcpt_address)
    }

    pub fn with_tls_version(self, tls_version: impl IntoMacroValue<'x>) -> Self {
        self.with_macro(b"{tls_version}", tls_version)
    }

    pub fn with_version(self, version: impl IntoMacroValue<'x>) -> Self {
        self.with_macro(b"{v}", version)
    }
}

impl<'x> IntoMacroValue<'x> for IpAddr {
    fn into_macro_value(self) -> Cow<'x, [u8]> {
        Cow::Owned(self.to_string().into_bytes())
    }
}

impl<'x> IntoMacroValue<'x> for u16 {
    fn into_macro_value(self) -> Cow<'x, [u8]> {
        Cow::Owned(self.to_string().into_bytes())
    }
}

impl<'x> IntoMacroValue<'x> for &'x [u8] {
    fn into_macro_value(self) -> Cow<'x, [u8]> {
        Cow::Borrowed(self)
    }
}

impl<'x> IntoMacroValue<'x> for &'x str {
    fn into_macro_value(self) -> Cow<'x, [u8]> {
        Cow::Borrowed(self.as_bytes())
    }
}

impl<'x> IntoMacroValue<'x> for &'x String {
    fn into_macro_value(self) -> Cow<'x, [u8]> {
        Cow::Borrowed(self.as_bytes())
    }
}

impl<'x> IntoMacroValue<'x> for String {
    fn into_macro_value(self) -> Cow<'x, [u8]> {
        Cow::Owned(self.into_bytes())
    }
}

impl<'x> IntoMacroValue<'x> for Vec<u8> {
    fn into_macro_value(self) -> Cow<'x, [u8]> {
        Cow::Owned(self)
    }
}

impl<'x> IntoMacroValue<'x> for &'x Vec<u8> {
    fn into_macro_value(self) -> Cow<'x, [u8]> {
        Cow::Borrowed(self)
    }
}
