/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::{
    jmap::{IntoValue, JmapValue},
    schema::prelude::{
        Object, ObjectInner, Property, PublicStringOptional, PublicStringValue, PublicText,
        SecretKey, SecretKeyEnvironmentVariable, SecretKeyFile, SecretKeyOptional, SecretKeyValue,
        SecretText, SecretTextOptional, SecretTextValue,
    },
};
use jmap_tools::Key;
use std::borrow::Cow;

// inbuxa: a secret can name a file or an environment variable on the server
// to read it from. The server reads whatever is named and hands it to the
// object's endpoint, so only a server administrator may choose one.

/// Every server file and environment variable `object` reads a secret or
/// other text from, written as `file <path>` or `environment variable <name>`.
pub fn server_secret_sources(object: &ObjectInner) -> Vec<String> {
    let mut sources = Vec::new();
    collect_server_secret_sources(
        &Object {
            inner: object.clone(),
            revision: 0,
        }
        .into_value(),
        &mut sources,
    );
    sources
}

fn collect_server_secret_sources(value: &JmapValue<'_>, sources: &mut Vec<String>) {
    match value {
        JmapValue::Object(map) => {
            let field = |property| map.get(&Key::Property(property)).and_then(|v| v.as_str());
            match field(Property::Type).as_deref() {
                Some("File") => sources
                    .extend(field(Property::FilePath).map(|path| format!("file {}", path.trim()))),
                Some("EnvironmentVariable") => sources.extend(
                    field(Property::VariableName)
                        .map(|name| format!("environment variable {}", name.trim())),
                ),
                _ => {}
            }
            for (_, value) in map.iter() {
                collect_server_secret_sources(value, sources);
            }
        }
        JmapValue::Array(items) => {
            for value in items {
                collect_server_secret_sources(value, sources);
            }
        }
        _ => {}
    }
}

impl SecretKey {
    pub async fn secret(&self) -> Result<Cow<'_, str>, String> {
        match self {
            SecretKey::Value(value) => Ok(Cow::Borrowed(value.secret())),
            SecretKey::File(file) => file.secret().await.map(Cow::Owned),
            SecretKey::EnvironmentVariable(env_var) => env_var.secret().map(Cow::Owned),
        }
    }
}

impl SecretText {
    pub async fn secret(&self) -> Result<Cow<'_, str>, String> {
        match self {
            SecretText::Text(value) => Ok(Cow::Borrowed(value.secret())),
            SecretText::File(file) => file.secret().await.map(Cow::Owned),
            SecretText::EnvironmentVariable(env_var) => env_var.secret().map(Cow::Owned),
        }
    }
}

impl PublicText {
    pub async fn value(&self) -> Result<Cow<'_, str>, String> {
        match self {
            PublicText::Text(value) => Ok(Cow::Borrowed(value.value.as_str())),
            PublicText::File(file) => file.secret().await.map(Cow::Owned),
            PublicText::EnvironmentVariable(env_var) => env_var.secret().map(Cow::Owned),
        }
    }
}

impl SecretKeyOptional {
    pub async fn secret(&self) -> Result<Option<Cow<'_, str>>, String> {
        match self {
            SecretKeyOptional::None => Ok(None),
            SecretKeyOptional::Value(secret_key_value) => {
                Ok(Some(Cow::Borrowed(secret_key_value.secret())))
            }
            SecretKeyOptional::EnvironmentVariable(secret_key_environment_variable) => {
                secret_key_environment_variable
                    .secret()
                    .map(|s| Some(Cow::Owned(s)))
            }
            SecretKeyOptional::File(secret_key_file) => {
                secret_key_file.secret().await.map(|s| Some(Cow::Owned(s)))
            }
        }
    }
}

impl PublicStringOptional {
    pub async fn value(&self) -> Result<Option<Cow<'_, str>>, String> {
        match self {
            PublicStringOptional::None => Ok(None),
            PublicStringOptional::Value(public_string_value) => {
                Ok(Some(Cow::Borrowed(public_string_value.value())))
            }
            PublicStringOptional::EnvironmentVariable(secret_key_environment_variable) => {
                secret_key_environment_variable
                    .secret()
                    .map(|s| Some(Cow::Owned(s)))
            }
            PublicStringOptional::File(secret_key_file) => {
                secret_key_file.secret().await.map(|s| Some(Cow::Owned(s)))
            }
        }
    }
}

impl PublicStringValue {
    pub fn value(&self) -> &str {
        self.value.as_str()
    }
}

impl SecretTextOptional {
    pub async fn secret(&self) -> Result<Option<Cow<'_, str>>, String> {
        match self {
            SecretTextOptional::None => Ok(None),
            SecretTextOptional::Text(secret_text_value) => {
                Ok(Some(Cow::Borrowed(secret_text_value.secret())))
            }
            SecretTextOptional::EnvironmentVariable(secret_text_environment_variable) => {
                secret_text_environment_variable
                    .secret()
                    .map(|s| Some(Cow::Owned(s)))
            }
            SecretTextOptional::File(secret_text_file) => {
                secret_text_file.secret().await.map(|s| Some(Cow::Owned(s)))
            }
        }
    }
}

impl SecretKeyValue {
    pub fn secret(&self) -> &str {
        self.secret.as_str()
    }
}

impl SecretTextValue {
    pub fn secret(&self) -> &str {
        self.secret.as_str()
    }
}

impl SecretKeyFile {
    pub async fn secret(&self) -> Result<String, String> {
        let path = self.file_path.trim();
        if !path.is_empty() {
            tokio::fs::read_to_string(path)
                .await
                .map_err(|err| format!("Failed to read secret from file '{}': {}", path, err))
                .and_then(|content| {
                    let secret = content.trim_end();
                    if !secret.is_empty() {
                        Ok(secret.to_string())
                    } else {
                        Err(format!("Secret in file '{}' is empty", path))
                    }
                })
        } else {
            Err("File path cannot be empty".to_string())
        }
    }
}

impl SecretKeyEnvironmentVariable {
    pub fn secret(&self) -> Result<String, String> {
        let var = self.variable_name.trim();
        if !var.is_empty() {
            std::env::var(var)
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("Environment variable '{}' not found", var))
        } else {
            Err("Variable name cannot be empty".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::server_secret_sources;
    use crate::schema::prelude::{
        DnsServer, DnsServerCpanel, ObjectInner, SecretKey, SecretKeyEnvironmentVariable,
        SecretKeyFile, SecretKeyValue,
    };

    fn cpanel(token: SecretKey) -> ObjectInner {
        ObjectInner::DnsServer(DnsServer::Cpanel(DnsServerCpanel {
            base_url: "https://dns.example.org".to_string(),
            token,
            ..Default::default()
        }))
    }

    #[test]
    fn names_files_and_environment_variables() {
        assert_eq!(
            server_secret_sources(&cpanel(SecretKey::File(SecretKeyFile {
                file_path: "/etc/inbuxa/config.json".to_string(),
            }))),
            vec!["file /etc/inbuxa/config.json".to_string()]
        );
        assert_eq!(
            server_secret_sources(&cpanel(SecretKey::EnvironmentVariable(
                SecretKeyEnvironmentVariable {
                    variable_name: "DATABASE_URL".to_string(),
                }
            ))),
            vec!["environment variable DATABASE_URL".to_string()]
        );
        assert!(
            server_secret_sources(&cpanel(SecretKey::Value(SecretKeyValue {
                secret: "token".to_string(),
            })))
            .is_empty()
        );
    }
}
