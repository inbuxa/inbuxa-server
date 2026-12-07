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
    server_secret_refs(object)
        .iter()
        .map(ServerSecretRef::to_string)
        .collect()
}

/// inbuxa: a file or environment variable on the server that an object
/// reads a secret or other text from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerSecretRef {
    File(String),
    EnvironmentVariable(String),
}

impl std::fmt::Display for ServerSecretRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerSecretRef::File(path) => write!(f, "file {path}"),
            ServerSecretRef::EnvironmentVariable(name) => write!(f, "environment variable {name}"),
        }
    }
}

impl ServerSecretRef {
    /// Why this node can't read the secret, or None when it can. Reads it
    /// the same way the settings do when they are built.
    pub async fn unavailable(&self) -> Option<String> {
        match self {
            ServerSecretRef::File(path) => SecretKeyFile {
                file_path: path.clone(),
            }
            .secret()
            .await
            .err(),
            ServerSecretRef::EnvironmentVariable(name) => SecretKeyEnvironmentVariable {
                variable_name: name.clone(),
            }
            .secret()
            .err(),
        }
    }
}

/// inbuxa: the files and environment variables `object` reads from (#800).
pub fn server_secret_refs(object: &ObjectInner) -> Vec<ServerSecretRef> {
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

fn collect_server_secret_sources(value: &JmapValue<'_>, sources: &mut Vec<ServerSecretRef>) {
    match value {
        JmapValue::Object(map) => {
            let field = |property| map.get(&Key::Property(property)).and_then(|v| v.as_str());
            match field(Property::Type).as_deref() {
                Some("File") => sources.extend(
                    field(Property::FilePath)
                        .map(|path| ServerSecretRef::File(path.trim().to_string())),
                ),
                Some("EnvironmentVariable") => sources.extend(
                    field(Property::VariableName)
                        .map(|name| ServerSecretRef::EnvironmentVariable(name.trim().to_string())),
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

/// inbuxa: the largest secret file read, far more than any key or certificate
/// chain needs. Reading stops past it: an endless source such as `/dev/zero`
/// would otherwise fill memory until the server is killed.
pub const MAX_SECRET_FILE_SIZE: u64 = 1024 * 1024;

impl SecretKeyFile {
    pub async fn secret(&self) -> Result<String, String> {
        let path = self.file_path.trim();
        if !path.is_empty() {
            read_secret_file(path, MAX_SECRET_FILE_SIZE)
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

/// inbuxa: reads a regular file of at most `max` bytes as UTF-8.
async fn read_secret_file(path: &str, max: u64) -> std::io::Result<String> {
    use std::io::{Error, ErrorKind};
    use tokio::io::AsyncReadExt;

    let file = tokio::fs::File::open(path).await?;
    if !file.metadata().await?.is_file() {
        return Err(Error::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    let mut content = Vec::new();
    file.take(max + 1).read_to_end(&mut content).await?;
    if content.len() as u64 > max {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("larger than {max} bytes"),
        ));
    }
    String::from_utf8(content).map_err(|err| Error::new(ErrorKind::InvalidData, err))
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
    use super::{MAX_SECRET_FILE_SIZE, ServerSecretRef, server_secret_refs, server_secret_sources};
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

    fn file(path: &std::path::Path) -> SecretKeyFile {
        SecretKeyFile {
            file_path: path.to_string_lossy().into_owned(),
        }
    }

    #[tokio::test]
    async fn secret_files_are_bounded() {
        let dir = std::env::temp_dir().join(format!("inbuxa-secret-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        // A real secret reads as before, trailing newline trimmed
        let ok = dir.join("ok");
        std::fs::write(&ok, "s3cret\n").unwrap();
        assert_eq!(file(&ok).secret().await.unwrap(), "s3cret");

        // Exactly the limit is read; one byte more is refused
        let at = dir.join("at");
        std::fs::write(&at, vec![b'a'; MAX_SECRET_FILE_SIZE as usize]).unwrap();
        assert_eq!(
            file(&at).secret().await.unwrap().len() as u64,
            MAX_SECRET_FILE_SIZE
        );
        let over = dir.join("over");
        std::fs::write(&over, vec![b'a'; MAX_SECRET_FILE_SIZE as usize + 1]).unwrap();
        assert!(file(&over).secret().await.is_err());

        // Not a regular file: a directory, and an endless device
        assert!(file(&dir).secret().await.is_err());
        let zero = std::path::Path::new("/dev/zero");
        if zero.exists() {
            assert!(file(zero).secret().await.is_err());
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    // #800: a source the server can't read is reported before it is saved
    #[tokio::test]
    async fn unavailable_sources_say_why() {
        let dir = std::env::temp_dir().join(format!("inbuxa-secret-ref-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("ok");
        std::fs::write(&ok, "s3cret\n").unwrap();
        let empty = dir.join("empty");
        std::fs::write(&empty, "\n").unwrap();

        let refs = server_secret_refs(&cpanel(SecretKey::File(file(&ok))));
        assert_eq!(
            refs,
            vec![ServerSecretRef::File(ok.to_string_lossy().into_owned())]
        );
        assert_eq!(refs[0].unavailable().await, None);

        let missing = ServerSecretRef::File(dir.join("missing").to_string_lossy().into_owned());
        assert!(
            missing
                .unavailable()
                .await
                .unwrap()
                .contains("Failed to read secret")
        );
        let blank = ServerSecretRef::File(empty.to_string_lossy().into_owned());
        assert!(blank.unavailable().await.unwrap().contains("is empty"));

        // PATH is set for any test run; this name is set nowhere
        let path = ServerSecretRef::EnvironmentVariable("PATH".to_string());
        assert_eq!(path.unavailable().await, None);
        let unset = ServerSecretRef::EnvironmentVariable("INBUXA_TEST_UNSET_800".to_string());
        assert_eq!(
            unset.unavailable().await.as_deref(),
            Some("Environment variable 'INBUXA_TEST_UNSET_800' not found")
        );
        assert_eq!(
            unset.to_string(),
            "environment variable INBUXA_TEST_UNSET_800"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
