/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use base64::Engine;
use base64::engine::general_purpose;
use std::io::{self, Write};
use store::write::{AnyClass, AnyKey, BatchBuilder, ValueClass};
use store::{Deserialize, IterateParams, SUBSPACE_INDEXES, SUBSPACE_REGISTRY_IDX, Store};

const HELP: &str = concat!(
    types::brand_server!(),
    " ",
    types::brand_version!(),
    r#" Data Store CLI

Enter commands (type 'help' for available commands).
"#
);

pub async fn store_console(store: Store) {
    print!("{HELP}");

    if matches!(store, Store::None) {
        println!("No store available. Verify your configuration.");
        return;
    }

    console_loop(store, read_stdin_line).await;
}

// inbuxa: one line from stdin, or None once input has ended (or can't be
// read); upstream treated end of input as an empty line and spun forever
fn read_stdin_line() -> Option<String> {
    let mut input = String::new();
    match io::stdin().read_line(&mut input) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(input),
    }
}

// inbuxa: the command loop, reading lines from `next_line` so a test can
// drive it
async fn console_loop(store: Store, mut next_line: impl FnMut() -> Option<String>) {
    loop {
        print!("> ");
        io::stdout().flush().unwrap();

        let Some(input) = next_line() else {
            println!();
            break;
        };
        let input = input.trim();

        let parts: Vec<&str> = input.split_whitespace().collect();

        if parts.is_empty() {
            continue;
        }

        match parts[0] {
            "scan" => {
                if parts.len() != 3 {
                    println!("Usage: scan <from_key> <to_key>");
                } else if let (Some(from_key), Some(to_key)) =
                    (parse_key(parts[1]), parse_key(parts[2]))
                {
                    println!("Scanning from {:?} to {:?}", from_key, to_key);
                    let mut from_key = from_key.into_iter();
                    let mut to_key = to_key.into_iter();
                    let from_subspace = from_key.next().unwrap();
                    let to_subspace = to_key.next().unwrap();

                    if from_subspace != to_subspace {
                        println!("Keys must be in the same subspace.");
                        continue;
                    }

                    store
                        .iterate(
                            IterateParams::new(
                                AnyKey {
                                    subspace: from_subspace,
                                    key: from_key.collect::<Vec<_>>(),
                                },
                                AnyKey {
                                    subspace: to_subspace,
                                    key: to_key.collect::<Vec<_>>(),
                                },
                            )
                            .set_values(
                                ![SUBSPACE_INDEXES, SUBSPACE_REGISTRY_IDX].contains(&from_subspace),
                            ),
                            |key, value| {
                                print!("{}", char::from(from_subspace));
                                print_escaped(key);
                                print!(" : ");
                                print_escaped(value);
                                println!();
                                Ok(true)
                            },
                        )
                        .await
                        .expect("Failed to scan keys");
                }
            }
            "delete" => match (parts.get(1), parts.get(2)) {
                (Some(from_key), Some(to_key)) => {
                    if let (Some(from_key), Some(to_key)) = (parse_key(from_key), parse_key(to_key))
                    {
                        let mut from_key = from_key.into_iter();
                        let mut to_key = to_key.into_iter();

                        let from_key = AnyKey {
                            subspace: from_key.next().unwrap(),
                            key: from_key.collect::<Vec<_>>(),
                        };
                        let to_key = AnyKey {
                            subspace: to_key.next().unwrap(),
                            key: to_key.collect::<Vec<_>>(),
                        };

                        if from_key.subspace != to_key.subspace {
                            println!("Keys must be in the same subspace.");
                            continue;
                        }

                        let mut total = 0;
                        store
                            .iterate(
                                IterateParams::new(from_key.clone(), to_key.clone()).no_values(),
                                |_, _| {
                                    total += 1;
                                    Ok(true)
                                },
                            )
                            .await
                            .expect("Failed to scan keys");

                        if total > 0 {
                            print!("Are you sure you want to delete {total} keys? (y/N): ");
                            io::stdout().flush().unwrap();
                            let response = next_line().unwrap_or_default();
                            if !response.trim().eq_ignore_ascii_case("y") {
                                println!("Aborted.");
                                continue;
                            }

                            store
                                .delete_range(from_key, to_key)
                                .await
                                .expect("Failed to delete keys");
                            println!("Deleted {total} keys.");
                        } else {
                            println!("No keys found.");
                        }
                    }
                }
                (Some(key), None) => {
                    if let Some(key) = parse_key(key) {
                        println!("Deleting key: {:?}", key);
                        let mut key = key.into_iter();
                        let mut batch = BatchBuilder::new();
                        batch.clear(ValueClass::Any(AnyClass {
                            subspace: key.next().unwrap(),
                            key: key.collect(),
                        }));
                        if let Err(err) = store.write(batch.build_all()).await {
                            println!("Failed to delete key: {}", err);
                        }
                    }
                }
                _ => {
                    println!("Usage: delete <from_key> [<to_key>]");
                }
            },
            "get" => {
                if parts.len() != 2 {
                    println!("Usage: get <key>");
                } else if let Some(key) = parse_key(parts[1]) {
                    let mut key = key.into_iter();
                    match store
                        .get_value::<RawValue>(AnyKey {
                            subspace: key.next().unwrap(),
                            key: key.collect::<Vec<_>>(),
                        })
                        .await
                    {
                        Ok(Some(data)) => {
                            print_escaped(&data.0);
                            println!();
                        }
                        Ok(None) => {
                            println!("Key not found.");
                        }
                        Err(err) => {
                            println!("Failed to retrieve key: {}", err);
                        }
                    }
                }
            }
            "put" => {
                if parts.len() < 2 {
                    println!("Usage: put <key> [<value>]");
                } else if let Some(key) = parse_key(parts[1]) {
                    let value = match parts.get(2) {
                        Some(value) => match parse_value(value) {
                            Some(value) => value,
                            None => {
                                println!("Invalid value: not valid base64");
                                continue;
                            }
                        },
                        None => Vec::new(),
                    };
                    println!("Putting key: {key:?}");

                    let mut key = key.into_iter();
                    let mut batch = BatchBuilder::new();
                    batch.set(
                        ValueClass::Any(AnyClass {
                            subspace: key.next().unwrap(),
                            key: key.collect(),
                        }),
                        value,
                    );
                    if let Err(err) = store.write(batch.build_all()).await {
                        println!("Failed to insert key: {}", err);
                    }
                }
            }
            "help" => {
                print_help();
            }
            "exit" | "quit" => {
                println!("Exiting...");
                break;
            }
            _ => {
                println!("Unknown command. Type 'help' for available commands.");
            }
        }
    }
}

fn parse_key(input: &str) -> Option<Vec<u8>> {
    let result = if let Some(key) = input.strip_prefix("base64:") {
        let Some(key) = base64_decode(key) else {
            println!("Invalid key: not valid base64");
            return None;
        };
        key
    } else {
        parse_binary(input)
    };
    if matches!(result.first(), Some(ch) if ch.is_ascii_alphabetic() && ch.is_ascii_lowercase()) {
        Some(result)
    } else {
        println!("Invalid key: {result:?}");
        None
    }
}

fn parse_value(input: &str) -> Option<Vec<u8>> {
    if let Some(key) = input.strip_prefix("base64:") {
        base64_decode(key)
    } else {
        Some(parse_binary(input))
    }
}

// inbuxa: None for input that isn't base64, rather than a panic
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    general_purpose::STANDARD.decode(input).ok()
}

fn parse_binary(input: &str) -> Vec<u8> {
    let mut result = Vec::new();
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('x') => {
                    let hex: String = chars.by_ref().take(2).collect();
                    if hex.len() == 2 {
                        if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                            result.push(byte);
                        } else {
                            result.extend_from_slice(b"\\x");
                            result.extend_from_slice(hex.as_bytes());
                        }
                    } else {
                        result.push(b'\\');
                        result.push(b'x');
                        result.extend_from_slice(hex.as_bytes());
                    }
                }
                Some(other) => {
                    result.push(b'\\');
                    result.push(other as u8);
                }
                None => {
                    result.push(b'\\');
                }
            }
        } else {
            result.push(c as u8);
        }
    }

    result
}

fn print_escaped(bytes: &[u8]) {
    for ch in bytes {
        if ch.is_ascii() && !ch.is_ascii_control() && *ch != b'\\' {
            print!("{}", *ch as char);
        } else {
            print!("\\x{:02x}", ch);
        }
    }
}

fn print_help() {
    println!("Available commands:");
    println!("  scan <from_key> <to_key>");
    println!("  delete <from_key> [<to_key>]");
    println!("  get <key>");
    println!("  put <key> [<value>]");
    println!("  help");
    println!("  exit/quit");
    println!("Note: Keys and values can be prefixed with 'base64:' for base64 encoding");
    println!("      or use escaped hex values (e.g., \\x41 for 'A')");
}

struct RawValue(Vec<u8>);

impl Deserialize for RawValue {
    fn deserialize(bytes: &[u8]) -> trc::Result<Self> {
        Ok(RawValue(bytes.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use store::backend::ephemeral::EphemeralStore;

    /// Feeds the console these lines, then end of input. Panics if the
    /// console keeps asking after it was told input has ended.
    async fn run(store: Store, lines: &[&str]) {
        let mut lines = lines.iter().map(|l| format!("{l}\n"));
        let mut past_end = 0;
        console_loop(store, move || {
            let line = lines.next();
            if line.is_none() {
                past_end += 1;
                assert!(past_end < 10, "console kept reading after end of input");
            }
            line
        })
        .await;
    }

    async fn has_key(store: &Store, key: &[u8]) -> bool {
        store
            .get_value::<RawValue>(AnyKey {
                subspace: key[0],
                key: key[1..].to_vec(),
            })
            .await
            .unwrap()
            .is_some()
    }

    #[tokio::test]
    async fn end_of_input_ends_the_console() {
        run(EphemeralStore::open(), &[]).await;
        run(EphemeralStore::open(), &["help"]).await;
    }

    #[tokio::test]
    async fn bad_base64_is_refused_not_a_crash() {
        let store = EphemeralStore::open();
        run(
            store.clone(),
            &["get base64:!!!", "put base64:!!! x", "put a1 base64:!!!"],
        )
        .await;
        assert!(!has_key(&store, b"a1").await);
    }

    #[tokio::test]
    async fn a_mistake_goes_back_to_the_prompt() {
        let store = EphemeralStore::open();
        run(
            store.clone(),
            &[
                "put a1 one",
                "scan a0 b9",
                "delete a0 b9",
                // declined
                "delete a0 a9",
                "n",
                // still reading: this runs after the mistakes above
                "put a2 two",
            ],
        )
        .await;
        assert!(has_key(&store, b"a1").await);
        assert!(has_key(&store, b"a2").await);
    }
}
