/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! inbuxa: DLP at DATA (dlp-and-mail-flow-rules spec, §2.1, §2.4–§2.7).
//!
//! Runs after the DATA system script and before headers and DKIM signing,
//! on mail an authenticated sender submits over SMTP or JMAP. The rules and
//! the detectors are `inbuxa_features::mailflow`; this is the glue: build
//! what they look at from the message, apply the decision, record it.

use crate::core::{DlpRefusal, Session};
use common::network::SessionStream;
use inbuxa_features::{
    audit::{Action, Actor, Outcome, Record, Target},
    mailflow::{
        cache,
        engine::{
            Attachment, Content, Decision, Envelope, Outcome as RulesOutcome, Recipient, RuleRef,
        },
        extract::{self, Extracted, Limits},
        held::{self, Held, HeldRule, KEEP_DAYS},
        rewrite,
        rules::{Action as RuleAction, Kind},
    },
};
use mail_parser::{Message, MessageParser, MimeHeaders, PartType};
use std::{borrow::Cow, time::SystemTime};

/// How much text one message is read for; past it, the rest counts as
/// "can't be inspected" (§2.3).
const INSPECTION_LIMIT: usize = 10 * 1024 * 1024;

/// How many attachments one message is read for, attached messages'
/// included; the rest count as "can't be inspected".
const MAX_INSPECTED_ATTACHMENTS: usize = 100;

/// What's left of reading one message.
struct Reading {
    /// Bytes of text, and of data unpacked from archives, still allowed.
    budget: usize,
    /// Attachments still read.
    attachments: usize,
    /// Whether a rule reads the text at all; when none does, attachments
    /// are listed (name, type, size) but not read.
    inspect: bool,
}

/// What the check decided.
pub enum Checked {
    /// Go on, with the message unchanged.
    Accept,
    /// Go on, with a changed message (the override tag taken out, a
    /// disclaimer, headers, the subject) and envelope.
    Changed {
        message: Option<Vec<u8>>,
        envelope: Vec<EnvelopeChange>,
    },
    /// Refuse, with this SMTP reply, and for a JMAP submission, why.
    Refuse(Vec<u8>, Option<DlpRefusal>),
    /// Queue it held for review (§2.6), with any transport changes.
    Hold {
        draft: HeldDraft,
        message: Option<Vec<u8>>,
        envelope: Vec<EnvelopeChange>,
    },
}

/// What the review record will say, once the message has a queue id.
pub struct HeldDraft {
    pub subject: String,
    pub rules: Vec<HeldRule>,
    pub counts: Vec<(String, usize)>,
    pub notify_sender: bool,
}

/// What a transport rule changes about where a message goes.
pub enum EnvelopeChange {
    /// An address, and the rule that added it.
    AddRecipient(String, String),
    Redirect(Vec<String>, String),
    Route(String),
    /// Journaling spec, JR-10: a journal the message goes to.
    Journal(u32),
}

/// `[override: reason]` at the start of a subject: the reason, and the
/// subject without it.
pub fn override_tag(subject: &str) -> Option<(String, String)> {
    let trimmed = subject.trim_start();
    let head = trimmed.get(..10)?;
    if !head.eq_ignore_ascii_case("[override:") {
        return None;
    }
    let close = trimmed.find(']')?;
    let reason = trimmed[10..close].trim();
    if reason.is_empty() {
        return None;
    }
    Some((
        reason.chars().take(500).collect(),
        trimmed[close + 1..].trim_start().to_string(),
    ))
}

/// One line of an SMTP reply: no line breaks, a sane length.
fn reply_text(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(400)
        .collect()
}

fn notices(rules: &[RuleRef]) -> String {
    let mut seen = Vec::new();
    for rule in rules {
        let notice = reply_text(&rule.notice);
        if !seen.contains(&notice) {
            seen.push(notice);
        }
    }
    seen.join(" ")
}

fn refusal(blocked: bool, rules: &[RuleRef]) -> DlpRefusal {
    DlpRefusal {
        blocked,
        rules: rules
            .iter()
            .map(|r| (r.name.clone(), r.notice.clone()))
            .collect(),
    }
}

/// A message and the messages attached to it, one level down.
fn collect<'x>(
    message: &'x Message<'x>,
    content: &mut Content<'x>,
    reading: &mut Reading,
    depth: u8,
) {
    let add = |text: Cow<'x, str>, content: &mut Content<'x>, reading: &mut Reading| {
        if !reading.inspect {
            return;
        }
        let budget = &mut reading.budget;
        if *budget == 0 {
            content.truncated = true;
            return;
        }
        if text.len() > *budget {
            let mut cut = *budget;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            content.bodies.push(Cow::Owned(text[..cut].to_string()));
            content.truncated = true;
            *budget = 0;
        } else {
            *budget -= text.len();
            content.bodies.push(text);
        }
    };
    // The text version of each body (an HTML-only one converted), not both
    // versions of the same alternative, so words aren't counted twice
    for part in message.text_bodies() {
        match &part.body {
            PartType::Text(text) => add(Cow::Borrowed(text.as_ref()), content, reading),
            PartType::Html(html) if reading.inspect => add(
                Cow::Owned(mail_parser::decoders::html::html_to_text(html)),
                content,
                reading,
            ),
            _ => {}
        }
    }
    for part in message.attachments() {
        if let (Some(inner), true) = (part.message(), depth == 0) {
            if let Some(subject) = inner.subject() {
                add(Cow::Borrowed(subject), content, reading);
            }
            collect(inner, content, reading, depth + 1);
            continue;
        }
        let content_type = part
            .content_type()
            .map(|ct| match ct.subtype() {
                Some(sub) => format!("{}/{}", ct.ctype(), sub),
                None => ct.ctype().to_string(),
            })
            .unwrap_or_default();
        let bytes = part.contents();
        let extracted = if !reading.inspect {
            Extracted::NoText
        } else if reading.budget == 0 || reading.attachments == 0 {
            // Read up to the limits: the rest can't be inspected
            Extracted::NotInspectable(extract::Why::TooLarge)
        } else {
            reading.attachments -= 1;
            // What an archive may unpack is what's left of the message's
            // budget, and counts against it whether or not it became text
            let limits = Limits {
                max_unpacked: Limits::default().max_unpacked.min(reading.budget as u64),
                ..Limits::default()
            };
            let (mut extracted, unpacked) =
                extract::extract_counted(&content_type, part.attachment_name(), bytes, &limits);
            let mut spent = usize::try_from(unpacked).unwrap_or(usize::MAX);
            if let Extracted::Text(text) = &extracted {
                if text.len() > reading.budget {
                    extracted = Extracted::NotInspectable(extract::Why::TooLarge);
                } else {
                    spent = spent.max(text.len());
                }
            }
            reading.budget = reading.budget.saturating_sub(spent);
            extracted
        };
        content.attachments.push(Attachment {
            name: part.attachment_name(),
            content_type: content_type.into(),
            size: bytes.len() as u64,
            extracted,
        });
    }
}

impl<T: SessionStream> Session<T> {
    /// DLP on an outgoing message (§2.4). `message` is what the DATA stage
    /// has so far (the script's replacement, if it made one).
    pub async fn check_mail_rules(&self, message: &[u8]) -> Checked {
        // Outgoing: an authenticated sender. DLP rules check outgoing mail
        // only (settled); transport rules may check either
        let sender = self
            .data
            .authenticated_as
            .as_ref()
            .map(|s| (s.account_id, s.account.clone()));
        let outgoing = sender.is_some();
        let rules = match cache::compiled(self.server.store()).await {
            Ok(rules) => rules,
            Err(err) => {
                trc::error!(
                    err.span_id(self.data.session_id)
                        .caused_by(trc::location!())
                        .details("Failed to load mail rules")
                );
                // Fail closed: a message nobody could check doesn't leave
                return Checked::Refuse(
                    b"451 4.3.0 This message couldn't be checked against the server's rules. Try again later.\r\n"
                        .to_vec(),
                    None,
                );
            }
        };
        if !rules.applies_to(outgoing) {
            return Checked::Accept;
        }

        let jmap_override = self.data.dlp_override.clone();
        let mut recipients = Vec::with_capacity(self.data.rcpt_to.len());
        for rcpt in &self.data.rcpt_to {
            let local = self
                .server
                .domain(&rcpt.domain)
                .await
                .ok()
                .flatten()
                .is_some();
            let groups = if local {
                match self
                    .server
                    .account_id_from_email(&rcpt.address_lcase, false)
                    .await
                {
                    Ok(Some(id)) => self
                        .server
                        .account(id)
                        .await
                        .map(|a| a.id_member_of.to_vec())
                        .unwrap_or_default(),
                    _ => Vec::new(),
                }
            } else {
                Vec::new()
            };
            recipients.push((rcpt.address_lcase.clone(), local, groups));
        }
        let sender_address = self
            .data
            .mail_from
            .as_ref()
            .map(|m| m.address_lcase.clone())
            .unwrap_or_default();
        let sender_groups = sender
            .as_ref()
            .map_or_else(Vec::new, |(_, a)| a.id_member_of.to_vec());
        let sender_tenant = sender.as_ref().and_then(|(_, a)| a.id_tenant);

        // Reading the message, unpacking its attachments and running the
        // detectors is CPU work: done off the async workers, and bounded by
        // the inspection limit and the number of attachments read
        let message_owned = message.to_vec();
        let checking = rules.clone();
        let checked = tokio::task::spawn_blocking(move || {
            let message = message_owned.as_slice();
            let parsed = MessageParser::new().parse(message);
            let subject = parsed
                .as_ref()
                .and_then(|m| m.subject())
                .unwrap_or_default();
            // Only a sender of ours can override
            let tag = if outgoing {
                override_tag(subject)
            } else {
                None
            };
            let checked_subject = tag.as_ref().map_or(subject, |(_, rest)| rest.as_str());
            let held_subject = checked_subject.to_string();
            let envelope = Envelope {
                outgoing,
                sender: &sender_address,
                sender_groups: &sender_groups,
                sender_tenant,
                recipients: recipients
                    .iter()
                    .map(|(address, local, groups)| Recipient {
                        address,
                        local: *local,
                        groups,
                    })
                    .collect(),
            };

            let mut content = Content {
                subject: checked_subject,
                size: message.len() as u64,
                ..Default::default()
            };
            let mut reading = Reading {
                budget: INSPECTION_LIMIT,
                attachments: MAX_INSPECTED_ATTACHMENTS,
                inspect: checking.reads_content(&envelope),
            };
            match &parsed {
                Some(parsed) => {
                    content.headers = parsed
                        .headers()
                        .iter()
                        .filter_map(|h| h.value.as_text().map(|v| (h.name.as_str(), v)))
                        .collect();
                    collect(parsed, &mut content, &mut reading, 0);
                }
                // Nothing a rule could read: say so, rather than pass it
                None => content.truncated = true,
            }
            (checking.evaluate(&envelope, &content), tag, held_subject)
        })
        .await;
        let (outcome, tag, held_subject) = match checked {
            Ok(checked) => checked,
            Err(err) => {
                trc::error!(
                    trc::EventType::Server(trc::ServerEvent::ThreadError)
                        .into_err()
                        .span_id(self.data.session_id)
                        .caused_by(trc::location!())
                        .reason(err)
                        .details("Failed to check a message against the mail rules")
                );
                // Fail closed, as when the rules can't be loaded
                return Checked::Refuse(
                    b"451 4.3.0 This message couldn't be checked against the server's rules. Try again later.\r\n"
                        .to_vec(),
                    None,
                );
            }
        };

        let override_reason =
            jmap_override.or_else(|| tag.as_ref().map(|(reason, _)| reason.clone()));
        let decision = outcome.decision(override_reason.is_some());
        let mut domains: Vec<&str> = self
            .data
            .rcpt_to
            .iter()
            .map(|r| r.domain.as_str())
            .collect();
        domains.sort_unstable();
        domains.dedup();
        let domains = domains.join(", ");

        if let Some((account_id, account)) = &sender {
            self.record_dlp(
                *account_id,
                account,
                &outcome,
                &decision,
                override_reason.as_deref(),
                &domains,
            )
            .await;
        }

        let hold = match decision {
            Decision::Block(rules) => {
                let refusal = refusal(true, &rules);
                return Checked::Refuse(
                    format!("550 5.7.1 {}\r\n", notices(&rules)).into_bytes(),
                    Some(refusal),
                );
            }
            Decision::Warn(rules) => {
                return Checked::Refuse(
                    format!(
                        "550 5.7.1 {} To send anyway, start the subject with [override: your reason]\r\n",
                        notices(&rules)
                    )
                    .into_bytes(),
                    Some(refusal(false, &rules)),
                );
            }
            // Accepted and queued, but not sent until a reviewer says so
            // (§2.6); the transport rules still apply, so what's released
            // is what would have gone out
            Decision::Hold {
                rules,
                notify_sender,
            } => Some(HeldDraft {
                subject: held_subject,
                rules: rules
                    .iter()
                    .map(|r| HeldRule {
                        name: r.name.clone(),
                        notice: r.notice.clone(),
                    })
                    .collect(),
                counts: outcome
                    .matched
                    .iter()
                    .filter(|m| m.kind == Kind::Dlp)
                    .flat_map(|m| m.counts.iter().cloned())
                    .collect(),
                notify_sender,
            }),
            Decision::Pass => None,
        };
        {
            {
                // The tag was an instruction to the server, not part of the
                // subject: it doesn't go out
                let mut current: Option<Vec<u8>> =
                    tag.map(|(_, rest)| rewrite::set_subject(message, &rest));
                let mut changes = Vec::new();
                for matched in outcome.matched.iter().filter(|m| m.kind == Kind::Transport) {
                    for action in &matched.actions {
                        let now = current.as_deref().unwrap_or(message);
                        let next = match action {
                            RuleAction::AddDisclaimer {
                                text,
                                html,
                                position,
                            } => rewrite::add_disclaimer(
                                now,
                                text,
                                html.as_deref(),
                                *position,
                                outgoing,
                            ),
                            RuleAction::AddHeader { name, value } => {
                                Some(rewrite::add_header(now, name, value))
                            }
                            RuleAction::RemoveHeader { name } => rewrite::remove_header(now, name),
                            RuleAction::PrefixSubject { text } => {
                                rewrite::prefix_subject(now, text)
                            }
                            RuleAction::AddRecipient { address } => {
                                changes.push(EnvelopeChange::AddRecipient(
                                    address.clone(),
                                    matched.name.clone(),
                                ));
                                None
                            }
                            RuleAction::Redirect { addresses } => {
                                changes.push(EnvelopeChange::Redirect(
                                    addresses.clone(),
                                    matched.name.clone(),
                                ));
                                None
                            }
                            RuleAction::Route { queue } => {
                                changes.push(EnvelopeChange::Route(queue.clone()));
                                None
                            }
                            RuleAction::Refuse { text } => {
                                self.record_transport(&sender, &matched.name, "refused", &domains)
                                    .await;
                                return Checked::Refuse(
                                    format!("550 5.7.1 {}\r\n", reply_text(text)).into_bytes(),
                                    None,
                                );
                            }
                            RuleAction::Block { .. }
                            | RuleAction::Warn { .. }
                            | RuleAction::Hold { .. }
                            | RuleAction::Journal { .. } => None,
                        };
                        if next.is_some() {
                            current = next;
                        }
                    }
                    // Where mail goes is recorded; wording and headers aren't,
                    // or a banner rule would write a record for every message
                    let routed: Vec<String> = matched
                        .actions
                        .iter()
                        .filter_map(|a| match a {
                            RuleAction::AddRecipient { address } => {
                                Some(format!("copied to {address}"))
                            }
                            RuleAction::Redirect { addresses } => {
                                Some(format!("redirected to {}", addresses.join(", ")))
                            }
                            RuleAction::Route { queue } => Some(format!("routed through {queue}")),
                            _ => None,
                        })
                        .collect();
                    if !routed.is_empty() {
                        self.record_transport(&sender, &matched.name, &routed.join(", "), &domains)
                            .await;
                    }
                }
                // JR-10: journals any matched rule sends the message to,
                // DLP rules included
                for matched in &outcome.matched {
                    for action in &matched.actions {
                        if let RuleAction::Journal { journal } = action
                            && !changes
                                .iter()
                                .any(|c| matches!(c, EnvelopeChange::Journal(j) if j == journal))
                        {
                            changes.push(EnvelopeChange::Journal(*journal));
                        }
                    }
                }
                match hold {
                    Some(draft) => Checked::Hold {
                        draft,
                        message: current,
                        envelope: changes,
                    },
                    None if current.is_none() && changes.is_empty() => Checked::Accept,
                    None => Checked::Changed {
                        message: current,
                        envelope: changes,
                    },
                }
            }
        }
    }

    /// Writes the review record for a message just queued held (§2.6),
    /// and tells the sender when the rule asks. A failure to write it is
    /// logged: the message stays held, never sent unreviewed.
    pub async fn record_held(
        &self,
        queue_id: u64,
        draft: HeldDraft,
        sender: String,
        recipients: Vec<String>,
        size: u64,
    ) {
        let at = store::write::now();
        let keep_days = held::settings(self.server.store())
            .await
            .map_or(KEEP_DAYS, |s| s.keep_held_days);
        let account = self.data.authenticated_as.as_ref();
        let record = Held {
            queue_id,
            sender,
            account_id: account.map(|a| a.account_id),
            tenant_id: account.and_then(|a| a.account.id_tenant),
            recipients,
            subject: draft.subject,
            size,
            rules: draft.rules,
            counts: draft.counts,
            held_at: at,
            expires_at: at + keep_days * 86_400,
            keep_days,
        };
        if let Err(err) = held::create(self.server.store(), &record).await {
            trc::error!(
                err.span_id(self.data.session_id)
                    .caused_by(trc::location!())
                    .details("Failed to write the review record of a held message")
            );
            return;
        }
        if draft.notify_sender {
            crate::queue::held::notify_held(&self.server, &record).await;
        }
    }

    /// A transport rule that refused a message or changed where it goes
    /// (§2.7): who sent it (or the server, for incoming mail), the rule,
    /// what it did.
    async fn record_transport(
        &self,
        sender: &Option<(u32, std::sync::Arc<common::auth::AccountCache>)>,
        rule: &str,
        what: &str,
        domains: &str,
    ) {
        let (actor, account_id, tenant_id) = match sender {
            Some((id, account)) => (
                Actor::account(*id, account.name.to_string(), account.id_tenant),
                Some(*id),
                account.id_tenant,
            ),
            None => (Actor::system("mail-flow"), None, None),
        };
        let at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        self.server
            .audit_note(Record {
                at,
                actor,
                via: None,
                remote_ip: Some(self.data.remote_ip),
                action: Action::Create,
                target: Target {
                    kind: "message".into(),
                    id: None,
                    name: None,
                    account_id,
                    tenant_id,
                },
                changes: vec![],
                details: Some(format!("Mail flow rule \"{rule}\" {what}, to {domains}")),
                reason: None,
                outcome: if what == "refused" {
                    Outcome::refused("forbidden", None)
                } else {
                    Outcome::success()
                },
            })
            .await;
    }

    /// One audit record per message a DLP rule matched (§2.7): who sent it,
    /// where to, which rules and each detector's count, what happened, and
    /// an override's reason. Never the matched text.
    async fn record_dlp(
        &self,
        account_id: u32,
        account: &common::auth::AccountCache,
        outcome: &RulesOutcome,
        decision: &Decision,
        override_reason: Option<&str>,
        domains: &str,
    ) {
        let dlp: Vec<_> = outcome
            .matched
            .iter()
            .filter(|m| m.kind == Kind::Dlp)
            .collect();
        if dlp.is_empty() {
            return;
        }
        let rules = dlp
            .iter()
            .map(|m| {
                let counts = m
                    .counts
                    .iter()
                    .map(|(id, n)| format!("{id} {n}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                if counts.is_empty() {
                    format!("\"{}\"", m.name)
                } else {
                    format!("\"{}\" ({counts})", m.name)
                }
            })
            .collect::<Vec<_>>()
            .join("; ");
        let (what, outcome, reason) = match decision {
            Decision::Hold { .. } => ("held for review", Outcome::success(), None),
            Decision::Block(_) => ("blocked", Outcome::refused("inbuxa:dlpBlocked", None), None),
            Decision::Warn(_) => ("warned", Outcome::refused("inbuxa:dlpWarning", None), None),
            Decision::Pass => (
                "sent after a warning",
                Outcome::success(),
                override_reason.map(str::to_string),
            ),
        };
        let at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        self.server
            .audit_note(Record {
                at,
                actor: Actor::account(account_id, account.name.to_string(), account.id_tenant),
                via: None,
                remote_ip: Some(self.data.remote_ip),
                action: Action::Create,
                target: Target {
                    kind: "message".into(),
                    id: None,
                    name: None,
                    account_id: Some(account_id),
                    tenant_id: account.id_tenant,
                },
                changes: vec![],
                details: Some(format!("DLP {what}, to {domains}: {rules}")),
                reason,
                outcome,
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_auth::zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};
    use mail_builder::MessageBuilder;
    use std::io::Write;

    /// What each attachment of `message` came to.
    fn inspect(message: &[u8]) -> Vec<Extracted> {
        let parsed = MessageParser::new().parse(message).unwrap();
        let mut content = Content::default();
        let mut reading = Reading {
            budget: INSPECTION_LIMIT,
            attachments: MAX_INSPECTED_ATTACHMENTS,
            inspect: true,
        };
        collect(&parsed, &mut content, &mut reading, 0);
        content
            .attachments
            .into_iter()
            .map(|a| a.extracted)
            .collect()
    }

    /// A message with these (type, name, contents) attachments.
    fn with_attachments(parts: Vec<(&'static str, String, Vec<u8>)>) -> Vec<u8> {
        let mut message = MessageBuilder::new()
            .from("dana@example.com")
            .to("x@elsewhere.org")
            .subject("Files")
            .text_body("See attached.");
        for (content_type, name, body) in parts {
            message = message.attachment(content_type, name, body);
        }
        message.write_to_vec().unwrap()
    }

    /// A small ZIP holding one file, `name`, of `size` bytes of `byte`,
    /// which it declares.
    fn archive(name: &str, byte: u8, size: usize) -> Vec<u8> {
        let mut zip = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file(
            name,
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .unwrap();
        zip.write_all(&vec![byte; size]).unwrap();
        zip.finish().unwrap().into_inner()
    }

    /// A small ZIP that unpacks to more than a message is read for, and
    /// says it holds 1,000 bytes.
    fn bomb() -> Vec<u8> {
        let mut bytes = archive("a.txt", b'a', INSPECTION_LIMIT + 2 * 1024 * 1024);
        // The uncompressed size, in the local header and the central
        // directory
        bytes[22..26].copy_from_slice(&1000u32.to_le_bytes());
        let central = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        bytes[central + 24..central + 28].copy_from_slice(&1000u32.to_le_bytes());
        bytes
    }

    /// The inspection limit is one budget for the whole message: what an
    /// archive unpacks counts against it, so a message of small ZIPs that
    /// each unpack to megabytes is unpacked up to the limit once, not once
    /// per attachment.
    #[test]
    fn one_unpacking_budget_per_message() {
        const MIB: usize = 1024 * 1024;
        // Binary, so each spends what it unpacks and no more
        let zip = archive("a.bin", 0, MIB);
        assert!(zip.len() < 64 * 1024, "{}", zip.len());
        let parts: Vec<_> = (0..20)
            .map(|i| ("application/zip", format!("{i}.zip"), zip.clone()))
            .collect();
        let started = std::time::Instant::now();
        let extracted = inspect(&with_attachments(parts));
        let elapsed = started.elapsed();
        assert_eq!(extracted.len(), 20);
        // The first ones are unpacked until the budget can't hold another,
        // and none after that
        let read = extracted
            .iter()
            .take_while(|e| !matches!(e, Extracted::NotInspectable(_)))
            .count();
        assert!(
            (INSPECTION_LIMIT / MIB - 1..=INSPECTION_LIMIT / MIB).contains(&read),
            "{read} read"
        );
        assert!(
            extracted[read..]
                .iter()
                .all(|e| *e == Extracted::NotInspectable(extract::Why::TooLarge)),
            "{:?}",
            &extracted[read..]
        );
        assert!(elapsed.as_secs() < 20, "{elapsed:?}");
    }

    /// An archive that unpacks to more than it declares is damaged: reading
    /// stops at the declared size, so it can't spend the message's budget
    /// and the attachments after it are still read.
    #[test]
    fn archive_larger_than_declared_is_damaged() {
        let bomb = bomb();
        assert!(bomb.len() < 64 * 1024, "{}", bomb.len());
        let extracted = inspect(&with_attachments(vec![
            ("application/zip", "bomb.zip".into(), bomb),
            (
                "text/plain",
                "last.txt".into(),
                b"card 4242424242424242".to_vec(),
            ),
        ]));
        assert_eq!(
            extracted,
            [
                Extracted::NotInspectable(extract::Why::Damaged),
                Extracted::Text("card 4242424242424242".into()),
            ]
        );
    }

    /// Past a number of attachments the rest aren't read: they can't be
    /// inspected.
    #[test]
    fn attachments_read_per_message_are_capped() {
        let parts: Vec<_> = (0..MAX_INSPECTED_ATTACHMENTS + 3)
            .map(|i| {
                (
                    "text/plain",
                    format!("{i}.txt"),
                    format!("note {i}").into_bytes(),
                )
            })
            .collect();
        let extracted = inspect(&with_attachments(parts));
        assert_eq!(extracted.len(), MAX_INSPECTED_ATTACHMENTS + 3);
        assert!(
            extracted[..MAX_INSPECTED_ATTACHMENTS]
                .iter()
                .all(|e| matches!(e, Extracted::Text(_)))
        );
        assert!(
            extracted[MAX_INSPECTED_ATTACHMENTS..]
                .iter()
                .all(|e| *e == Extracted::NotInspectable(extract::Why::TooLarge)),
            "{:?}",
            &extracted[MAX_INSPECTED_ATTACHMENTS..]
        );
    }

    #[test]
    fn override_tags() {
        assert_eq!(
            override_tag("[override: client asked for it] Card details"),
            Some(("client asked for it".into(), "Card details".into()))
        );
        assert_eq!(
            override_tag("  [OVERRIDE:yes]x"),
            Some(("yes".into(), "x".into()))
        );
        assert_eq!(override_tag("[override: ] x"), None);
        assert_eq!(override_tag("Re: [override: no] x"), None);
        assert_eq!(override_tag("[override: unclosed"), None);
        assert_eq!(override_tag(""), None);
    }
}
