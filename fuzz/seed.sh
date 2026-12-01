#!/bin/bash
# SPDX-FileCopyrightText: 2026 Coffey Labs LLC
# SPDX-License-Identifier: AGPL-3.0-only
#
# Fills <corpus-dir>/<target>/ with seed inputs taken from the repository's
# test resources, for every fuzz target:
#
#   bash fuzz/seed.sh /path/to/corpus
#
# Inputs are copied under their sha1, so running it again adds nothing twice.
# The line-protocol targets read their first byte as a read-size selector,
# so their seeds get one prefixed.
set -eu  # no pipefail: a resource directory that is missing just adds no seeds
OUT=${1:?usage: seed.sh <corpus-dir>}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
MAX=262144

add() {  # add <target> <file> [prefix-byte-octal]
  local target=$1 file=$2 prefix=${3:-}
  [ -f "$file" ] || return 0
  [ "$(stat -c %s "$file")" -le $MAX ] || return 0
  mkdir -p "$OUT/$target"
  local tmp; tmp=$(mktemp "$OUT/$target/.seed.XXXXXX")
  if [ -n "$prefix" ]; then printf "\\$prefix" > "$tmp"; fi
  cat "$file" >> "$tmp"
  mv "$tmp" "$OUT/$target/$(sha1sum "$tmp" | cut -c1-40)"
}

inline() {  # inline <target> <text> [prefix-byte-octal]
  local tmp; tmp=$(mktemp)
  printf '%b' "$2" > "$tmp"
  add "$1" "$tmp" "${3:-}"
  rm -f "$tmp"
}

# MIME: every .eml / .txt message under the test and vendored test resources
find "$ROOT/tests/resources" "$ROOT/vendor/mail-parser" "$ROOT/crates" \
  -type f \( -name '*.eml' -o -name '*.mbox' \) 2>/dev/null | while read -r f; do
  add mime_message "$f"
done
find "$ROOT/vendor/mail-parser/resources" -type f 2>/dev/null | head -2000 | while read -r f; do
  add mime_message "$f"
done

# Sieve: scripts from the vendored sieve crate's tests and the server tests
find "$ROOT/vendor/sieve-rs" "$ROOT/tests/resources" "$ROOT/resources" \
  -type f \( -name '*.sieve' -o -name '*.svtest' -o -name '*.siv' \) 2>/dev/null | while read -r f; do
  add sieve_compile "$f"
done

# JMAP: request bodies from the test resources
find "$ROOT/tests/resources/jmap" "$ROOT/crates/jmap-proto" -type f -name '*.json' 2>/dev/null | while read -r f; do
  add jmap_request "$f"
done
inline jmap_request '{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Email/query",{"accountId":"a","filter":{"text":"x"},"sort":[{"property":"receivedAt","isAscending":false}],"limit":10},"0"],["Email/get",{"accountId":"a","#ids":{"resultOf":"0","name":"Email/query","path":"/ids"},"properties":["subject","from"]},"1"]]}'
inline jmap_request '{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Mailbox/get",{"accountId":"a","ids":null},"0"],["Mailbox/set",{"accountId":"a","create":{"k":{"name":"x","parentId":null}}},"1"],["Email/set",{"accountId":"a","update":{"e":{"keywords/$seen":true}}},"2"]]}'
inline jmap_request '{"@type":"Request","id":"r1","using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"hello":true},"0"]]}'
inline jmap_request '{"@type":"WebSocketPushEnable","dataTypes":["Email"],"pushState":"abc"}'

# Sieve scripts and JMAP request bodies written inline in the Rust tests
python3 -I - "$ROOT" "$OUT" <<'PY'
import hashlib, os, re, sys
root, out = sys.argv[1], sys.argv[2]
lit = re.compile(r'r(#+)"(.*?)"\1|"((?:[^"\\]|\\.)*)"', re.S)
def save(target, text):
    data = text.encode()
    if not data or len(data) > 262144:
        return
    os.makedirs(f"{out}/{target}", exist_ok=True)
    with open(f"{out}/{target}/{hashlib.sha1(data).hexdigest()}", "wb") as fh:
        fh.write(data)
for base in ("crates", "tests/src", "vendor/sieve-rs/src"):
    for dirpath, _, files in os.walk(os.path.join(root, base)):
        for name in files:
            if not name.endswith(".rs"):
                continue
            try:
                src = open(os.path.join(dirpath, name), encoding="utf-8").read()
            except (OSError, UnicodeDecodeError):
                continue
            for m in lit.finditer(src):
                text = m.group(2) if m.group(2) is not None else m.group(3)
                if m.group(3) is not None:
                    text = text.replace('\\"', '"').replace("\\n", "\n").replace("\\r", "\r").replace("\\\\", "\\")
                if re.search(r'^\s*require\s', text, re.M) or re.search(r'\b(fileinto|discard|keep|redirect|vacation)\b[^;]*;', text):
                    save("sieve_compile", text)
                if '"methodCalls"' in text or '"using"' in text:
                    save("jmap_request", text)
PY

# IMAP: command scripts from the IMAP tests (prefix 0x00: whole-read chunks
# of 1 byte; 0xff: rev2 + UTF8, larger reads)
find "$ROOT/tests/resources/imap" "$ROOT/tests/resources/imap-test" -type f 2>/dev/null | head -500 | while read -r f; do
  add imap_command "$f" 377
done
for cmd in \
  'A1 LOGIN user pass\r\nA2 SELECT INBOX\r\nA3 UID FETCH 1:* (FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)] BINARY[1]<0.100>)\r\n' \
  'A1 AUTHENTICATE PLAIN AGFiYwBkZWY=\r\nA2 SEARCH CHARSET UTF-8 OR (FROM "a" SINCE 1-Jan-2020) NOT (SEEN) MODSEQ 5\r\n' \
  'A1 APPEND INBOX (\\Seen) "01-Jan-2020 00:00:00 +0000" {11+}\r\nHello world\r\nA2 STORE 1:3 +FLAGS.SILENT (\\Deleted)\r\n' \
  'A1 UID SORT (REVERSE ARRIVAL) UTF-8 ALL\r\nA2 THREAD REFERENCES UTF-8 ALL\r\nA3 LIST (SUBSCRIBED) "" ("*" "%") RETURN (CHILDREN STATUS (MESSAGES UNSEEN))\r\n' \
  'A1 SETACL INBOX user +rw\r\nA2 GETQUOTAROOT INBOX\r\nA3 UIDBATCHES 100 1:2\r\nA4 MOVE 1 Trash\r\nA5 RENAME a b\r\nA6 ENABLE UTF8=ACCEPT\r\n'; do
  inline imap_command "$cmd" 377
  inline imap_command "$cmd" 000
done

# SMTP: sessions, and the LMTP/SMTP scripts under the test resources
find "$ROOT/tests/resources/smtp" -type f \( -name '*.txt' -o -name '*.eml' \) 2>/dev/null | head -300 | while read -r f; do
  add smtp_request "$f" 377
done
for s in \
  'EHLO a.example\r\nMAIL FROM:<a@b.c> SIZE=100 BODY=8BITMIME SMTPUTF8 RET=HDRS ENVID=x\r\nRCPT TO:<d@e.f> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;d@e.f\r\nDATA\r\nSubject: x\r\n\r\n..dot\r\n.\r\nQUIT\r\n' \
  'EHLO a\r\nAUTH PLAIN\r\nAGFiYwBkZWY=\r\nMAIL FROM:<> \r\nRCPT TO:<postmaster>\r\nBDAT 5 LAST\r\nhelloRSET\r\n' \
  'HELO x\r\nVRFY y\r\nEXPN z\r\nHELP\r\nNOOP\r\nETRN example.org\r\nATRN a.b,c.d\r\nBURL imap://x;urlauth=y LAST\r\nSTARTTLS\r\n' \
  'LHLO x\r\nMAIL FROM:<"quoted local"@[IPv6:::1]> REQUIRETLS MT-PRIORITY=3 HOLDFOR=10\r\nRCPT TO:<a@b> RRVS=2030-01-01T00:00:00Z\r\n'; do
  inline smtp_request "$s" 377
  inline smtp_request "$s" 002
done

# ManageSieve and POP3: sessions
for s in \
  'AUTHENTICATE "PLAIN" "AGFiYwBkZWY="\r\nCAPABILITY\r\nPUTSCRIPT "x" {20+}\r\nkeep; discard; stop;\r\nSETACTIVE "x"\r\nGETSCRIPT "x"\r\nRENAMESCRIPT "x" "y"\r\nCHECKSCRIPT {5}\r\nkeep;\r\nHAVESPACE "x" 100\r\nLISTSCRIPTS\r\nDELETESCRIPT "y"\r\nLOGOUT\r\n'; do
  inline managesieve_command "$s" 377
  inline managesieve_command "$s" 000
done
for s in \
  'USER a\r\nPASS b\r\nSTAT\r\nLIST\r\nLIST 1\r\nUIDL\r\nTOP 1 10\r\nRETR 1\r\nDELE 1\r\nDELE 2\r\nRSET\r\nNOOP\r\nQUIT\r\n' \
  'CAPA\r\nSTLS\r\nUTF8\r\nAUTH PLAIN AGFiYwBkZWY=\r\nAUTH XOAUTH2\r\nAPOP a c4c9334bac560ecc979e58001b3e22fb\r\n'; do
  inline pop3_command "$s" 377
  inline pop3_command "$s" 000
done

for d in "$OUT"/*/; do echo "$(basename "$d"): $(ls "$d" | wc -l) seeds"; done
