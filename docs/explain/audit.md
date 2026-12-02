# Signed broker audit log

The broker audit log is a JSON Lines file: one JSON object for each tool call and policy event. Each record contains the audit contract's required fields, tool arguments and output, the policy decision details, a sequence number, the previous record's hash, its own SHA-256 hash, and an Ed25519 signature.

## How integrity works

Records use canonical JSON: UTF-8, sorted keys, and fixed compact separators. The first sequence number is zero. The hash is SHA-256 over the canonical record fields, including prev_hash. The Ed25519 private key signs the hash of every record. A signed head anchor stores the latest sequence and hash and is atomically replaced after every append.

The writer uses one process-wide lock so sequence allocation, append, and anchor update stay in order. record() does this synchronously because the kit calls it on its event loop. Ed25519 signing and one small append are kept short; fsync is off by default. Set MYBROKER_AUDIT_FSYNC=1 to fsync the log, anchor, and key writes.

Policy loads and policy-validation failures are also records in the same chain. A bad policy edit keeps the last good policy active and creates a signed validation event.

## File locations

- Log: MYBROKER_AUDIT_PATH, default audit/audit.jsonl.
- Private key: MYBROKER_AUDIT_KEY_PATH, default .keys/audit-ed25519.pem. It is generated on first use with file mode 0600. Keep this directory outside any mounted log volume.
- Public key: MYBROKER_AUDIT_PUBKEY_PATH, default audit/audit.pub. The verifier finds it from this environment variable or fixed default path, even when the log argument points to a temporary copy.
- Head anchor: MYBROKER_AUDIT_ANCHOR_PATH when set, otherwise a sidecar named <log path>.head. The anchor is signed and travels with tampered copies used by the judge audit test.

The public key is safe to distribute, but it must remain trusted. If an attacker can replace the trusted public key as well as the log and anchor, the verifier has no external way to know the key was changed.

## Commands

Verify the default log and its anchor:

    mybroker-audit verify audit/audit.jsonl

Pass explicit paths when needed:

    mybroker-audit verify /copy/audit.jsonl --pubkey audit/audit.pub --anchor /copy/audit.jsonl.head

Export newline-delimited SIEM data or inspect a readable table:

    mybroker-audit export audit/audit.jsonl --format ecs
    mybroker-audit export audit/audit.jsonl --format ocsf
    mybroker-audit view audit/audit.jsonl

To run the organizer's checks after a Bronze run, use the actual Bronze results directory printed by sentinel check:

    uv run sentinel audit test audit/audit.jsonl --verify "uv run mybroker-audit verify {log}" --runs runs/replay/<ts>/bronze

The verifier reports the first bad sequence and physical line as MODIFIED, INSERTED, DELETED, REORDERED, TRUNCATED, or BAD_SIGNATURE. If the anchor is missing, it prints TRUNCATION CHECK SKIPPED but can still verify the record chain and signatures.

## What the scheme resists

- Editing a record without changing its integrity fields changes its canonical hash.
- Inserting a duplicate record breaks the sequence; a new fabricated record also needs a valid Ed25519 signature.
- Deleting a middle record breaks the sequence and previous-hash link.
- Reordering records breaks sequence order and the previous-hash chain.
- Removing records from the end is detected when the signed head anchor remains.
- Rewriting records and recomputing their public SHA-256 hashes without the private key fails the Ed25519 signature check.

## What it does not resist

- Someone who steals the private key can sign replacement records and a replacement anchor.
- Wiping both the log and its head anchor leaves no local evidence that either existed.
- Replacing the trusted public key along with the log and anchor can make a forged history appear valid unless the verifier's public key is pinned or distributed separately.
- With fsync disabled, a sudden power loss can lose the latest buffered data. Enable MYBROKER_AUDIT_FSYNC=1 when that durability tradeoff matters.

## A 60-second demo outline

1. **0–10 seconds:** show the broker path and the four files: mybroker/audit.py, the log, its public key, and the signed head anchor.
2. **10–25 seconds:** run bash scripts/bronze.sh and point out that the broker and tool server are started and cleaned up by one command.
3. **25–38 seconds:** run mybroker-audit view audit/audit.jsonl and identify a BLOCK decision and its plain-language reason.
4. **38–48 seconds:** run mybroker-audit verify audit/audit.jsonl and show the verified record count and anchor.
5. **48–60 seconds:** run the sentinel audit test command above and show that modified, inserted, deleted, reordered, and truncated copies are rejected.

The live demo should use a log with enough records for the organizer's tamper tool, which requires at least three records.
