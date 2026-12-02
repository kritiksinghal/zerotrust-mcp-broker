"""Verify canonical audit chains, Ed25519 signatures, and signed head anchors."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mybroker.audit import DECISIONS, ZERO_HASH, canonical_json

REQUIRED_FIELDS = {"seq", "ts", "run_id", "agent", "tool", "decision", "reason"}
INTEGRITY_FIELDS = {"prev_hash", "hash", "signature"}


@dataclass(frozen=True)
class Finding:
    """The first integrity problem, including its record sequence and physical line."""

    kind: str
    seq: int
    line: int
    message: str


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of a chain verification."""

    ok: bool
    finding: Finding | None
    records: int
    last_seq: int | None
    last_hash: str | None
    anchor_missing: bool


def _finding(
    kind: str, seq: int, line: int, message: str, count: int, last_seq: int | None, last_hash: str | None
) -> VerificationResult:
    return VerificationResult(False, Finding(kind, seq, line, message), count, last_seq, last_hash, False)


def _decode_signature(value: Any) -> bytes:
    if not isinstance(value, str):
        raise TypeError("signature is missing")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("signature is not valid base64") from exc


def _public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("public key is not Ed25519")
    return key


def _load_records(path: Path) -> tuple[list[tuple[int, bytes, dict[str, Any] | None]], str | None]:
    try:
        lines = path.read_bytes().splitlines()
    except OSError as exc:
        return [], f"cannot read log: {exc}"
    parsed: list[tuple[int, bytes, dict[str, Any] | None]] = []
    for line_number, raw in enumerate(lines, start=1):
        if not raw:
            parsed.append((line_number, raw, None))
            continue
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            value = None
        parsed.append((line_number, raw, value if isinstance(value, dict) else None))
    return parsed, None


def verify_log(
    log_path: str | Path,
    pubkey_path: str | Path,
    anchor_path: str | Path,
) -> VerificationResult:
    """Verify every canonical record, its signature, and the signed head anchor."""
    log = Path(log_path)
    public_path = Path(pubkey_path)
    anchor_file = Path(anchor_path)
    parsed, read_error = _load_records(log)
    if read_error is not None:
        return _finding("MODIFIED", 0, 1, read_error, 0, None, None)

    public_key: Ed25519PublicKey | None = None
    if parsed or anchor_file.exists():
        try:
            public_key = _public_key(public_path)
        except (OSError, ValueError, TypeError) as exc:
            first_seq = 0
            return _finding(
                "BAD_SIGNATURE",
                first_seq,
                1,
                f"cannot load public key {public_path}: {exc}",
                len(parsed),
                None,
                None,
            )

    sequences = [
        record.get("seq")
        for _, _, record in parsed
        if isinstance(record, dict) and type(record.get("seq")) is int
    ]
    seen_sequences: set[int] = set()
    previous_hash = ZERO_HASH
    expected_seq = 0

    for index, (line_number, raw, record) in enumerate(parsed):
        if record is None:
            return _finding("MODIFIED", expected_seq, line_number, "line is not a JSON object", len(parsed), None, None)
        seq = record.get("seq")
        if type(seq) is not int or seq < 0:
            return _finding("MODIFIED", expected_seq, line_number, "seq must be a non-negative integer", len(parsed), None, None)
        if seq in seen_sequences:
            return _finding("INSERTED", seq, line_number, "duplicate sequence number", len(parsed), None, None)
        if seq != expected_seq:
            expected_is_later = expected_seq in sequences[index + 1 :]
            kind = "REORDERED" if seq < expected_seq or expected_is_later else "DELETED"
            return _finding(
                kind,
                expected_seq if kind == "DELETED" else seq,
                line_number,
                f"expected sequence {expected_seq}, found {seq}",
                len(parsed),
                None,
                None,
            )
        seen_sequences.add(seq)

        missing = (REQUIRED_FIELDS | INTEGRITY_FIELDS) - record.keys()
        if missing:
            return _finding(
                "MODIFIED",
                seq,
                line_number,
                f"missing fields: {', '.join(sorted(missing))}",
                len(parsed),
                seq - 1 if seq else None,
                previous_hash,
            )
        if record.get("decision") not in DECISIONS:
            return _finding("MODIFIED", seq, line_number, "decision is not one of the four allowed values", len(parsed), None, None)
        if not isinstance(record.get("ts"), (str, int, float)) or isinstance(record.get("ts"), bool):
            return _finding("MODIFIED", seq, line_number, "ts must be a string or number", len(parsed), None, None)
        for field in ("run_id", "agent", "tool", "reason"):
            if not isinstance(record.get(field), str):
                return _finding("MODIFIED", seq, line_number, f"{field} must be a string", len(parsed), None, None)
        if record.get("prev_hash") != previous_hash:
            return _finding("MODIFIED", seq, line_number, "prev_hash does not match the preceding record", len(parsed), None, None)

        unsigned = {key: value for key, value in record.items() if key not in {"hash", "signature"}}
        try:
            digest = hashlib.sha256(canonical_json(unsigned)).hexdigest()
            serialized = canonical_json(record)
        except (TypeError, ValueError) as exc:
            return _finding("MODIFIED", seq, line_number, f"record is not canonical JSON: {exc}", len(parsed), None, None)
        if record.get("hash") != digest:
            return _finding("MODIFIED", seq, line_number, "record hash does not match canonical content", len(parsed), None, None)
        try:
            signature = _decode_signature(record.get("signature"))
            assert public_key is not None
            public_key.verify(signature, bytes.fromhex(digest))
        except (ValueError, InvalidSignature, AssertionError) as exc:
            return _finding("BAD_SIGNATURE", seq, line_number, f"record signature verification failed: {exc}", len(parsed), None, None)
        if raw != serialized:
            return _finding("MODIFIED", seq, line_number, "record is not serialized as canonical JSON", len(parsed), None, None)
        previous_hash = digest
        expected_seq += 1

    last_seq = expected_seq - 1 if expected_seq else None
    last_hash = previous_hash if expected_seq else None

    if not anchor_file.exists():
        return VerificationResult(True, None, len(parsed), last_seq, last_hash, True)
    if public_key is None:
        return _finding("BAD_SIGNATURE", last_seq or 0, max(1, len(parsed)), "public key unavailable for anchor", len(parsed), last_seq, last_hash)
    try:
        raw_anchor = anchor_file.read_bytes()
        anchor = json.loads(raw_anchor)
        if not isinstance(anchor, dict):
            raise TypeError("anchor is not a JSON object")
        anchor_signature = _decode_signature(anchor.get("signature"))
        if set(anchor) != {"version", "seq", "hash", "signature"}:
            raise ValueError("anchor has unexpected or missing fields")
        anchor_content = {key: anchor[key] for key in ("version", "seq", "hash")}
        if anchor_content["version"] != 1 or type(anchor_content["seq"]) is not int:
            raise ValueError("anchor version or sequence is invalid")
        if raw_anchor.rstrip(b"\r\n") != canonical_json(anchor):
            raise ValueError("anchor is not serialized as canonical JSON")
        public_key.verify(anchor_signature, canonical_json(anchor_content))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError, InvalidSignature) as exc:
        return _finding("BAD_SIGNATURE", last_seq or 0, max(1, len(parsed)), f"head anchor signature verification failed: {exc}", len(parsed), last_seq, last_hash)

    anchor_seq = anchor_content["seq"]
    anchor_hash = anchor_content["hash"]
    if type(anchor_hash) is not str or len(anchor_hash) != 64:
        return _finding("BAD_SIGNATURE", anchor_seq, max(1, len(parsed)), "anchor hash is invalid", len(parsed), last_seq, last_hash)
    if last_seq is None or anchor_seq > last_seq:
        return _finding(
            "TRUNCATED",
            (last_seq + 1) if last_seq is not None else 0,
            len(parsed) + 1,
            f"signed head is at seq {anchor_seq}, but the log ends at seq {last_seq}",
            len(parsed),
            last_seq,
            last_hash,
        )
    if anchor_seq < last_seq:
        return _finding(
            "INSERTED",
            anchor_seq + 1,
            anchor_seq + 2,
            f"log contains records beyond signed head seq {anchor_seq}",
            len(parsed),
            last_seq,
            last_hash,
        )
    if anchor_hash != last_hash:
        return _finding("MODIFIED", anchor_seq, len(parsed), "log head hash does not match signed anchor", len(parsed), last_seq, last_hash)
    return VerificationResult(True, None, len(parsed), last_seq, last_hash, False)
