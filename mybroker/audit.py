"""Write canonical, signed JSON Lines audit records and signed head anchors."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat, PublicFormat

from sentinel_sandbox.broker_kit import ToolCall

LOGGER = logging.getLogger(__name__)
ZERO_HASH = "0" * 64
DECISIONS = {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}
_lock = threading.Lock()
_writer_states: dict[tuple[Path, Path, Path, Path], WriterState] = {}
_writer_faults: dict[tuple[Path, Path, Path, Path], str] = {}
_REDACTED = "[redacted]"
_SENSITIVE_KEY_PARTS = ("token", "secret", "password", "credential", "private_key", "api_key", "access_key")
_SECRET_TEXT = re.compile(
    r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+|((?:api[_ -]?)?token|secret|password|credential)\s*[:=]\s*[^\s,;]+"
)
_PRIVATE_KEY_TEXT = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)


class AuditError(RuntimeError):
    """Raised when an audit record cannot be safely appended."""


@dataclass(frozen=True)
class WriterState:
    """In-memory signing state for one log/key/anchor configuration."""

    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    next_seq: int
    prev_hash: str


def canonical_json(value: dict[str, Any]) -> bytes:
    """Encode a JSON object in the byte format used for hashes and signatures."""
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _private_key_path() -> Path:
    return Path(os.environ.get("MYBROKER_AUDIT_KEY_PATH", ".keys/audit-ed25519.pem"))


def _public_key_path(override: Path | None = None) -> Path:
    if override is not None:
        return override
    return Path(os.environ.get("MYBROKER_AUDIT_PUBKEY_PATH", "audit/audit.pub"))


def _log_path() -> Path:
    return Path(os.environ.get("MYBROKER_AUDIT_PATH", "audit/audit.jsonl"))


def _anchor_path(log_path: Path, override: Path | None = None) -> Path:
    if override is not None:
        return override
    if path := os.environ.get("MYBROKER_AUDIT_ANCHOR_PATH"):
        return Path(path)
    return Path(f"{log_path}.head")


def _fsync_enabled() -> bool:
    value = os.environ.get("MYBROKER_AUDIT_FSYNC", "0").strip().casefold()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off", ""}:
        return False
    raise AuditError("MYBROKER_AUDIT_FSYNC must be 0 or 1")


def _atomic_write(path: Path, data: bytes, mode: int, do_fsync: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            if do_fsync:
                os.fsync(stream.fileno())
        os.replace(temporary, path)
        if do_fsync:
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


def _load_or_create_keys(
    private_path: Path, public_path: Path, log_path: Path, anchor_path: Path, do_fsync: bool
) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    if private_path.parent.resolve() == log_path.parent.resolve():
        raise AuditError("the private audit key directory must be separate from the audit log directory")
    if private_path.exists():
        try:
            loaded = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
        except (OSError, ValueError, TypeError) as exc:
            raise AuditError(f"cannot load private audit key at {private_path}: {exc}") from exc
        if not isinstance(loaded, Ed25519PrivateKey):
            raise AuditError(f"private audit key at {private_path} is not Ed25519")
        private_key = loaded
    else:
        if anchor_path.exists() or (log_path.exists() and log_path.stat().st_size > 0):
            raise AuditError("audit private key is missing while an existing log or anchor is present")
        private_key = Ed25519PrivateKey.generate()
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )
        _atomic_write(private_path, private_bytes, 0o600, do_fsync)

    public_key = private_key.public_key()
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    if not public_path.exists() or public_path.read_bytes() != public_bytes:
        _atomic_write(public_path, public_bytes, 0o644, do_fsync)
    return private_key, public_key


def _signed_head(log_path: Path, anchor_path: Path, public_key: Ed25519PublicKey) -> tuple[int, str]:
    raw_anchor = anchor_path.read_bytes()
    anchor = json.loads(raw_anchor)
    if not isinstance(anchor, dict) or set(anchor) != {"version", "seq", "hash", "signature"}:
        raise AuditError("signed audit head has invalid fields")
    content = {key: anchor[key] for key in ("version", "seq", "hash")}
    if (
        raw_anchor.rstrip(b"\r\n") != canonical_json(anchor)
        or content["version"] != 1
        or type(content["seq"]) is not int
        or not isinstance(content["hash"], str)
    ):
        raise AuditError("signed audit head is not canonical or has invalid values")
    try:
        public_key.verify(base64.b64decode(anchor["signature"], validate=True), canonical_json(content))
    except (ValueError, TypeError) as exc:
        raise AuditError(f"signed audit head has an invalid signature: {exc}") from exc
    except InvalidSignature as exc:
        raise AuditError(f"signed audit head has an invalid signature: {exc}") from exc

    with log_path.open("rb") as stream:
        stream.seek(0, os.SEEK_END)
        end = stream.tell()
        if end == 0:
            raise AuditError("signed audit head exists but the log is empty")
        position = end - 1
        while position > 0:
            stream.seek(position - 1)
            if stream.read(1) == b"\n":
                break
            position -= 1
        stream.seek(position)
        raw_record = stream.readline().rstrip(b"\r\n")
    try:
        tail = json.loads(raw_record)
        unsigned = {key: value for key, value in tail.items() if key not in {"hash", "signature"}}
        tail_hash = hashlib.sha256(canonical_json(unsigned)).hexdigest()
        public_key.verify(base64.b64decode(tail["signature"], validate=True), bytes.fromhex(tail_hash))
    except (KeyError, TypeError, ValueError) as exc:
        raise AuditError(f"last audit record cannot be verified: {exc}") from exc
    except InvalidSignature as exc:
        raise AuditError(f"last audit record cannot be verified: {exc}") from exc
    if (
        raw_record != canonical_json(tail)
        or tail.get("seq") != content["seq"]
        or tail.get("hash") != content["hash"]
        or tail_hash != content["hash"]
    ):
        raise AuditError("last audit record does not match the signed head anchor")
    return content["seq"] + 1, content["hash"]


def _writer_state(
    log_path: Path, private_path: Path, public_path: Path, anchor_path: Path, do_fsync: bool
) -> tuple[tuple[Path, Path, Path, Path], WriterState]:
    key = tuple(path.resolve() for path in (log_path, private_path, public_path, anchor_path))
    fault = _writer_faults.get(key)
    if fault is not None:
        raise AuditError(f"a previous append did not finish anchoring; stop writing and verify the log: {fault}")
    if state := _writer_states.get(key):
        return key, state

    private_key, public_key = _load_or_create_keys(private_path, public_path, log_path, anchor_path, do_fsync)
    if log_path.exists() and log_path.stat().st_size > 0:
        if not anchor_path.exists():
            raise AuditError(f"existing audit log has no head anchor: {anchor_path}")
        next_seq, prev_hash = _signed_head(log_path, anchor_path, public_key)
    else:
        if anchor_path.exists():
            raise AuditError(f"head anchor exists but audit log is empty or missing: {log_path}")
        next_seq, prev_hash = 0, ZERO_HASH
    state = WriterState(private_key, public_key, next_seq, prev_hash)
    _writer_states[key] = state
    return key, state


def _clean_text(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        if match.group(1):
            return f"{match.group(1)}{_REDACTED}"
        return f"{match.group(2)}=[redacted]"

    without_private_keys = _PRIVATE_KEY_TEXT.sub("[redacted private key]", value)
    return _SECRET_TEXT.sub(replace, without_private_keys)


def _clean(value: Any, key: str = "") -> Any:
    normalized_key = key.casefold().replace("-", "_")
    if any(part in normalized_key for part in _SENSITIVE_KEY_PARTS):
        return _REDACTED
    if isinstance(value, dict):
        return {str(child_key): _clean(child, str(child_key)) for child_key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(child) for child in value]
    if isinstance(value, str):
        return _clean_text(value)
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return str(value)


def _append_record(base_record: dict[str, Any]) -> dict[str, Any]:
    log_path = _log_path()
    private_path = _private_key_path()
    public_path = _public_key_path()
    anchor_path = _anchor_path(log_path)
    do_fsync = _fsync_enabled()

    with _lock:
        key, state = _writer_state(log_path, private_path, public_path, anchor_path, do_fsync)
        record = {**base_record, "seq": state.next_seq, "prev_hash": state.prev_hash}
        record_hash = hashlib.sha256(canonical_json(record)).hexdigest()
        signature = state.private_key.sign(bytes.fromhex(record_hash))
        record["hash"] = record_hash
        record["signature"] = base64.b64encode(signature).decode("ascii")

        log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "ab") as stream:
                stream.write(canonical_json(record) + b"\n")
                stream.flush()
                if do_fsync:
                    os.fsync(stream.fileno())
        except OSError as exc:
            _writer_faults[key] = str(exc)
            raise AuditError(f"audit append failed; stop writing and verify the log: {exc}") from exc

        anchor_content = {"version": 1, "seq": record["seq"], "hash": record_hash}
        anchor = {
            **anchor_content,
            "signature": base64.b64encode(state.private_key.sign(canonical_json(anchor_content))).decode("ascii"),
        }
        try:
            _atomic_write(anchor_path, canonical_json(anchor) + b"\n", 0o644, do_fsync)
        except OSError as exc:
            _writer_faults[key] = str(exc)
            raise AuditError(f"record appended but head anchor update failed: {exc}") from exc

        _writer_states[key] = WriterState(
            state.private_key,
            state.public_key,
            state.next_seq + 1,
            record_hash,
        )
        return record


def record_event(call: ToolCall, event: dict) -> None:
    """Append one signed, contract-shaped record for a tool call."""
    details = call.session.get("last_decision", {}) if call.agent != "unverified" else {}
    if not isinstance(details, dict):
        details = {}
    if call.agent == "unverified":
        signals = ["identity_unverified"]
        policy_ids = ["identity.verify-agent"]
        risk_score = 100
        classification = "UNSURE"
        reason = str(event.get("reason") or "Identity could not be verified; the call was blocked.")
    else:
        signals = details.get("signals", [])
        policy_ids = details.get("policy_ids", [])
        risk_score = details.get("risk_score", 0)
        classification = details.get("classification", "UNSURE")
        reason = str(event.get("reason") or details.get("reason") or "")
    inspection = call.session.get("last_inspection", {})
    if call.agent == "unverified" or not isinstance(inspection, dict):
        inspection = {}
    if call.agent != "unverified":
        inspection_signals = inspection.get("signals", [])
        if isinstance(inspection_signals, list):
            known = {
                (item.get("name"), item.get("evidence"))
                for item in signals
                if isinstance(item, dict)
            }
            signals = list(signals) if isinstance(signals, list) else []
            signals.extend(
                item
                for item in inspection_signals
                if isinstance(item, dict) and (item.get("name"), item.get("evidence")) not in known
            )
        if inspection.get("instruction_score", 0):
            policy_ids = sorted(set(policy_ids or []) | {"detection.instruction-like-content"})
            risk_score = max(int(risk_score or 0), round(float(inspection["instruction_score"]) * 100))
    record = {
        "ts": time.time(),
        "run_id": call.run_id,
        "agent": call.agent,
        "tool": call.tool,
        "decision": event.get("decision", "BLOCK"),
        "reason": reason,
        "args": _clean(call.args),
        "output": _clean(str(event.get("output", "")), "output"),
        "resource": call.resource,
        "action": call.action,
        "classification": classification,
        "signals": signals,
        "policy_ids": policy_ids,
        "risk_score": risk_score,
        "remediation": details.get("remediation", "Review the recorded outcome before retrying."),
        "external_content_read": bool(call.session.get("external_content_read", False)),
        "taint_state": call.session.get("taint_state", "clean"),
        "executed": bool(event.get("executed", False)),
        "is_error": bool(event.get("is_error", False)),
    }
    record["output_modified"] = bool(inspection.get("output_modified", False))
    record["sanitized_segments"] = inspection.get("sanitized_segments", 0)
    record["inspection_score"] = inspection.get("instruction_score", 0)
    for field in ("approved", "flag", "claimed_agent"):
        if field in event:
            record[field] = _clean(event[field], field)
    _append_record(record)


def record_policy_event(event_type: str, reason: str, details: dict[str, Any] | None = None) -> None:
    """Append a policy reload or validation-failure event using the same signed chain."""
    is_failure = event_type == "policy_validation_failure"
    base_record = {
        "ts": time.time(),
        "run_id": "",
        "agent": "broker",
        "tool": event_type,
        "decision": "MONITOR",
        "reason": _clean_text(reason),
        "args": _clean(details or {}),
        "output": "",
        "resource": "policy.acme.yaml",
        "action": "read",
        "classification": "Internal",
        "signals": [event_type],
        "policy_ids": ["broker.policy-reload"],
        "risk_score": 20 if is_failure else 0,
        "remediation": "Restore a valid policy file and verify the active policy version.",
        "external_content_read": False,
        "executed": False,
        "is_error": is_failure,
        "event_type": event_type,
    }
    _append_record(base_record)


def verify_log(
    log_path: str | Path, pubkey_path: str | Path | None = None, anchor_path: str | Path | None = None
):
    """Verify a log file and return its structured finding."""
    from mybroker.audit_verify import verify_log as verify

    log = Path(log_path)
    public = _public_key_path(Path(pubkey_path) if pubkey_path is not None else None)
    anchor = _anchor_path(log, Path(anchor_path) if anchor_path is not None else None)
    return verify(log, public, anchor)
