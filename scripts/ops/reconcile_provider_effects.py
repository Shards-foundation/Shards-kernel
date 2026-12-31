"""Read-only reconciliation of provider effects against the audit hash chain.

This tool correlates the durable provider-effect journal
(``provider_effect_journal``) with the kernel's hash-chained audit ledger
(``audit_entries``) for the same request, operation and signed permit.

It is deliberately narrow:

* both SQLite databases are opened with ``mode=ro`` and ``query_only``;
* it never inserts, updates or deletes a row, and never fabricates an audit
  outcome;
* it never calls GitHub, retries a provider effect or removes a label;
* it reports a bounded classification and exits non-zero on an incident.

The critical case is a journal ``SUCCEEDED`` record whose matching audit
intent exists but whose audit outcome is absent. That is **not** complete
evidence that the effect was authorised and completed end-to-end, even though
the provider journal says the effect was applied. An operator must reconcile
the external provider state (for example, read the label in GitHub) before
recording an incident decision outside the signed chain.

Examples:
    python scripts/ops/reconcile_provider_effects.py \
        --audit-db /var/lib/shards-kernel/github-operator/audit.sqlite3 \
        --journal-db /var/lib/shards-kernel/github-operator/provider-journal.sqlite3

Exit codes: ``0`` clean, ``2`` incident or attention required, ``1`` tool error.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import stat
import sys
from contextlib import closing
from pathlib import Path
from typing import Any, cast
from urllib.parse import quote

from shards_kernel.audit.replay import replay_and_verify
from shards_kernel.providers.github_issue_label import (
    TOOL_NAME,
    ProviderValidationError,
    derive_operation_id,
)

PROVIDER = "github"
ACTION = "add_label"
JOURNAL_TABLE = "provider_effect_journal"
AUDIT_TABLE = "audit_entries"

SUCCEEDED = "SUCCEEDED"
NOT_APPLIED = "NOT_APPLIED"
UNKNOWN = "UNKNOWN"
INTENT = "INTENT"
DISPATCHED = "DISPATCHED"
KNOWN_STATES = frozenset({SUCCEEDED, NOT_APPLIED, UNKNOWN, INTENT, DISPATCHED})

COMPLETE_SUCCEEDED = "COMPLETE_SUCCEEDED"
COMPLETE_NOT_APPLIED = "COMPLETE_NOT_APPLIED"
INCIDENT_EFFECT_APPLIED_NO_OUTCOME = "INCIDENT_EFFECT_APPLIED_NO_OUTCOME"
INCIDENT_NOT_APPLIED_NO_OUTCOME = "INCIDENT_NOT_APPLIED_NO_OUTCOME"
INCIDENT_OUTCOME_MISMATCH = "INCIDENT_OUTCOME_MISMATCH"
INCIDENT_INTENT_MISSING = "INCIDENT_INTENT_MISSING"
INCIDENT_JOURNAL_RECORD_MISSING = "INCIDENT_JOURNAL_RECORD_MISSING"
QUARANTINED_UNKNOWN = "QUARANTINED_UNKNOWN"
OPEN_OPERATION = "OPEN_OPERATION"
BINDING_MISMATCH = "BINDING_MISMATCH"
PREDISPATCH_DENIED = "PREDISPATCH_DENIED"

_INCIDENT = frozenset(
    {
        INCIDENT_EFFECT_APPLIED_NO_OUTCOME,
        INCIDENT_NOT_APPLIED_NO_OUTCOME,
        INCIDENT_OUTCOME_MISMATCH,
        INCIDENT_INTENT_MISSING,
        INCIDENT_JOURNAL_RECORD_MISSING,
        BINDING_MISMATCH,
    }
)
_ATTENTION = frozenset({QUARANTINED_UNKNOWN, OPEN_OPERATION, PREDISPATCH_DENIED})

# Kernel-generated denials before provider dispatch. Runtime checks can
# already be inside execution_scope when they deny the request.
# A tool-generated error can be produced after an external effect, so it must
# stay an incident rather than being classified as a safe non-effect.
_PRE_DISPATCH_DENIAL_ERRORS = frozenset(
    {
        "Tool execution failed: PERMIT_EXPIRED_BEFORE_DISPATCH",
        "Tool execution failed: TIME_LIMIT_NOT_ENFORCEABLE: "
        "synchronous execution cannot enforce max_time_ms",
    }
)
_PRE_DISPATCH_DENIAL_PREFIXES = (
    "Tool execution failed: Execution denied by hook: ",
    "Tool execution failed: Call budget exceeded: ",
)


class ReconcileError(Exception):
    """A bounded, path-free reconciliation failure."""


def _validate_source(path: Path) -> Path:
    if not isinstance(path, Path) or not path.is_absolute():
        raise ReconcileError("ABSOLUTE_SOURCE_PATH_REQUIRED")
    try:
        info = path.lstat()
    except OSError as exc:
        raise ReconcileError("SOURCE_UNAVAILABLE") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ReconcileError("SOURCE_MUST_BE_REGULAR_FILE")
    return path


def _readonly_uri(path: Path) -> str:
    return "file:" + quote(str(path), safe="/") + "?mode=ro"


def _connect_readonly(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(_readonly_uri(path), uri=True)
    connection.execute("PRAGMA query_only = ON")
    return connection


def _require_table(connection: sqlite3.Connection, table: str, code: str) -> None:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    if row is None:
        raise ReconcileError(code)


def _load_journal(path: Path) -> list[dict[str, Any]]:
    with closing(_connect_readonly(path)) as connection:
        _require_table(connection, JOURNAL_TABLE, "JOURNAL_TABLE_MISSING")
        rows = connection.execute(
            """
            SELECT operation_id, provider, resource, action, params_sha256,
                   request_id, permit_id, state, attempts, created_ms,
                   updated_ms, provider_ref, detail
            FROM provider_effect_journal
            ORDER BY created_ms ASC, operation_id ASC
            """
        ).fetchall()
    return [
        {
            "operation_id": str(row[0]),
            "provider": str(row[1]),
            "resource": str(row[2]),
            "action": str(row[3]),
            "params_sha256": str(row[4]),
            "request_id": str(row[5]),
            "permit_id": str(row[6]),
            "state": str(row[7]),
            "attempts": int(row[8]),
            "created_ms": int(row[9]),
            "updated_ms": int(row[10]),
            "provider_ref": str(row[11]),
            "detail": str(row[12]),
        }
        for row in rows
    ]


def _load_audit(path: Path, kernel_id: str | None) -> tuple[str, list[dict[str, Any]], bool]:
    with closing(_connect_readonly(path)) as connection:
        _require_table(connection, AUDIT_TABLE, "AUDIT_TABLE_MISSING")
        kernel_rows = connection.execute(
            "SELECT DISTINCT kernel_id FROM audit_entries ORDER BY kernel_id ASC"
        ).fetchall()
        available = [str(row[0]) for row in kernel_rows]
        # Reachable empty-ledger guard: `available` comes from the same table
        # that supplies `rows`, so a non-empty `available` always yields at
        # least one payload. A second post-load check would be dead code.
        if not available:
            raise ReconcileError("AUDIT_LEDGER_EMPTY")
        if kernel_id is None:
            if len(available) != 1:
                raise ReconcileError("KERNEL_ID_REQUIRED")
            kernel_id = available[0]
        elif kernel_id not in available:
            raise ReconcileError("KERNEL_ID_NOT_FOUND")
        rows = connection.execute(
            """
            SELECT payload_json FROM audit_entries
            WHERE kernel_id = ?
            ORDER BY ledger_seq ASC
            """,
            (kernel_id,),
        ).fetchall()

    entries: list[dict[str, Any]] = []
    for row in rows:
        try:
            payload = json.loads(row[0])
        except (TypeError, ValueError) as exc:
            raise ReconcileError("AUDIT_ROW_MALFORMED") from exc
        if not isinstance(payload, dict):
            raise ReconcileError("AUDIT_ROW_MALFORMED")
        entries.append(payload)

    expected_root = str(entries[-1].get("entry_hash") or "")
    verified, _errors = replay_and_verify(entries, expected_root_hash=expected_root)
    if not verified:
        raise ReconcileError("AUDIT_CHAIN_INVALID")
    return cast(str, kernel_id), entries, True


def _expected_operation_id(record: dict[str, Any]) -> str | None:
    try:
        return derive_operation_id(
            request_id=record["request_id"],
            permit_id=record["permit_id"],
            params_sha256=record["params_sha256"],
        )
    except (ProviderValidationError, KeyError, TypeError):
        return None


def _classify(
    record: dict[str, Any], entries: list[dict[str, Any]]
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    intent, outcome = _journal_evidence(record, entries)
    state = record["state"]

    if (
        record["provider"] != PROVIDER
        or record["action"] != ACTION
        or _expected_operation_id(record) != record["operation_id"]
        or state not in KNOWN_STATES
    ):
        return BINDING_MISMATCH, intent, outcome

    if state == SUCCEEDED:
        if not intent:
            return INCIDENT_INTENT_MISSING, intent, outcome
        if not outcome:
            return INCIDENT_EFFECT_APPLIED_NO_OUTCOME, intent, outcome
        if all(item.get("decision") == "ALLOW" and not item.get("error") for item in outcome):
            return COMPLETE_SUCCEEDED, intent, outcome
        return INCIDENT_OUTCOME_MISMATCH, intent, outcome

    if state == NOT_APPLIED:
        if not intent:
            return INCIDENT_INTENT_MISSING, intent, outcome
        if not outcome:
            return INCIDENT_NOT_APPLIED_NO_OUTCOME, intent, outcome
        if all(item.get("decision") == "DENY" and not _is_pre_dispatch_denial(item)
               for item in outcome):
            return COMPLETE_NOT_APPLIED, intent, outcome
        return INCIDENT_OUTCOME_MISMATCH, intent, outcome

    if state == UNKNOWN:
        return QUARANTINED_UNKNOWN, intent, outcome
    return OPEN_OPERATION, intent, outcome


def _is_pre_dispatch_denial(entry: dict[str, Any]) -> bool:
    """Return whether an audit outcome proves provider dispatch never began."""
    error = entry.get("error")
    if not isinstance(error, str):
        return False
    if error == "REPLAY_DETECTED":
        reasons = entry.get("permit_denial_reasons")
        return isinstance(reasons, (list, tuple)) and "REPLAY_DETECTED" in reasons
    if error in _PRE_DISPATCH_DENIAL_ERRORS:
        return True
    return any(error.startswith(prefix) for prefix in _PRE_DISPATCH_DENIAL_PREFIXES)


def _audit_binding(entry: dict[str, Any]) -> tuple[str, str, str] | None:
    """Return the request/permit/params binding an entry can correlate on."""
    request_id = entry.get("request_id")
    permit_id = entry.get("permit_digest")
    params_hash = entry.get("params_hash")
    # The adapter accepts bounded printable request IDs. Both digests are
    # canonical SHA-256 hex strings in a signed v2 provider execution.
    if not isinstance(request_id, str) or not re.fullmatch(r"[ -~]{1,100}", request_id):
        return None
    if not isinstance(permit_id, str) or not re.fullmatch(r"[0-9a-f]{64}", permit_id):
        return None
    if not isinstance(params_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", params_hash):
        return None
    return request_id, permit_id, params_hash


def _pair_outcomes_with_intents(
    entries: list[dict[str, Any]],
) -> dict[int, list[dict[str, Any]]]:
    """Assign each outcome to the nearest preceding intent with its binding.

    A single outcome must not clear more than one intent, and an outcome that
    precedes an intent is not evidence about it. Otherwise a repeated
    same-binding intent, or an earlier attempt's denial, could mask a lost
    journal row for a later effect.
    """
    latest_intent: dict[tuple[str, str, str], int] = {}
    paired: dict[int, list[dict[str, Any]]] = {}
    for index, entry in enumerate(entries):
        if entry.get("tool_name") != TOOL_NAME:
            continue
        binding = _audit_binding(entry)
        if binding is None:
            continue
        phase = entry.get("audit_phase")
        if phase == "intent":
            latest_intent[binding] = index
        elif phase == "outcome":
            intent_index = latest_intent.get(binding)
            if intent_index is not None:
                paired.setdefault(intent_index, []).append(entry)
    return paired


def _denied_before_dispatch(outcomes: list[dict[str, Any]]) -> bool:
    return bool(outcomes) and all(
        item.get("decision") == "DENY" and _is_pre_dispatch_denial(item)
        for item in outcomes
    )


def _journal_evidence(
    record: dict[str, Any], entries: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Separate denied attempts from evidence of the single journalled effect."""
    binding = (record["request_id"], record["permit_id"], record["params_sha256"])
    paired = _pair_outcomes_with_intents(entries)
    intents = []
    outcomes = []
    denied = []
    for index, entry in enumerate(entries):
        if entry.get("tool_name") != TOOL_NAME or entry.get("audit_phase") != "intent":
            continue
        if _audit_binding(entry) != binding or entry.get("decision") != "ALLOW":
            continue
        intents.append(entry)
        group = paired.get(index, [])
        if _denied_before_dispatch(group):
            denied.extend(group)
        else:
            outcomes.extend(group)
    # Denials alone cannot complete a terminal row. Keep them as conflicting
    # evidence in that case. Never split a contradictory group in two.
    return intents, outcomes or denied


def _audit_only_classifications(
    entries: list[dict[str, Any]], journal_classes: dict[str, str]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Report unaccounted intents and independently proven denied attempts.

    An intent that is followed by matching kernel-generated pre-dispatch
    denials cannot have produced a provider effect. Every other audit-only
    intent stays an incident because a lost or mismatched journal is possible.
    """
    incidents: list[dict[str, Any]] = []
    pre_dispatch: list[dict[str, Any]] = []
    paired = _pair_outcomes_with_intents(entries)
    for index, entry in enumerate(entries):
        if entry.get("audit_phase") != "intent" or entry.get("tool_name") != TOOL_NAME:
            continue
        binding = _audit_binding(entry)
        if binding is None or entry.get("decision") != "ALLOW":
            # Chain integrity does not guarantee a usable provider intent.
            # Identify the row without inventing an operation ID or echoing
            # malformed, potentially unbounded fields.
            incidents.append({
                "classification": BINDING_MISMATCH,
                "audit_phase": "intent",
                "ledger_seq": index,
                "operation_id": None,
            })
            continue
        request_id, permit_id, params_hash = binding
        operation_id = derive_operation_id(
            request_id=request_id, permit_id=permit_id, params_sha256=params_hash,
        )
        outcomes = paired.get(index, [])
        denied = _denied_before_dispatch(outcomes)
        # A complete effect can share its ID with an independently denied
        # attempt. Keep that attempt visible without reusing its denial.
        classification = journal_classes.get(operation_id)
        if classification is not None and not (
            denied and classification in {COMPLETE_SUCCEEDED, COMPLETE_NOT_APPLIED}
        ):
            continue
        record: dict[str, Any] = {
            "operation_id": operation_id,
            "request_id": request_id,
            "permit_id": permit_id,
            "audit_phase": "intent",
        }
        if denied:
            record["classification"] = PREDISPATCH_DENIED
            record["outcome_error"] = outcomes[0].get("error")
            pre_dispatch.append(record)
        else:
            record["classification"] = INCIDENT_JOURNAL_RECORD_MISSING
            incidents.append(record)
    return incidents, pre_dispatch


def reconcile(
    audit_db: Path,
    journal_db: Path,
    *,
    kernel_id: str | None = None,
) -> dict[str, Any]:
    """Correlate one audit ledger and one provider journal, read-only."""
    audit_path = _validate_source(Path(audit_db))
    journal_path = _validate_source(Path(journal_db))

    kernel_id, audit_entries, chain_verified = _load_audit(audit_path, kernel_id)
    journal_records = _load_journal(journal_path)

    by_request: dict[str, list[dict[str, Any]]] = {}
    for entry in audit_entries:
        request_id = entry.get("request_id")
        if isinstance(request_id, str):
            by_request.setdefault(request_id, []).append(entry)

    records: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for record in journal_records:
        classification, intent, outcome = _classify(
            record, by_request.get(record["request_id"], [])
        )
        counts[classification] = counts.get(classification, 0) + 1
        records.append(
            {
                "operation_id": record["operation_id"],
                "request_id": record["request_id"],
                "permit_id": record["permit_id"],
                "resource": record["resource"],
                "action": record["action"],
                "state": record["state"],
                "provider_ref": record["provider_ref"],
                "detail": record["detail"],
                "audit_intent": bool(intent),
                "audit_outcome": bool(outcome),
                "outcome_decision": outcome[0].get("decision") if outcome else None,
                "outcome_error": outcome[0].get("error") if outcome else None,
                "classification": classification,
            }
        )

    audit_only, audit_only_pre_dispatch = _audit_only_classifications(
        audit_entries, {row["operation_id"]: row["classification"] for row in records}
    )
    for item in audit_only + audit_only_pre_dispatch:
        classification = item["classification"]
        counts[classification] = counts.get(classification, 0) + 1

    if audit_only or any(key in _INCIDENT for key in counts):
        status = "INCIDENT"
    elif any(key in _ATTENTION for key in counts):
        status = "ATTENTION"
    else:
        status = "CLEAN"

    halt_entries = sum(1 for entry in audit_entries if entry.get("audit_phase") == "halt")
    return {
        "status": status,
        "tool": TOOL_NAME,
        "kernel_id": kernel_id,
        "audit_chain_verified": chain_verified,
        "journal_records": len(journal_records),
        "audit_entries": len(audit_entries),
        "audit_halt_entries": halt_entries,
        "counts": dict(sorted(counts.items())),
        "records": records,
        "audit_only_incidents": audit_only,
        "audit_only_pre_dispatch": audit_only_pre_dispatch,
        "scope": (
            "single-host read-only correlation; no provider call, no repair, "
            "no retry and no fabricated audit entry"
        ),
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-db", type=Path, required=True)
    parser.add_argument("--journal-db", type=Path, required=True)
    parser.add_argument(
        "--kernel-id",
        default=None,
        help="Audit kernel_id; required only when the audit DB holds more than one",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = reconcile(args.audit_db, args.journal_db, kernel_id=args.kernel_id)
    except ReconcileError as exc:
        print(json.dumps({"status": "ERROR", "error": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "CLEAN" else 2


if __name__ == "__main__":
    sys.exit(main())
