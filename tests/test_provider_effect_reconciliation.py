"""Read-only provider-effect/audit reconciliation regression tests."""

from __future__ import annotations

import json
import os
import re
import runpy
import shlex
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

import pytest

from implementations.storage import SQLiteAuditStorage
from scripts.ops import reconcile_provider_effects as rec
from shards_kernel.audit.ledger import AuditLedger
from shards_kernel.common.hashing import compute_hash_dict
from shards_kernel.common.types import Decision, KernelState
from shards_kernel.providers.github_issue_label import TOOL_NAME, derive_operation_id
from shards_kernel.providers.journal import (
    INTENT,
    NOT_APPLIED,
    SUCCEEDED,
    UNKNOWN,
    ProviderEffectJournal,
)

KERNEL_ID = "github-operator"
RESOURCE = "octo/demo"


def _params(issue: int) -> dict:
    return {"issue_number": issue, "label": "triage"}


def _operation_id(request_id: str, permit_id: str, params: dict) -> str:
    return derive_operation_id(
        request_id=request_id,
        permit_id=permit_id,
        params_sha256=compute_hash_dict(params),
    )


class _Audit:
    def __init__(self, path: Path, kernel_id: str = KERNEL_ID) -> None:
        self.ledger = AuditLedger(kernel_id, "strict", storage=SQLiteAuditStorage(str(path)))
        self.ts = 1_000

    def _tick(self) -> int:
        self.ts += 1
        return self.ts

    def intent(self, request_id: str, permit_id: str, params: dict) -> None:
        self.ledger.append(
            request_id=request_id,
            actor="agent-alice",
            intent="add one allowlisted label",
            decision=Decision.ALLOW,
            state_from=KernelState.IDLE,
            state_to=KernelState.EXECUTING,
            ts_ms=self._tick(),
            tool_name=TOOL_NAME,
            params=params,
            audit_phase="intent",
            permit_digest=permit_id,
            permit_verification="INTENT",
            permit_nonce="nonce-" + request_id,
            permit_issuer="operator",
            permit_subject="agent-alice",
            permit_max_executions=1,
        )

    def outcome(
        self,
        request_id: str,
        permit_id: str,
        params: dict,
        *,
        allow: bool,
        error: str | None = None,
        denial_reasons: tuple[str, ...] = (),
    ) -> None:
        self.ledger.append(
            request_id=request_id,
            actor="agent-alice",
            intent="add one allowlisted label",
            decision=Decision.ALLOW if allow else Decision.DENY,
            state_from=KernelState.EXECUTING,
            state_to=KernelState.COMPLETED,
            ts_ms=self._tick(),
            tool_name=TOOL_NAME,
            params=params,
            error=(None if allow else "PROVIDER_NOT_APPLIED: rejected")
            if error is None
            else error,
            audit_phase="outcome",
            permit_digest=permit_id,
            permit_verification="OUTCOME",
            permit_denial_reasons=denial_reasons,
            permit_nonce="nonce-" + request_id,
            permit_issuer="operator",
            permit_subject="agent-alice",
            permit_max_executions=1,
        )

    def halt(self) -> None:
        self.ledger.append(
            request_id="HALT",
            actor="SYSTEM",
            intent="Unhandled exception during request processing",
            decision=Decision.HALT,
            state_from=KernelState.AUDITING,
            state_to=KernelState.HALTED,
            ts_ms=self._tick(),
            error="Unhandled exception during request processing",
            audit_phase="halt",
        )


def _journal_record(
    journal: ProviderEffectJournal,
    request_id: str,
    permit_id: str,
    params: dict,
    state: str,
    *,
    operation_id: str | None = None,
) -> str:
    params_sha = compute_hash_dict(params)
    operation = operation_id or derive_operation_id(
        request_id=request_id, permit_id=permit_id, params_sha256=params_sha
    )
    journal.reserve(
        operation_id=operation,
        provider="github",
        resource=RESOURCE,
        action="add_label",
        params_sha256=params_sha,
        request_id=request_id,
        permit_id=permit_id,
    )
    if state == INTENT:
        return operation
    journal.record_outcome(
        operation,
        state,
        provider_ref=f"github:{RESOURCE}#{params['issue_number']}:{params['label']}",
        detail="" if state == SUCCEEDED else "provider rejected",
    )
    return operation


def _build_mixed(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    journal = ProviderEffectJournal(str(journal_path))
    operations: dict[str, str] = {}

    cases = [
        ("a", 7, SUCCEEDED, "outcome_allow"),
        ("b", 8, SUCCEEDED, "intent_only"),
        ("c", 9, NOT_APPLIED, "outcome_deny"),
        ("d", 10, UNKNOWN, "outcome_deny"),
        ("e", 11, INTENT, "intent_only"),
    ]
    for suffix, issue, state, shape in cases:
        request_id = "req-" + suffix
        permit_id = suffix * 64
        params = _params(issue)
        audit.intent(request_id, permit_id, params)
        if shape == "outcome_allow":
            audit.outcome(request_id, permit_id, params, allow=True)
        elif shape == "outcome_deny":
            audit.outcome(request_id, permit_id, params, allow=False)
        operations[suffix] = _journal_record(journal, request_id, permit_id, params, state)

    # Two operations share one request_id but differ by permit/params. A join
    # that only compares request_id would hide the missing outcome for "f".
    shared_params = _params(12)
    audit.intent("req-shared", "f" * 64, shared_params)
    operations["f"] = _journal_record(journal, "req-shared", "f" * 64, shared_params, SUCCEEDED)
    complete_params = _params(13)
    audit.intent("req-shared", "0" * 64, complete_params)
    audit.outcome("req-shared", "0" * 64, complete_params, allow=True)
    operations["g"] = _journal_record(journal, "req-shared", "0" * 64, complete_params, SUCCEEDED)

    audit.halt()
    return audit_path, journal_path, operations


def test_reconcile_classifies_each_operation_without_tautology(tmp_path):
    audit_path, journal_path, operations = _build_mixed(tmp_path)

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    assert report["audit_chain_verified"] is True
    assert report["journal_records"] == 7
    assert report["audit_halt_entries"] == 1
    by_operation = {record["operation_id"]: record for record in report["records"]}
    assert len(by_operation) == 7

    expected = {
        "a": rec.COMPLETE_SUCCEEDED,
        "b": rec.INCIDENT_EFFECT_APPLIED_NO_OUTCOME,
        "c": rec.COMPLETE_NOT_APPLIED,
        "d": rec.QUARANTINED_UNKNOWN,
        "e": rec.OPEN_OPERATION,
        "f": rec.INCIDENT_EFFECT_APPLIED_NO_OUTCOME,
        "g": rec.COMPLETE_SUCCEEDED,
    }
    for suffix, classification in expected.items():
        record = by_operation[operations[suffix]]
        assert record["classification"] == classification, suffix
        assert record["audit_intent"] is True

    assert by_operation[operations["b"]]["audit_outcome"] is False
    assert by_operation[operations["f"]]["audit_outcome"] is False
    assert by_operation[operations["g"]]["audit_outcome"] is True
    assert report["counts"][rec.INCIDENT_EFFECT_APPLIED_NO_OUTCOME] == 2
    assert report["counts"][rec.COMPLETE_SUCCEEDED] == 2


def test_reconcile_never_writes_and_opens_read_only(tmp_path):
    audit_path, journal_path, _operations = _build_mixed(tmp_path)

    def fingerprint(path: Path) -> tuple[int, int, int, str]:
        info = path.stat()
        connection = sqlite3.connect(str(path))
        try:
            rows = connection.execute(
                "SELECT * FROM audit_entries ORDER BY ledger_seq"
                if path == audit_path
                else "SELECT * FROM provider_effect_journal ORDER BY operation_id"
            ).fetchall()
        finally:
            connection.close()
        return info.st_ino, info.st_mtime_ns, info.st_size, repr(rows)

    before = (fingerprint(audit_path), fingerprint(journal_path))
    rec.reconcile(audit_path, journal_path)
    after = (fingerprint(audit_path), fingerprint(journal_path))
    assert before == after

    with closing(rec._connect_readonly(audit_path)) as connection:
        with pytest.raises(sqlite3.OperationalError):
            connection.execute(
                "INSERT INTO audit_entries (kernel_id, ledger_seq, entry_hash, "
                "prev_hash, ts_ms, request_id, actor, intent, decision, "
                "state_from, state_to, payload_json) "
                "VALUES ('x', 99, 'h', 'p', 1, 'r', 'a', 'i', 'ALLOW', "
                "'IDLE', 'COMPLETED', '{}')"
            )
    with closing(rec._connect_readonly(journal_path)) as connection:
        with pytest.raises(sqlite3.OperationalError):
            connection.execute("UPDATE provider_effect_journal SET state = 'SUCCEEDED' WHERE 0")


def test_reconcile_reports_audit_intent_without_journal_record(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    audit.intent("req-lost", "b" * 64, _params(21))
    ProviderEffectJournal(str(journal_path))

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    assert report["journal_records"] == 0
    assert len(report["audit_only_incidents"]) == 1
    incident = report["audit_only_incidents"][0]
    assert incident["classification"] == rec.INCIDENT_JOURNAL_RECORD_MISSING
    assert incident["request_id"] == "req-lost"


def test_pre_dispatch_denial_helper_is_strict():
    assert rec._is_pre_dispatch_denial({"error": None}) is False
    assert rec._is_pre_dispatch_denial({"error": "REPLAY_DETECTED"}) is False
    assert (
        rec._is_pre_dispatch_denial(
            {"error": "REPLAY_DETECTED", "permit_denial_reasons": ("REPLAY_DETECTED",)}
        )
        is True
    )
    assert (
        rec._is_pre_dispatch_denial(
            {"error": "Tool execution failed: PERMIT_EXPIRED_BEFORE_DISPATCH"}
        )
        is True
    )
    assert (
        rec._is_pre_dispatch_denial(
            {"error": "Tool execution failed: Execution denied by hook: risk policy"}
        )
        is True
    )
    assert (
        rec._is_pre_dispatch_denial(
            {"error": "Tool execution failed: Unexpected error: PROVIDER_JOURNAL_UNAVAILABLE"}
        )
        is False
    )


def test_reconcile_classifies_pre_dispatch_denial_as_attention(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    params = _params(21)
    audit.intent("req-replay", "3" * 64, params)
    audit.outcome(
        "req-replay",
        "3" * 64,
        params,
        allow=False,
        error="REPLAY_DETECTED",
        denial_reasons=("REPLAY_DETECTED",),
    )
    ProviderEffectJournal(str(journal_path))

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "ATTENTION"
    assert report["audit_only_incidents"] == []
    assert report["counts"] == {rec.PREDISPATCH_DENIED: 1}
    [denied] = report["audit_only_pre_dispatch"]
    assert denied["classification"] == rec.PREDISPATCH_DENIED
    assert denied["request_id"] == "req-replay"
    assert denied["outcome_error"] == "REPLAY_DETECTED"


@pytest.mark.parametrize(
    "error",
    [
        "Tool execution failed: PERMIT_EXPIRED_BEFORE_DISPATCH",
        "Tool execution failed: TIME_LIMIT_NOT_ENFORCEABLE: "
        + "synchronous execution cannot enforce max_time_ms",
        "Tool execution failed: Execution denied by hook: risk policy",
        "Tool execution failed: Call budget exceeded: call_index=2 > max_calls=1",
    ],
)
def test_reconcile_recognises_kernel_pre_dispatch_errors(tmp_path, error):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    params = _params(22)
    audit.intent("req-predispatch", "2" * 64, params)
    audit.outcome("req-predispatch", "2" * 64, params, allow=False, error=error)
    ProviderEffectJournal(str(journal_path))

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "ATTENTION"
    assert report["counts"] == {rec.PREDISPATCH_DENIED: 1}
    assert report["audit_only_incidents"] == []


def test_reconcile_keeps_ambiguous_audit_only_intent_as_incident(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    params = _params(23)
    audit.intent("req-tool-error", "5" * 64, params)
    audit.outcome(
        "req-tool-error",
        "5" * 64,
        params,
        allow=False,
        error="Tool execution failed: Unexpected error: PROVIDER_JOURNAL_UNAVAILABLE",
    )
    ProviderEffectJournal(str(journal_path))

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    assert report["counts"] == {rec.INCIDENT_JOURNAL_RECORD_MISSING: 1}
    assert report["audit_only_pre_dispatch"] == []


def test_reconcile_keeps_allow_outcome_without_journal_as_incident(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    params = _params(24)
    audit.intent("req-effect-maybe", "6" * 64, params)
    audit.outcome("req-effect-maybe", "6" * 64, params, allow=True)
    ProviderEffectJournal(str(journal_path))

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    assert report["counts"] == {rec.INCIDENT_JOURNAL_RECORD_MISSING: 1}


def test_reconcile_requires_every_matching_outcome_to_be_a_pre_dispatch_denial(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    params = _params(25)
    audit.intent("req-mixed", "7" * 64, params)
    audit.outcome(
        "req-mixed",
        "7" * 64,
        params,
        allow=False,
        error="REPLAY_DETECTED",
        denial_reasons=("REPLAY_DETECTED",),
    )
    audit.outcome("req-mixed", "7" * 64, params, allow=True)
    ProviderEffectJournal(str(journal_path))

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    assert report["counts"] == {rec.INCIDENT_JOURNAL_RECORD_MISSING: 1}


def test_reconcile_requires_replay_reason_for_pre_dispatch_proof(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    params = _params(26)
    audit.intent("req-no-reason", "8" * 64, params)
    audit.outcome("req-no-reason", "8" * 64, params, allow=False, error="REPLAY_DETECTED")
    ProviderEffectJournal(str(journal_path))

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    assert report["counts"] == {rec.INCIDENT_JOURNAL_RECORD_MISSING: 1}


def test_reconcile_does_not_use_an_outcome_before_its_intent_as_proof(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    params = _params(28)
    audit.outcome(
        "req-before",
        "a" * 64,
        params,
        allow=False,
        error="REPLAY_DETECTED",
        denial_reasons=("REPLAY_DETECTED",),
    )
    audit.intent("req-before", "a" * 64, params)
    ProviderEffectJournal(str(journal_path))

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    assert report["counts"] == {rec.INCIDENT_JOURNAL_RECORD_MISSING: 1}
    assert report["audit_only_pre_dispatch"] == []


def test_reconcile_does_not_share_one_denial_across_repeated_same_binding_intents(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    params = _params(29)
    audit.intent("req-repeat", "b" * 64, params)
    audit.intent("req-repeat", "b" * 64, params)
    audit.outcome(
        "req-repeat",
        "b" * 64,
        params,
        allow=False,
        error="REPLAY_DETECTED",
        denial_reasons=("REPLAY_DETECTED",),
    )
    ProviderEffectJournal(str(journal_path))

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    assert report["counts"] == {
        rec.PREDISPATCH_DENIED: 1,
        rec.INCIDENT_JOURNAL_RECORD_MISSING: 1,
    }
    assert len(report["audit_only_pre_dispatch"]) == 1
    assert len(report["audit_only_incidents"]) == 1


def test_reconcile_does_not_apply_an_earlier_denial_to_a_later_intent(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    params = _params(30)
    audit.intent("req-same", "e" * 64, params)
    audit.outcome(
        "req-same",
        "e" * 64,
        params,
        allow=False,
        error="REPLAY_DETECTED",
        denial_reasons=("REPLAY_DETECTED",),
    )
    audit.intent("req-same", "e" * 64, params)
    ProviderEffectJournal(str(journal_path))

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    assert report["counts"] == {
        rec.PREDISPATCH_DENIED: 1,
        rec.INCIDENT_JOURNAL_RECORD_MISSING: 1,
    }
    [incident] = report["audit_only_incidents"]
    assert incident["request_id"] == "req-same"


def test_journal_backed_repeated_binding_is_effect_accounted(tmp_path):
    """A surviving terminal row refers to one effect, not a new unmatched one.

    Same-binding intents derive the same operation id, and a terminal journal
    row blocks re-dispatch (``test_existing_label_is_idempotent_and_does_not_post``
    proves the provider never sends a second POST). The repeated intent can
    therefore only describe the already-recorded effect.
    """
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    journal = ProviderEffectJournal(str(journal_path))
    params = _params(31)
    audit.intent("req-terminal", "5" * 64, params)
    audit.intent("req-terminal", "5" * 64, params)
    audit.outcome("req-terminal", "5" * 64, params, allow=True)
    operation = _journal_record(
        journal, "req-terminal", "5" * 64, params, SUCCEEDED
    )

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "CLEAN"
    [record] = report["records"]
    assert record["operation_id"] == operation
    assert record["classification"] == rec.COMPLETE_SUCCEEDED
    assert report["audit_only_incidents"] == []
    assert report["audit_only_pre_dispatch"] == []


@pytest.mark.parametrize("state", [SUCCEEDED, NOT_APPLIED])
@pytest.mark.parametrize("order", ["before", "after", "same-intent"])
def test_terminal_effect_keeps_separate_denials_visible(tmp_path, state, order):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    args = ("req-repeated", "b" * 64, _params(31))

    def deny():
        audit.outcome(
            *args, allow=False, error="REPLAY_DETECTED", denial_reasons=("REPLAY_DETECTED",),
        )

    if order == "before":
        audit.intent(*args)
        deny()
    audit.intent(*args)
    audit.outcome(*args, allow=state == SUCCEEDED)
    if order == "after":
        audit.intent(*args)
    if order != "before":
        deny()
    journal = ProviderEffectJournal(str(journal_path))
    _journal_record(journal, *args, state)
    report = rec.reconcile(audit_path, journal_path)
    if order == "same-intent":
        assert report["status"] == "INCIDENT"
        assert report["counts"] == {rec.INCIDENT_OUTCOME_MISMATCH: 1}
        return
    expected = rec.COMPLETE_SUCCEEDED if state == SUCCEEDED else rec.COMPLETE_NOT_APPLIED
    assert report["status"] == "ATTENTION"
    assert report["counts"] == {expected: 1, rec.PREDISPATCH_DENIED: 1}
    [record] = report["records"]
    assert record["classification"] == expected
    assert record["outcome_error"] != "REPLAY_DETECTED"
    [denied] = report["audit_only_pre_dispatch"]
    assert denied["outcome_error"] == "REPLAY_DETECTED"
    assert denied["operation_id"] == record["operation_id"]


def test_journal_backed_interleaved_binding_stays_attention_when_open(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    journal = ProviderEffectJournal(str(journal_path))
    params = _params(32)
    audit.intent("req-interleaved", "6" * 64, params)
    audit.outcome("req-interleaved", "6" * 64, params, allow=True)
    audit.intent("req-interleaved", "6" * 64, params)
    operation = _journal_record(
        journal, "req-interleaved", "6" * 64, params, INTENT
    )

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "ATTENTION"
    [record] = report["records"]
    assert record["operation_id"] == operation
    assert record["classification"] == rec.OPEN_OPERATION


def test_journal_backed_not_applied_with_allow_outcome_is_incident(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    journal = ProviderEffectJournal(str(journal_path))
    params = _params(33)
    audit.intent("req-not-applied", "7" * 64, params)
    audit.intent("req-not-applied", "7" * 64, params)
    audit.outcome("req-not-applied", "7" * 64, params, allow=True)
    operation = _journal_record(
        journal, "req-not-applied", "7" * 64, params, NOT_APPLIED
    )

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    [record] = report["records"]
    assert record["operation_id"] == operation
    assert record["classification"] == rec.INCIDENT_OUTCOME_MISMATCH


def test_audit_binding_requires_request_permit_and_params():
    assert (
        rec._audit_binding(
            {"request_id": None, "permit_digest": "a" * 64, "params_hash": "b" * 64}
        )
        is None
    )
    assert (
        rec._audit_binding(
            {"request_id": "r", "permit_digest": "", "params_hash": "b" * 64}
        )
        is None
    )
    assert (
        rec._audit_binding(
            {"request_id": "r", "permit_digest": "a" * 64, "params_hash": None}
        )
        is None
    )
    assert rec._audit_binding(
        {"request_id": "r", "permit_digest": "a" * 64, "params_hash": "b" * 64}
    ) == ("r", "a" * 64, "b" * 64)


def test_pair_outcomes_ignores_orphans_and_other_tools():
    entries = [
        {
            "audit_phase": "outcome",
            "tool_name": rec.TOOL_NAME,
            "request_id": "r",
            "permit_digest": "a" * 64,
            "params_hash": "b" * 64,
        },
        {
            "audit_phase": "intent",
            "tool_name": "other.tool",
            "request_id": "r",
            "permit_digest": "a" * 64,
            "params_hash": "b" * 64,
        },
        {
            "audit_phase": "outcome",
            "tool_name": "other.tool",
            "request_id": "r",
            "permit_digest": "a" * 64,
            "params_hash": "b" * 64,
        },
        {
            "audit_phase": "halt",
            "tool_name": rec.TOOL_NAME,
            "request_id": "r",
            "permit_digest": "a" * 64,
            "params_hash": "b" * 64,
        },
    ]

    assert rec._pair_outcomes_with_intents(entries) == {}


@pytest.mark.parametrize("value", [None, "absent", "", "abc", "g" * 64, 42])
def test_unusable_params_cannot_disappear_or_prove_denial(tmp_path, monkeypatch, capsys, value):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    ProviderEffectJournal(str(journal_path))
    # Empty params yield None in the real ledger. Inject other malformed
    # digests at append time only, retaining real chain hashing and replay.
    params = {} if value in (None, "absent") else _params(21)
    with monkeypatch.context() as patch:
        if params:
            patch.setattr("shards_kernel.audit.ledger.compute_hash_dict", lambda _: value)
        audit.intent("req-bad", "a" * 64, params)
        audit.outcome(
            "req-bad", "a" * 64, params, allow=False, error="REPLAY_DETECTED",
            denial_reasons=("REPLAY_DETECTED",),
        )
    if value == "absent":
        with closing(sqlite3.connect(audit_path)) as db:
            with db:
                db.execute(
                    "UPDATE audit_entries SET payload_json=json_remove(payload_json, '$.params_hash')"
                )

    rc = rec.main(["--audit-db", str(audit_path), "--journal-db", str(journal_path)])
    report = json.loads(capsys.readouterr().out)
    assert report["audit_chain_verified"] is True
    assert (rc, report["status"]) == (2, "INCIDENT")
    assert report["counts"] == {rec.BINDING_MISMATCH: 1}
    assert report["audit_only_pre_dispatch"] == []
    [incident] = report["audit_only_incidents"]
    assert incident["ledger_seq"] == 0
    assert incident["operation_id"] is None


@pytest.mark.parametrize("request_id,permit", [("", "a" * 64), ("r", ""), ("r", "x" * 64)])
def test_malformed_provider_identifiers_are_incidents(tmp_path, request_id, permit):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    _Audit(audit_path).intent(request_id, permit, _params(21))
    ProviderEffectJournal(str(journal_path))
    report = rec.reconcile(audit_path, journal_path)
    assert report["counts"] == {rec.BINDING_MISMATCH: 1}


@pytest.mark.parametrize("field", ["request", "permit", "params"])
def test_denial_cannot_clear_a_different_binding(tmp_path, field):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    ProviderEffectJournal(str(journal_path))
    audit.intent("req", "a" * 64, _params(21))
    audit.outcome(
        "other" if field == "request" else "req",
        "b" * 64 if field == "permit" else "a" * 64,
        _params(22 if field == "params" else 21),
        allow=False, error="REPLAY_DETECTED", denial_reasons=("REPLAY_DETECTED",),
    )
    report = rec.reconcile(audit_path, journal_path)
    assert report["counts"] == {rec.INCIDENT_JOURNAL_RECORD_MISSING: 1}


@pytest.mark.parametrize("case", ["reversed", "contradictory", "predispatch"])
def test_journal_completion_requires_consistent_subsequent_outcome(tmp_path, case):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    args = ("req", "a" * 64, _params(21))
    if case == "reversed":
        audit.outcome(*args, allow=True)
    audit.intent(*args)
    if case == "contradictory":
        audit.outcome(*args, allow=True)
        audit.outcome(*args, allow=False)
    if case == "predispatch":
        audit.outcome(
            *args, allow=False, error="REPLAY_DETECTED", denial_reasons=("REPLAY_DETECTED",),
        )
    journal = ProviderEffectJournal(str(journal_path))
    _journal_record(journal, *args, NOT_APPLIED if case == "predispatch" else SUCCEEDED)
    report = rec.reconcile(audit_path, journal_path)
    assert report["status"] == "INCIDENT"
    expected = (rec.INCIDENT_EFFECT_APPLIED_NO_OUTCOME if case == "reversed"
                else rec.INCIDENT_OUTCOME_MISMATCH)
    assert report["counts"] == {expected: 1}


def test_reconcile_attention_exit_code_is_snapshot_wide(tmp_path, capsys):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    params = _params(27)
    audit.intent("req-attention", "9" * 64, params)
    audit.outcome(
        "req-attention",
        "9" * 64,
        params,
        allow=False,
        error="REPLAY_DETECTED",
        denial_reasons=("REPLAY_DETECTED",),
    )
    ProviderEffectJournal(str(journal_path))

    assert rec.main(["--audit-db", str(audit_path), "--journal-db", str(journal_path)]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "ATTENTION"


def test_incident_runbook_uses_a_readable_working_copy_and_honest_exit_code():
    doc = (
        Path(__file__).resolve().parents[1]
        / "docs/operations/GITHUB_ISSUE_LABEL_OPERATOR.md"
    ).read_text(encoding="utf-8")

    assert "sudo install -d -m 0700 /var/lib/shards-kernel/incident-<id>" not in doc
    assert (
        "sudo install -d -o root -g root -m 0700 /var/lib/shards-kernel/incident-<id>"
        not in doc
    )
    assert "sudo mkdir -m 0700 /var/lib/shards-kernel-incident/incident-<id>" in doc
    assert (
        "sudo install -d -o root -g root -m 0700 /var/lib/shards-kernel-incident"
        in doc
    )
    assert "sudo -u shards-kernel install -d -m 0700" not in doc
    assert (
        "sudo install -d -o root -g root -m 0711 /var/lib/shards-kernel-reconcile"
        in doc
    )
    assert "reconcile-<id>" in doc

    reconcile_section = doc.split("### 4. Correlate journal and audit, read-only", 1)[1]
    reconcile_command = reconcile_section.split("```", 2)[1]
    assert "sudo -u shards-kernel /opt/shards-kernel/.venv/bin/python" in reconcile_command
    assert "/var/lib/shards-kernel/incident-<id>/audit.sqlite3" not in reconcile_command
    assert "reconcile-<id>/audit.sqlite3" in reconcile_command
    assert "/var/lib/shards-kernel-reconcile/reconcile-<id>/audit.sqlite3" in reconcile_command

    assert "still exits `2` for the snapshot" in doc
    assert "fresh consistent pair" in doc and "new ID" in doc
    script = "/opt/shards-kernel/scripts/ops/reconcile_provider_effects.py"
    install = doc.split("## Install on Ubuntu/Debian ARM64", 1)[1]
    assert "sudo install -o root -g root -m 0644 scripts/ops/reconcile_provider_effects.py" in install
    assert install.index("-m venv /opt/shards-kernel/.venv") < install.index("-m pip --isolated install")
    assert install.index("--no-index") < install.index(f"{script} --help")
    assert script in reconcile_command
    assert "there is no per-record exit code" in doc
    assert "exits `0` for the new operation" not in doc
    assert "`PREDISPATCH_DENIED`" in doc


_ROOT = (0, 0)
_SERVICE = (65534, 65534)
_FAKE_OPERATOR = (60002, 60002)


# Only run these Linux recipes in a trusted disposable checkout. Do not
# inherit a caller's executable search path, shell startup files or secrets.
_P3_ENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}


def _p3_require_two_identities() -> None:
    if shutil.which("/bin/bash") is None:
        pytest.skip("bash is required for the runbook regression")
    if shutil.which("/usr/bin/sudo") is None:
        pytest.skip("the documented commands require sudo, including as root")
    if os.geteuid() == 0 and shutil.which("/usr/bin/setpriv") is None:
        pytest.skip("setpriv is required to model an unprivileged caller as root")
    if _p3_privileged(["true"]).returncode != 0:
        pytest.skip("passwordless sudo is required for the runbook regression")


def _p3_command(argv: list[str]) -> list[str]:
    """Only test-owned utilities, with fixture paths as separate operands."""
    if argv[0] not in {
        "cat", "chmod", "chown", "cmp", "cp", "install", "ln", "ls", "python3",
        "rm", "sha256sum", "stat", "test", "true",
    }:
        raise ValueError("unexpected runbook test command")
    return ["/usr/bin/" + argv[0], *argv[1:]]


def _p3_privileged(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["/usr/bin/sudo", "-n", "--", *_p3_command(argv)],
        capture_output=True, text=True, env=_P3_ENV, timeout=30,
    )


def _p3_as(uid: int, gid: int, argv: list[str]) -> subprocess.CompletedProcess:
    command = _p3_command(argv)
    if os.geteuid() == 0:
        return subprocess.run(
            [
                "/usr/bin/setpriv", f"--reuid={uid}", f"--regid={gid}",
                "--clear-groups", "--", *command,
            ],
            capture_output=True, text=True, env=_P3_ENV, timeout=30,
        )
    return subprocess.run(
        ["/usr/bin/sudo", "-n", "-u", f"#{uid}", "--", *command],
        capture_output=True, text=True, env=_P3_ENV, timeout=30,
    )


def _p3_shell_as_operator(script: str, *args: str) -> subprocess.CompletedProcess:
    if os.geteuid() == 0:
        return subprocess.run(
            [
                "/usr/bin/setpriv",
                f"--reuid={_FAKE_OPERATOR[0]}",
                f"--regid={_FAKE_OPERATOR[1]}",
                "--clear-groups",
                "--",
                "/bin/bash", "-c", script, "_", *args,
            ],
            capture_output=True, text=True, env=_P3_ENV, timeout=30,
        )
    return subprocess.run(
        ["/bin/bash", "-c", script, "_", *args],
        capture_output=True, text=True, env=_P3_ENV, timeout=30,
    )


def _p3_expand_as_caller(operand: str) -> list[str]:
    """Keep glob expansion enabled but prevent field splitting on spaces."""
    result = _p3_shell_as_operator('IFS=; set -- $1; printf "%s\n" "$@"', operand)
    assert result.returncode == 0, result.stderr
    return result.stdout.splitlines()


def _p3_install(src: Path, dst: Path, owner: tuple[int, int], mode: int) -> None:
    if os.geteuid() == 0:
        shutil.copyfile(src, dst)
        os.chown(dst, *owner)
        os.chmod(dst, mode)
        return
    result = _p3_privileged(
        ["install", "-o", str(owner[0]), "-g", str(owner[1]), "-m", f"{mode:04o}", str(src), str(dst)]
    )
    assert result.returncode == 0, result.stderr


def _p3_make_dir(path: Path, owner: tuple[int, int], mode: int) -> None:
    if os.geteuid() == 0:
        path.mkdir(parents=True)
        os.chown(path, *owner)
        os.chmod(path, mode)
        return
    result = _p3_privileged(
        ["install", "-d", "-o", str(owner[0]), "-g", str(owner[1]), "-m", f"{mode:04o}", str(path)]
    )
    assert result.returncode == 0, result.stderr


def _p3_doc_block(doc: str, *markers: str) -> str:
    for block in re.findall(r"```bash\n(.*?)```", doc, re.S):
        if all(marker in block for marker in markers):
            return block
    raise AssertionError(f"documented block not found: {markers}")


def _p3_substitute_block(
    block: str,
    *,
    evidence_base: Path,
    live_base: Path,
    reconcile_base: Path,
    signed: Path,
) -> str:
    text = block.replace("<id>", "test")
    text = text.replace("shards-kernel:shards-kernel", "65534:65534")
    text = text.replace("-u shards-kernel", "-u '#65534'")
    text = text.replace("sudo ", "sudo -n ")
    paths = {
        "/var/lib/shards-kernel-reconcile": reconcile_base,
        "/var/lib/shards-kernel-incident": evidence_base,
        "/var/lib/shards-kernel/github-operator": live_base,
        "/etc/shards-kernel/github-operator.signed.json": signed,
    }

    def substitute(match: re.Match[str]) -> str:
        # SQLite parses the inner quoted filename. Quote its entire dot
        # command once for Bash, separately from ordinary path operands.
        token = match[0]
        if token.startswith('".backup '):
            return shlex.quote(token[1:-1].replace(
                "/var/lib/shards-kernel-incident", str(evidence_base)
            ))
        return shlex.quote(str(paths[token]))

    pattern = r'"\.backup [^"]+"' + "|" + "|".join(map(re.escape, paths))
    return re.sub(pattern, substitute, text)


def _p3_run_operator(script: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["/bin/bash", "-euo", "pipefail", "-c", script],
        capture_output=True, text=True, env=_P3_ENV, timeout=30,
    )


def _p3_start_entrant(
    script: str, shim: Path, staging: Path, ready: Path, go: Path,
) -> subprocess.Popen[str]:
    # Only the delayed entrant sees this private shim. It pauses before
    # sudo and forwards the original argv to the fixed system executable.
    shim.parent.mkdir(mode=0o700)
    shim.write_text(
        "#!/bin/bash\n"
        'if [[ "$*" == *"mkdir"*"$PAUSE_STAGING"* && ! -e "$PAUSE_READY" ]]; then\n'
        '    : > "$PAUSE_READY"\n'
        '    while [ ! -e "$PAUSE_GO" ]; do sleep 0.05; done\n'
        "fi\n"
        'exec /usr/bin/sudo "$@"\n'
    )
    shim.chmod(0o700)
    return subprocess.Popen(
        ["/bin/bash", "-euo", "pipefail", "-c", script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        env={
            **_P3_ENV,
            "PATH": f"{shim.parent}:{_P3_ENV['PATH']}",
            "PAUSE_STAGING": str(staging),
            "PAUSE_READY": str(ready),
            "PAUSE_GO": str(go),
        },
    )


def _p3_stat(path: Path) -> tuple[int, int, int, int, int, int]:
    result = _p3_privileged(["stat", "-c", "%u %g %a %i %s %Y", str(path)])
    assert result.returncode == 0, result.stderr
    uid, gid, mode, inode, size, mtime = result.stdout.split()
    return int(uid), int(gid), int(mode, 8), int(inode), int(size), int(mtime)


def _p3_group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


def _p3_stop_entrant(entrant: subprocess.Popen[str], go: Path) -> None:
    """Release the shim pause and reap the whole entrant group with bounds."""
    pgid = entrant.pid
    try:
        go.touch(exist_ok=True)
    except OSError:
        # No release is possible. Proceed directly to group termination.
        deadline = time.monotonic()
    else:
        deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if entrant.poll() is not None and not _p3_group_exists(pgid):
            break
        time.sleep(0.05)
    if _p3_group_exists(pgid):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            # The process group may already have exited.
            pass
    try:
        entrant.wait(timeout=5)
    except subprocess.TimeoutExpired:
        entrant.kill()
        try:
            entrant.wait(timeout=5)
        except subprocess.TimeoutExpired:
            # Callers separately check for surviving processes.
            pass
    for pipe in (entrant.stdout, entrant.stderr):
        if pipe is not None and not pipe.closed:
            pipe.close()


def _p3_assert_no_group(pgid: int) -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if not _p3_group_exists(pgid):
            return
        time.sleep(0.05)
    raise AssertionError(f"orphan process remains in group {pgid}")


def _p3_pids_containing(fragment: str) -> list[int]:
    pids = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmd = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode(
                errors="replace"
            )
        except OSError:
            continue
        if fragment in cmd:
            pids.append(int(entry.name))
    return pids



def _p3_traversable_base() -> Path:
    # Use a trusted traversable parent independent of TMPDIR and PATH.
    # Include a space so every recipe exercises argument preservation.
    base = Path(tempfile.mkdtemp(prefix="shards p3-", dir="/tmp"))
    # Only the fixture creator can list or modify this outer directory.
    os.chmod(base, 0o711)  # nosec B103 - intentional traversal for UID 65534
    return base


def test_runbook_requires_sudo_even_as_root(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(shutil, "which", lambda name: None if name.endswith("/sudo") else name)
    with pytest.raises(pytest.skip.Exception, match="sudo"):
        _p3_require_two_identities()


def test_runbook_rejects_unexpected_privileged_command():
    with pytest.raises(ValueError, match="unexpected"):
        _p3_command(["/tmp/unknown"])


def test_runbook_cleanup_reaps_entrant_if_marker_creation_fails(tmp_path):
    if not Path("/bin/bash").exists():
        pytest.skip("requires bash and process groups")
    entrant = subprocess.Popen(
        ["/bin/bash", "-c", "exec /usr/bin/sleep 60"], start_new_session=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=_P3_ENV,
    )
    try:
        _p3_stop_entrant(entrant, tmp_path / "missing" / "go")
        assert entrant.returncode == -signal.SIGKILL
        assert entrant.stdout.closed and entrant.stderr.closed
        _p3_assert_no_group(entrant.pid)
    finally:
        if entrant.poll() is None:
            entrant.kill()
            entrant.wait(timeout=5)


def test_incident_runbook_snapshot_uses_explicit_filenames_from_an_unprivileged_shell():
    """The preserved-snapshot commands must not rely on unprivileged globs.

    The invoking shell is a different, unprivileged identity from the
    root-only snapshot, so it cannot enumerate the 0700 directory. A glob
    reaches the elevated command literally and fails with ENOENT.
    """
    _p3_require_two_identities()
    doc = (
        Path(__file__).resolve().parents[1]
        / "docs/operations/GITHUB_ISSUE_LABEL_OPERATOR.md"
    ).read_text(encoding="utf-8")
    assert "incident-<id>/*" not in doc
    assert "reconcile-<id>/*" not in doc
    for name in (
        "audit.sqlite3",
        "provider-journal.sqlite3",
        "github-operator.signed.json",
    ):
        assert f"/var/lib/shards-kernel-incident/incident-<id>/{name}" in doc

    # pytest's tmp_path ancestors are 0700, which the service identity cannot
    # traverse. Use a traversable base, as /var/lib/shards-kernel is on a host.
    base = _p3_traversable_base()
    snapshot = base / "incident-test"
    audit = "audit.sqlite3"
    journal = "provider-journal.sqlite3"
    signed = "github-operator.signed.json"
    snapshot_files = [
        str(snapshot / audit),
        str(snapshot / journal),
        str(snapshot / signed),
    ]
    snapshot_sqlite = [str(snapshot / audit), str(snapshot / journal)]

    sources = {}
    for name in (audit, journal, signed):
        source = base / f"source-{name}"
        source.write_bytes(f"payload:{name}".encode())
        sources[name] = source

    try:
        _p3_make_dir(snapshot, _ROOT, 0o700)
        for name in (audit, journal, signed):
            _p3_install(sources[name], snapshot / name, _ROOT, 0o400)

        glob_cases = [
            (["chmod", "0400"], f"{snapshot}/*"),
            (["sha256sum"], f"{snapshot}/*.sqlite3"),
        ]

        # The invoking shell cannot expand the pattern, so the literal operand
        # reaches the elevated command and that command fails ENOENT.
        for prefix, operand in glob_cases:
            expanded = _p3_expand_as_caller(operand)
            assert expanded == [operand], (operand, expanded)
            result = _p3_privileged([*prefix, *expanded])
            assert result.returncode != 0, (prefix, operand)
            assert "No such file or directory" in (
                result.stderr + result.stdout
            ), (prefix, operand, result.stderr)

        # Where a real unprivileged sudo caller exists, run the exact
        # documented command through that caller shell as well.
        if os.geteuid() != 0:
            for prefix, operand in glob_cases:
                script = 'IFS=; /usr/bin/sudo -n -- "${@:2}" $1'
                result = _p3_shell_as_operator(script, operand, *_p3_command(prefix))
                assert result.returncode != 0, script
                assert "No such file or directory" in (
                    result.stderr + result.stdout
                ), (script, result.stderr)

        assert _p3_privileged(["chmod", "0400", *snapshot_files]).returncode == 0
        hashes = _p3_privileged(["sha256sum", *snapshot_sqlite])
        assert hashes.returncode == 0, hashes.stderr
        assert len(hashes.stdout.splitlines()) == 2

        def _owner_and_mode(path: Path) -> tuple[int, int, int]:
            result = _p3_privileged(["stat", "-c", "%u %g %a", str(path)])
            assert result.returncode == 0, result.stderr
            uid, gid, mode = result.stdout.split()
            return int(uid), int(gid), int(mode, 8)

        assert _owner_and_mode(snapshot) == (*_ROOT, 0o700)
        for name in (audit, journal, signed):
            assert _owner_and_mode(snapshot / name) == (*_ROOT, 0o400)
    finally:
        _p3_privileged(["rm", "-rf", str(base)])


def test_incident_runbook_preservation_refuses_a_reused_incident_id():
    """Re-running the preservation block must not overwrite existing evidence."""
    _p3_require_two_identities()
    doc = (
        Path(__file__).resolve().parents[1]
        / "docs/operations/GITHUB_ISSUE_LABEL_OPERATOR.md"
    ).read_text(encoding="utf-8")
    block = _p3_doc_block(doc, "incident-<id>", "sqlite3", ".backup", "chmod 0400")
    assert (
        "sudo install -d -o root -g root -m 0700 /var/lib/shards-kernel/incident-<id>"
        not in doc
    )
    assert "sudo mkdir -m 0700 /var/lib/shards-kernel-incident/incident-<id>" in block
    assert "set -euo pipefail" in block

    base = _p3_traversable_base()
    evidence = base / "evidence"
    live = base / "live"
    reconcile = base / "reconcile"
    signed = base / "github-operator.signed.json"
    incident = evidence / "incident-test"

    live.mkdir()
    for name in ("audit.sqlite3", "provider-journal.sqlite3"):
        connection = sqlite3.connect(str(live / name))
        connection.execute("CREATE TABLE evidence (v TEXT)")
        connection.execute("INSERT INTO evidence VALUES (?)", (name,))
        connection.commit()
        connection.close()
    signed.write_bytes(b"SIGNED-POLICY")

    script = _p3_substitute_block(
        block,
        evidence_base=evidence,
        live_base=live,
        reconcile_base=reconcile,
        signed=signed,
    )
    script = "\n".join(
        line for line in script.splitlines() if "systemctl" not in line
    )
    # Use the real CLI when installed. Minimal runners can exercise the
    # same backup API without executing a user-writable script as root.
    if shutil.which("/usr/bin/sqlite3") is None:
        backup = (
            "import sqlite3, sys\n"
            "src, cmd = sys.argv[1:]\n"
            "if not cmd.startswith('.backup '): raise SystemExit(1)\n"
            "dst = cmd[len('.backup '):].strip().strip(chr(39))\n"
            "sqlite3.connect(src).backup(sqlite3.connect(dst))\n"
        )
        script = script.replace(
            "sudo -n sqlite3", f"sudo -n /usr/bin/python3 -I -c {shlex.quote(backup)}"
        )

    def _rows(path: Path) -> str:
        code = (
            "import sqlite3, sys; "
            "c = sqlite3.connect(sys.argv[1]); "
            "print(c.execute('SELECT v FROM evidence').fetchall()); "
            "c.close()"
        )
        result = _p3_privileged(["python3", "-I", "-c", code, str(path)])
        assert result.returncode == 0, result.stderr
        return result.stdout

    live_hashes = {
        name: _p3_privileged(["sha256sum", str(live / name)]).stdout
        for name in ("audit.sqlite3", "provider-journal.sqlite3")
    }
    signed_hash = _p3_privileged(["sha256sum", str(signed)]).stdout

    try:
        first = _p3_run_operator(script)
        assert first.returncode == 0, first.stderr

        assert _p3_stat(incident)[:3] == (*_ROOT, 0o700)
        for name in (
            "audit.sqlite3",
            "provider-journal.sqlite3",
            "github-operator.signed.json",
        ):
            assert _p3_stat(incident / name)[:3] == (*_ROOT, 0o400)
        for name in ("audit.sqlite3", "provider-journal.sqlite3"):
            assert _rows(incident / name) == _rows(live / name)
        assert (
            _p3_privileged(
                ["cmp", str(signed), str(incident / "github-operator.signed.json")]
            ).returncode
            == 0
        )

        before = {
            name: (
                _p3_stat(incident / name),
                _p3_privileged(["sha256sum", str(incident / name)]).stdout,
            )
            for name in (
                "audit.sqlite3",
                "provider-journal.sqlite3",
                "github-operator.signed.json",
            )
        }
        before_dir = _p3_stat(incident)

        second = _p3_run_operator(script)
        assert second.returncode != 0, "a reused incident id must fail closed"
        assert "File exists" in second.stderr, second.stderr

        assert _p3_stat(incident) == before_dir
        for name, (stat_before, hash_before) in before.items():
            assert _p3_stat(incident / name) == stat_before
            assert (
                _p3_privileged(["sha256sum", str(incident / name)]).stdout
                == hash_before
            )
        for name, digest in live_hashes.items():
            assert _p3_privileged(["sha256sum", str(live / name)]).stdout == digest
        assert _p3_privileged(["sha256sum", str(signed)]).stdout == signed_hash
    finally:
        _p3_privileged(["rm", "-rf", str(base)])


def test_incident_runbook_working_copy_stages_in_root_controlled_tree():
    """Execute the documented working-copy commands and verify the handoff."""
    _p3_require_two_identities()
    doc = (
        Path(__file__).resolve().parents[1]
        / "docs/operations/GITHUB_ISSUE_LABEL_OPERATOR.md"
    ).read_text(encoding="utf-8")

    assert "/var/lib/shards-kernel/github-operator/reconcile-<id>" not in doc
    block = _p3_doc_block(doc, "reconcile-<id>", "install -d", "sudo cp", "sudo mv")
    for required in (
        "set -euo pipefail",
        "sudo test ! -L /var/lib/shards-kernel-reconcile",
        "sudo install -d -o root -g root -m 0711 /var/lib/shards-kernel-reconcile",
        "sudo test ! -e /var/lib/shards-kernel-reconcile/reconcile-<id>",
        "sudo test ! -L /var/lib/shards-kernel-reconcile/reconcile-<id>",
        "sudo test ! -e /var/lib/shards-kernel-reconcile/.reconcile-<id>.staging",
        "sudo test ! -L /var/lib/shards-kernel-reconcile/.reconcile-<id>.staging",
        "sudo mkdir -m 0700 /var/lib/shards-kernel-reconcile/.reconcile-<id>.staging",
        "sudo chown root:root /var/lib/shards-kernel-reconcile/.reconcile-<id>.staging",
        ".reconcile-<id>.staging",
        "sudo mv -T",
    ):
        assert required in block, required

    base = _p3_traversable_base()
    evidence = base / "evidence"
    live = base / "live"
    reconcile = base / "reconcile"
    snapshot = evidence / "incident-test"
    work = reconcile / "reconcile-test"
    audit = "audit.sqlite3"
    journal = "provider-journal.sqlite3"
    signed = "github-operator.signed.json"

    sources = {}
    for name in (audit, journal, signed):
        source = base / f"source-{name}"
        source.write_bytes(f"payload:{name}".encode())
        sources[name] = source

    try:
        _p3_make_dir(snapshot, _ROOT, 0o700)
        for name in (audit, journal, signed):
            _p3_install(sources[name], snapshot / name, _ROOT, 0o400)

        result = _p3_run_operator(
            _p3_substitute_block(
                block,
                evidence_base=evidence,
                live_base=live,
                reconcile_base=reconcile,
                signed=signed,
            )
        )
        assert result.returncode == 0, result.stderr

        assert _p3_stat(work)[:3] == (*_SERVICE, 0o700)
        for name in (audit, journal):
            assert _p3_stat(work / name)[:3] == (*_SERVICE, 0o600)

        checksum_block = _p3_doc_block(doc, "sha256sum", "reconcile-<id>")
        checksums = _p3_run_operator(
            _p3_substitute_block(
                checksum_block,
                evidence_base=evidence,
                live_base=live,
                reconcile_base=reconcile,
                signed=signed,
            )
        )
        assert checksums.returncode == 0, checksums.stderr
        hashes = [
            line.split()[0] for line in checksums.stdout.splitlines() if line.strip()
        ]
        assert len(hashes) == 4, checksums.stdout
        assert hashes[:2] == hashes[2:]
    finally:
        _p3_privileged(["rm", "-rf", str(base)])


def test_incident_runbook_working_copy_refuses_pre_existing_symlink():
    """The documented recipe must refuse a pre-existing unsafe destination.

    The old cp-into-service-owned-directory form is exercised as a control to
    show that a service-planted symlink changes a root-owned sentinel; the new
    recipe refuses the path before any copy and leaves the sentinel unchanged.
    """
    _p3_require_two_identities()
    doc = (
        Path(__file__).resolve().parents[1]
        / "docs/operations/GITHUB_ISSUE_LABEL_OPERATOR.md"
    ).read_text(encoding="utf-8")
    block = _p3_doc_block(doc, "reconcile-<id>", "install -d", "sudo cp", "sudo mv")

    base = _p3_traversable_base()
    evidence = base / "evidence"
    live = base / "live"
    reconcile = base / "reconcile"
    signed = base / "signed.json"
    snapshot = evidence / "incident-test"
    final = reconcile / "reconcile-test"
    staging = reconcile / ".reconcile-test.staging"
    audit = "audit.sqlite3"
    journal = "provider-journal.sqlite3"

    sentinel = base / "sentinel"
    sentinel.write_bytes(b"SENTINEL-ORIGINAL")
    _p3_privileged(["chown", "0:0", str(sentinel)])
    _p3_privileged(["chmod", "0600", str(sentinel)])
    before_stat = _p3_stat(sentinel)
    before_content = _p3_privileged(["cat", str(sentinel)]).stdout

    try:
        _p3_make_dir(snapshot, _ROOT, 0o700)
        for name in (audit, journal):
            source = base / f"source-{name}"
            source.write_bytes(f"payload:{name}".encode())
            _p3_install(source, snapshot / name, _ROOT, 0o400)
        _p3_make_dir(reconcile, _ROOT, 0o711)

        # Model an unsafe pre-existing destination. The service cannot write
        # the root-owned parent, so root creates the symlink; the point is
        # that the documented checks must refuse it before any copy.
        created = _p3_privileged(["ln", "-s", str(sentinel), str(final)])
        assert created.returncode == 0, created.stderr

        result = _p3_run_operator(
            _p3_substitute_block(
                block,
                evidence_base=evidence,
                live_base=live,
                reconcile_base=reconcile,
                signed=signed,
            )
        )
        assert result.returncode != 0, "the recipe must refuse a pre-existing path"
        # The block acquires the staging directory before the destination
        # re-check, so a root-owned staging directory may remain. It must be
        # outside the handed-off tree and must not be nested in it.
        assert staging.exists()
        assert _p3_stat(staging)[:3] == (*_ROOT, 0o700)
        assert final.is_symlink()
        assert (
            _p3_privileged(["test", "!", "-e", str(final / staging.name)]).returncode
            == 0
        )
        assert _p3_stat(sentinel) == before_stat
        assert _p3_privileged(["cat", str(sentinel)]).stdout == before_content

        # Control: the old cp-into-service-owned-directory form follows the
        # symlink and changes a disposable root-owned sentinel.
        old_sentinel = base / "old-sentinel"
        old_sentinel.write_bytes(b"OLD-SENTINEL")
        _p3_privileged(["chown", "0:0", str(old_sentinel)])
        _p3_privileged(["chmod", "0600", str(old_sentinel)])
        vulnerable = base / "vulnerable"
        _p3_make_dir(vulnerable, _SERVICE, 0o700)
        linked = _p3_as(
            _SERVICE[0],
            _SERVICE[1],
            ["ln", "-s", str(old_sentinel), str(vulnerable / audit)],
        )
        assert linked.returncode == 0, linked.stderr
        copied = _p3_privileged(
            ["cp", str(snapshot / audit), str(vulnerable) + "/"]
        )
        assert copied.returncode == 0, copied.stderr
        assert _p3_privileged(["cat", str(old_sentinel)]).stdout != "OLD-SENTINEL"
    finally:
        _p3_privileged(["rm", "-rf", str(base)])


def test_incident_runbook_working_copy_rejects_a_delayed_entrant():
    """A delayed same-ID invocation must not nest its staging tree in the final.

    The entrant pauses immediately before the exclusive staging mkdir. The
    publisher then runs the whole documented block and hands the final
    directory to the service. The entrant resumes, its mkdir now succeeds
    because the staging path was renamed, and the post-mkdir destination
    re-check must stop it before mv.
    """
    _p3_require_two_identities()
    doc = (
        Path(__file__).resolve().parents[1]
        / "docs/operations/GITHUB_ISSUE_LABEL_OPERATOR.md"
    ).read_text(encoding="utf-8")
    block = _p3_doc_block(doc, "reconcile-<id>", "install -d", "sudo cp", "sudo mv")

    base = _p3_traversable_base()
    evidence = base / "evidence"
    live = base / "live"
    reconcile = base / "reconcile"
    signed = base / "signed.json"
    snapshot = evidence / "incident-test"
    final = reconcile / "reconcile-test"
    staging = reconcile / ".reconcile-test.staging"
    audit = "audit.sqlite3"
    journal = "provider-journal.sqlite3"

    sources = {}
    for name in (audit, journal):
        source = base / f"source-{name}"
        source.write_bytes(f"payload:{name}".encode())
        sources[name] = source

    script = _p3_substitute_block(
        block,
        evidence_base=evidence,
        live_base=live,
        reconcile_base=reconcile,
        signed=signed,
    )

    shim = base / "bin" / "sudo"
    ready = base / "entrant-ready"
    go = base / "entrant-go"
    entrant = None
    pgid = None

    try:
        _p3_make_dir(snapshot, _ROOT, 0o700)
        for name in (audit, journal):
            _p3_install(sources[name], snapshot / name, _ROOT, 0o400)

        evidence_before = {
            name: (
                _p3_stat(snapshot / name),
                _p3_privileged(["sha256sum", str(snapshot / name)]).stdout,
            )
            for name in (audit, journal)
        }

        entrant = _p3_start_entrant(script, shim, staging, ready, go)
        pgid = entrant.pid

        deadline = time.monotonic() + 15
        while not ready.exists():
            if entrant.poll() is not None or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        assert ready.exists(), (
            entrant.stderr.read()
            if entrant.poll() is not None
            else "entrant did not pause"
        )

        publisher = _p3_run_operator(script)
        assert publisher.returncode == 0, publisher.stderr
        final_stat = _p3_stat(final)
        assert sorted(
            _p3_privileged(["ls", "-1A", str(final)]).stdout.split()
        ) == [audit, journal]

        go.touch()
        out, err = entrant.communicate(timeout=30)
        assert entrant.returncode != 0, (out, err)

        assert (
            _p3_privileged(["test", "!", "-e", str(final / staging.name)]).returncode
            == 0
        )
        assert _p3_stat(final) == final_stat
        assert sorted(
            _p3_privileged(["ls", "-1A", str(final)]).stdout.split()
        ) == [audit, journal]
        assert _p3_stat(final)[:3] == (*_SERVICE, 0o700)
        for name in (audit, journal):
            assert _p3_stat(final / name)[:3] == (*_SERVICE, 0o600)
            assert (
                _p3_privileged(["sha256sum", str(final / name)]).stdout.split()[0]
                == _p3_privileged(["sha256sum", str(snapshot / name)]).stdout.split()[0]
            )

        # The entrant's failed staging directory is root-owned, outside final.
        assert staging.exists()
        assert _p3_stat(staging)[:3] == (*_ROOT, 0o700)

        for name, (stat_before, hash_before) in evidence_before.items():
            assert _p3_stat(snapshot / name) == stat_before
            assert (
                _p3_privileged(["sha256sum", str(snapshot / name)]).stdout
                == hash_before
            )
    finally:
        if entrant is not None:
            _p3_stop_entrant(entrant, go)
        if pgid is not None:
            _p3_assert_no_group(pgid)
            assert _p3_pids_containing(str(shim)) == []
        _p3_privileged(["rm", "-rf", str(base)])


def test_incident_runbook_delayed_entrant_cleanup_is_bounded():
    """A publisher failure before the pause is released must not hang cleanup."""
    _p3_require_two_identities()
    doc = (
        Path(__file__).resolve().parents[1]
        / "docs/operations/GITHUB_ISSUE_LABEL_OPERATOR.md"
    ).read_text(encoding="utf-8")
    block = _p3_doc_block(doc, "reconcile-<id>", "install -d", "sudo cp", "sudo mv")

    base = _p3_traversable_base()
    evidence = base / "evidence"
    live = base / "live"
    reconcile = base / "reconcile"
    signed = base / "signed.json"
    snapshot = evidence / "incident-test"
    final = reconcile / "reconcile-test"
    staging = reconcile / ".reconcile-test.staging"
    audit = "audit.sqlite3"
    journal = "provider-journal.sqlite3"

    sources = {}
    for name in (audit, journal):
        source = base / f"source-{name}"
        source.write_bytes(f"payload:{name}".encode())
        sources[name] = source

    script = _p3_substitute_block(
        block,
        evidence_base=evidence,
        live_base=live,
        reconcile_base=reconcile,
        signed=signed,
    )

    shim = base / "bin" / "sudo"
    ready = base / "entrant-ready"
    go = base / "entrant-go"
    entrant = None
    pgid = None

    try:
        _p3_make_dir(snapshot, _ROOT, 0o700)
        for name in (audit, journal):
            _p3_install(sources[name], snapshot / name, _ROOT, 0o400)

        entrant = _p3_start_entrant(script, shim, staging, ready, go)
        pgid = entrant.pid

        deadline = time.monotonic() + 15
        while not ready.exists():
            if entrant.poll() is not None or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        assert ready.exists(), (
            entrant.stderr.read()
            if entrant.poll() is not None
            else "entrant did not pause"
        )

        # Force the publisher to fail before the pause is released.
        _p3_make_dir(final, _ROOT, 0o700)
        publisher = _p3_run_operator(script)
        assert publisher.returncode != 0

        started = time.monotonic()
        _p3_stop_entrant(entrant, go)
        elapsed = time.monotonic() - started
        assert elapsed < 15
        _p3_assert_no_group(pgid)
        assert _p3_pids_containing(str(shim)) == []
    finally:
        if entrant is not None:
            _p3_stop_entrant(entrant, go)
        if pgid is not None:
            _p3_assert_no_group(pgid)
        _p3_privileged(["rm", "-rf", str(base)])


def test_reconcile_flags_operation_binding_mismatch(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    journal = ProviderEffectJournal(str(journal_path))
    params = _params(31)
    audit.intent("req-binding", "a" * 64, params)
    audit.outcome("req-binding", "a" * 64, params, allow=True)
    _journal_record(
        journal,
        "req-binding",
        "a" * 64,
        params,
        SUCCEEDED,
        operation_id="0" * 64,
    )

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    assert report["records"][0]["classification"] == rec.BINDING_MISMATCH


def test_reconcile_rejects_tampered_audit_chain(tmp_path):
    audit_path, journal_path, _operations = _build_mixed(tmp_path)
    connection = sqlite3.connect(str(audit_path))
    try:
        row = connection.execute(
            "SELECT kernel_id, ledger_seq, payload_json FROM audit_entries "
            "ORDER BY ledger_seq LIMIT 1"
        ).fetchone()
        payload = json.loads(row[2])
        payload["intent"] = "tampered after commit"
        connection.execute(
            "UPDATE audit_entries SET payload_json = ? WHERE kernel_id = ? AND ledger_seq = ?",
            (json.dumps(payload, sort_keys=True, separators=(",", ":")), row[0], row[1]),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(rec.ReconcileError, match="AUDIT_CHAIN_INVALID"):
        rec.reconcile(audit_path, journal_path)


def test_cli_exit_codes_and_bounded_errors(tmp_path, capsys):
    audit_path, journal_path, _operations = _build_mixed(tmp_path)
    assert rec.main(["--audit-db", str(audit_path), "--journal-db", str(journal_path)]) == 2
    output = json.loads(capsys.readouterr().out)
    assert output["status"] == "INCIDENT"

    clean_audit = tmp_path / "clean-audit.sqlite3"
    clean_journal = tmp_path / "clean-journal.sqlite3"
    audit = _Audit(clean_audit)
    journal = ProviderEffectJournal(str(clean_journal))
    params = _params(41)
    audit.intent("req-clean", "c" * 64, params)
    audit.outcome("req-clean", "c" * 64, params, allow=True)
    _journal_record(journal, "req-clean", "c" * 64, params, SUCCEEDED)
    assert rec.main(["--audit-db", str(clean_audit), "--journal-db", str(clean_journal)]) == 0
    clean_output = json.loads(capsys.readouterr().out)
    assert clean_output["status"] == "CLEAN"

    missing = tmp_path / "does-not-exist.sqlite3"
    assert rec.main(["--audit-db", str(missing), "--journal-db", str(clean_journal)]) == 1
    error_output = capsys.readouterr().out
    assert json.loads(error_output) == {
        "status": "ERROR",
        "error": "SOURCE_UNAVAILABLE",
    }
    assert str(missing) not in error_output


def test_reconcile_requires_kernel_id_for_multi_kernel_audit_db(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    first = _Audit(audit_path)
    first.intent("req-first", "1" * 64, _params(51))
    second = _Audit(audit_path, "other-kernel")
    second.intent("req-second", "2" * 64, _params(52))
    ProviderEffectJournal(str(journal_path))

    with pytest.raises(rec.ReconcileError, match="KERNEL_ID_REQUIRED"):
        rec.reconcile(audit_path, journal_path)

    report = rec.reconcile(audit_path, journal_path, kernel_id=KERNEL_ID)
    assert report["kernel_id"] == KERNEL_ID
    assert report["audit_entries"] == 1


def test_reconcile_rejects_symlink_source(tmp_path):
    audit_path, journal_path, _operations = _build_mixed(tmp_path)
    link = tmp_path / "audit-link.sqlite3"
    link.symlink_to(audit_path)

    with pytest.raises(rec.ReconcileError, match="SOURCE_MUST_BE_REGULAR_FILE"):
        rec.reconcile(link, journal_path)


def test_reconcile_covers_incident_classifications(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    journal = ProviderEffectJournal(str(journal_path))
    expected: dict[str, str] = {}

    # SUCCEEDED with no intent, and with an outcome that denies the effect.
    expected["s-no-intent"] = _journal_record(
        journal, "req-s-no-intent", "4" * 64, _params(61), SUCCEEDED
    )
    mismatch_params = _params(62)
    audit.intent("req-s-mismatch", "5" * 64, mismatch_params)
    audit.outcome("req-s-mismatch", "5" * 64, mismatch_params, allow=False)
    expected["s-mismatch"] = _journal_record(
        journal, "req-s-mismatch", "5" * 64, mismatch_params, SUCCEEDED
    )

    # NOT_APPLIED with no intent, no outcome, and an outcome that allows.
    expected["n-no-intent"] = _journal_record(
        journal, "req-n-no-intent", "6" * 64, _params(63), NOT_APPLIED
    )
    no_outcome_params = _params(64)
    audit.intent("req-n-no-outcome", "7" * 64, no_outcome_params)
    expected["n-no-outcome"] = _journal_record(
        journal, "req-n-no-outcome", "7" * 64, no_outcome_params, NOT_APPLIED
    )
    n_mismatch_params = _params(65)
    audit.intent("req-n-mismatch", "8" * 64, n_mismatch_params)
    audit.outcome("req-n-mismatch", "8" * 64, n_mismatch_params, allow=True)
    expected["n-mismatch"] = _journal_record(
        journal, "req-n-mismatch", "8" * 64, n_mismatch_params, NOT_APPLIED
    )

    report = rec.reconcile(audit_path, journal_path)

    by_operation = {record["operation_id"]: record for record in report["records"]}
    classifications = {
        suffix: by_operation[operation]["classification"] for suffix, operation in expected.items()
    }
    assert classifications == {
        "s-no-intent": rec.INCIDENT_INTENT_MISSING,
        "s-mismatch": rec.INCIDENT_OUTCOME_MISMATCH,
        "n-no-intent": rec.INCIDENT_INTENT_MISSING,
        "n-no-outcome": rec.INCIDENT_NOT_APPLIED_NO_OUTCOME,
        "n-mismatch": rec.INCIDENT_OUTCOME_MISMATCH,
    }
    assert report["status"] == "INCIDENT"


def test_reconcile_reports_attention_without_incidents(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    journal = ProviderEffectJournal(str(journal_path))

    unknown_params = _params(66)
    audit.intent("req-unknown", "9" * 64, unknown_params)
    _journal_record(journal, "req-unknown", "9" * 64, unknown_params, UNKNOWN)
    open_params = _params(67)
    audit.intent("req-open", "a" * 64, open_params)
    _journal_record(journal, "req-open", "a" * 64, open_params, INTENT)

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "ATTENTION"
    assert report["counts"] == {
        rec.QUARANTINED_UNKNOWN: 1,
        rec.OPEN_OPERATION: 1,
    }


def test_reconcile_flags_journal_record_with_invalid_binding(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    _Audit(audit_path).intent("req-valid", "a" * 64, _params(68))
    ProviderEffectJournal(str(journal_path))
    params = _params(69)
    connection = sqlite3.connect(str(journal_path))
    try:
        connection.execute(
            "INSERT INTO provider_effect_journal (operation_id, provider, resource, "
            "action, params_sha256, request_id, permit_id, state, attempts, "
            "created_ms, updated_ms, provider_ref, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "0" * 64,
                "github",
                RESOURCE,
                "add_label",
                compute_hash_dict(params),
                "x" * 501,
                "b" * 64,
                SUCCEEDED,
                1,
                1,
                1,
                "",
                "",
            ),
        )
        connection.commit()
    finally:
        connection.close()

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    record = next(item for item in report["records"] if item["operation_id"] == "0" * 64)
    assert record["classification"] == rec.BINDING_MISMATCH


def test_invalid_provider_intent_remains_visible_alongside_clean_operation(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    audit = _Audit(audit_path)
    params = _params(70)
    audit.intent("req-complete", "c" * 64, params)
    audit.outcome("req-complete", "c" * 64, params, allow=True)
    journal = ProviderEffectJournal(str(journal_path))
    _journal_record(journal, "req-complete", "c" * 64, params, SUCCEEDED)

    audit.ledger.append(
        request_id="req-bad-permit",
        actor="agent-alice",
        intent="invalid permit digest",
        decision=Decision.ALLOW,
        state_from=KernelState.IDLE,
        state_to=KernelState.EXECUTING,
        ts_ms=audit._tick(),
        tool_name=TOOL_NAME,
        params=_params(71),
        audit_phase="intent",
        permit_digest="d" * 501,
    )
    audit.ledger.append(
        request_id=None,
        actor="agent-alice",
        intent="non-string request id",
        decision=Decision.ALLOW,
        state_from=KernelState.IDLE,
        state_to=KernelState.EXECUTING,
        ts_ms=audit._tick(),
    )

    report = rec.reconcile(audit_path, journal_path)

    assert report["status"] == "INCIDENT"
    [incident] = report["audit_only_incidents"]
    assert incident["ledger_seq"] == 2
    assert incident["classification"] == rec.BINDING_MISMATCH
    assert report["counts"] == {rec.COMPLETE_SUCCEEDED: 1, rec.BINDING_MISMATCH: 1}


def test_reconcile_rejects_relative_path_and_missing_tables(tmp_path):
    audit_path, journal_path, _operations = _build_mixed(tmp_path)

    with pytest.raises(rec.ReconcileError, match="ABSOLUTE_SOURCE_PATH_REQUIRED"):
        rec.reconcile(Path("relative-audit.sqlite3"), journal_path)

    empty_audit = tmp_path / "empty-audit.sqlite3"
    sqlite3.connect(str(empty_audit)).close()
    with pytest.raises(rec.ReconcileError, match="AUDIT_TABLE_MISSING"):
        rec.reconcile(empty_audit, journal_path)

    empty_journal = tmp_path / "empty-journal.sqlite3"
    sqlite3.connect(str(empty_journal)).close()
    with pytest.raises(rec.ReconcileError, match="JOURNAL_TABLE_MISSING"):
        rec.reconcile(audit_path, empty_journal)


def test_reconcile_rejects_empty_ledger_and_unknown_kernel(tmp_path):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    SQLiteAuditStorage(str(audit_path))
    ProviderEffectJournal(str(journal_path))

    with pytest.raises(rec.ReconcileError, match="AUDIT_LEDGER_EMPTY"):
        rec.reconcile(audit_path, journal_path)

    _Audit(audit_path).intent("req-known", "e" * 64, _params(72))
    with pytest.raises(rec.ReconcileError, match="KERNEL_ID_NOT_FOUND"):
        rec.reconcile(audit_path, journal_path, kernel_id="unknown-kernel")


@pytest.mark.parametrize("payload", ["not-json", "[]"])
def test_reconcile_rejects_malformed_audit_payloads(tmp_path, payload):
    audit_path = tmp_path / "audit.sqlite3"
    journal_path = tmp_path / "journal.sqlite3"
    _Audit(audit_path).intent("req-valid", "f" * 64, _params(73))
    ProviderEffectJournal(str(journal_path))
    connection = sqlite3.connect(str(audit_path))
    try:
        connection.execute(
            "INSERT INTO audit_entries (kernel_id, ledger_seq, entry_hash, "
            "prev_hash, ts_ms, request_id, actor, intent, decision, "
            "state_from, state_to, payload_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                KERNEL_ID,
                99,
                "hash",
                "prev",
                1,
                "request",
                "actor",
                "intent",
                "ALLOW",
                "IDLE",
                "EXECUTING",
                payload,
            ),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(rec.ReconcileError, match="AUDIT_ROW_MALFORMED"):
        rec.reconcile(audit_path, journal_path)


def test_module_entrypoint_exits_with_incident_code(tmp_path, monkeypatch, capsys):
    audit_path, journal_path, _operations = _build_mixed(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "reconcile_provider_effects.py",
            "--audit-db",
            str(audit_path),
            "--journal-db",
            str(journal_path),
        ],
    )

    with pytest.raises(SystemExit) as excinfo:
        script = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "ops"
            / "reconcile_provider_effects.py"
        )
        runpy.run_path(str(script), run_name="__main__")

    assert excinfo.value.code == 2
    assert json.loads(capsys.readouterr().out)["status"] == "INCIDENT"
