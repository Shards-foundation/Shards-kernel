"""Provider-level adversarial tests against a real loopback HTTP provider."""

from __future__ import annotations

import logging
import sqlite3
from types import SimpleNamespace

import pytest

from shards_kernel.common.hashing import compute_hash_dict
from shards_kernel.execution.scope import ExecutionScope, execution_scope
from shards_kernel.providers.github_issue_label import (
    TOOL_NAME,
    EnvTokenSupplier,
    GitHubIssueLabelConfig,
    GitHubIssueLabelProvider,
    ProviderEffectUnknown,
    ProviderNotApplied,
    ProviderOutcome,
    ProviderValidationError,
    TransportFailure,
    UrllibHttpTransport,
    _NoRedirect,
    _provider_reference,
    derive_operation_id,
)
from shards_kernel.providers.journal import (
    DISPATCHED,
    INTENT,
    NOT_APPLIED,
    SUCCEEDED,
    UNKNOWN,
    ProviderEffectJournal,
    ProviderJournalError,
    _safe_detail,
)
from tests.github_issue_label_test_server import GitHubTestProvider, LoopbackTransport


@pytest.fixture
def server():
    test_provider = GitHubTestProvider().start()
    try:
        yield test_provider
    finally:
        test_provider.stop()


def make_provider(
    tmp_path,
    server: GitHubTestProvider,
    *,
    labels: tuple[str, ...] = ("triage",),
    max_issue: int = 100,
    token: str | None = None,
    timeout: float = 10.0,
    token_supplier=None,
    transport=None,
    owner: str = "octo",
    repo: str = "demo",
):
    journal = ProviderEffectJournal(str(tmp_path / "journal.sqlite3"))
    config = GitHubIssueLabelConfig(
        owner=owner,
        repo=repo,
        allowed_labels=frozenset(labels),
        max_issue_number=max_issue,
        timeout_seconds=timeout,
    )
    provider = GitHubIssueLabelProvider(
        config=config,
        journal=journal,
        token_supplier=token_supplier or (lambda: token or server.token),
        transport=transport or LoopbackTransport(server.base_url),
    )
    return provider, journal


def operation_id(
    issue: int,
    label: str,
    *,
    request_id: str = "req-1",
    permit_id: str = "p" * 64,
) -> str:
    params = compute_hash_dict({"issue_number": issue, "label": label})
    return derive_operation_id(
        request_id=request_id, permit_id=permit_id, params_sha256=params
    )


def test_add_label_posts_then_verifies_by_readback(tmp_path, server):
    server.add_issue(7)
    provider, journal = make_provider(tmp_path, server)
    effect = provider.add_label(
        issue_number=7,
        label="triage",
        operation_id=operation_id(7, "triage"),
        request_id="req-1",
        permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.SUCCEEDED
    assert effect.already_present is False
    assert effect.provider_ref == "github:octo/demo#7:triage"
    assert server.post_count == 1
    assert server.get_count >= 1
    assert server.labels[7] == {"triage"}
    assert journal.get(operation_id(7, "triage")).state == SUCCEEDED


def test_existing_label_is_idempotent_and_does_not_post(tmp_path, server):
    server.add_issue(7, {"triage"})
    provider, _ = make_provider(tmp_path, server)
    effect = provider.add_label(
        issue_number=7,
        label="triage",
        operation_id=operation_id(7, "triage"),
        request_id="req-1",
        permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.SUCCEEDED
    assert effect.already_present is True
    assert server.post_count == 0


def test_unicode_label_is_journaled_with_bounded_reference(tmp_path, server):
    server.add_issue(7)
    label = "bug \U0001F41B"
    provider, journal = make_provider(tmp_path, server, labels=(label,))
    op = operation_id(7, label)

    effect = provider.add_label(
        issue_number=7,
        label=label,
        operation_id=op,
        request_id="req-1",
        permit_id="p" * 64,
    )

    assert effect.state is ProviderOutcome.SUCCEEDED
    assert effect.provider_ref.startswith("github:sha256:")
    assert effect.provider_ref.isascii()
    assert len(effect.provider_ref) <= 200
    assert server.post_count == 1
    assert server.labels[7] == {label}
    record = journal.get(op)
    assert record.state == SUCCEEDED
    assert record.provider_ref == effect.provider_ref
    assert record.params_sha256 == compute_hash_dict({"issue_number": 7, "label": label})

    # A restart reads the terminal record and never sends a second POST.
    restarted = GitHubIssueLabelProvider(
        config=provider.config,
        journal=ProviderEffectJournal(str(tmp_path / "journal.sqlite3")),
        token_supplier=lambda: server.token,
        transport=LoopbackTransport(server.base_url),
    )
    again = restarted.add_label(
        issue_number=7,
        label=label,
        operation_id=op,
        request_id="req-1",
        permit_id="p" * 64,
    )
    assert again.state is ProviderOutcome.SUCCEEDED
    assert again.reconciled is False
    assert again.provider_ref == effect.provider_ref
    assert server.post_count == 1


def test_over_long_ascii_reference_is_digested_and_terminal(tmp_path, server):
    server.add_issue(7)
    owner = "o" * 39
    repo = "r" * 100
    label = "l" * 100
    assert len(f"github:{owner}/{repo}#7:{label}") > 200
    provider, journal = make_provider(
        tmp_path, server, labels=(label,), owner=owner, repo=repo
    )
    op = operation_id(7, label)

    effect = provider.add_label(
        issue_number=7,
        label=label,
        operation_id=op,
        request_id="req-1",
        permit_id="p" * 64,
    )

    assert effect.state is ProviderOutcome.SUCCEEDED
    assert effect.provider_ref.startswith("github:sha256:")
    assert effect.provider_ref.isascii()
    assert len(effect.provider_ref) <= 200
    assert journal.get(op).state == SUCCEEDED
    assert server.post_count == 1
    assert server.labels[7] == {label}


@pytest.mark.parametrize("owner,repo", [("octo\n", "demo"), ("octo", "demo\n")])
def test_config_rejects_terminal_newline_in_resource(owner, repo):
    with pytest.raises(ProviderValidationError, match="INVALID_(OWNER|REPO)"):
        GitHubIssueLabelConfig(owner, repo, frozenset({"triage"}))


def test_config_rejects_resource_longer_than_journal_reference():
    with pytest.raises(ProviderValidationError, match="RESOURCE_TOO_LONG"):
        GitHubIssueLabelConfig(
            owner="o" * 100,
            repo="r" * 100,
            allowed_labels=frozenset({"triage"}),
        )


def test_provider_reference_is_deterministic_and_label_sensitive():
    first = _provider_reference("octo", "demo", 7, "bug \U0001F41B")
    assert first == _provider_reference("octo", "demo", 7, "bug \U0001F41B")
    assert first != _provider_reference("octo", "demo", 7, "bug \U0001F41C")
    assert first.startswith("github:sha256:")
    assert _provider_reference("octo", "demo", 7, "triage") == (
        "github:octo/demo#7:triage"
    )


def test_provider_reference_boundary_is_exact():
    owner = "o" * 100
    repo = "r" * 80
    at_limit = _provider_reference(owner, repo, 7, "x" * 9)
    over_limit = _provider_reference(owner, repo, 7, "x" * 10)
    assert len(at_limit) == 200
    assert at_limit.startswith("github:o")
    assert over_limit.startswith("github:sha256:")
    assert len(over_limit) <= 200


def test_provider_reference_digests_control_characters():
    assert _provider_reference("octo", "demo", 7, "bad\tlabel").startswith(
        "github:sha256:"
    )


@pytest.mark.parametrize("status", [403, 409, 429, 500, 502, 503])
def test_ambiguous_http_error_is_quarantined_without_retry(tmp_path, server, status):
    server.add_issue(7)
    server.post_status = status
    provider, journal = make_provider(tmp_path, server)
    op = operation_id(7, "triage")
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1", permit_id="p" * 64
    )
    assert effect.state is ProviderOutcome.UNKNOWN
    assert journal.get(op).state == UNKNOWN
    assert server.post_count == 1
    # Re-entering the same operation must never send a second POST.
    again = provider.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1", permit_id="p" * 64
    )
    assert again.state is ProviderOutcome.UNKNOWN
    assert server.post_count == 1


def test_timeout_after_dispatch_is_unknown_and_not_retried(tmp_path, server):
    server.add_issue(7)
    server.delay_seconds_after_post = 1.5
    provider, journal = make_provider(tmp_path, server, timeout=1.0)
    op = operation_id(7, "triage")
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1", permit_id="p" * 64
    )
    assert effect.state is ProviderOutcome.UNKNOWN
    assert journal.get(op).state == UNKNOWN
    assert server.post_count == 1


def test_definitive_rejection_is_not_applied(tmp_path, server):
    server.add_issue(7)
    server.post_status = 422
    provider, journal = make_provider(tmp_path, server)
    op = operation_id(7, "triage")
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1", permit_id="p" * 64
    )
    assert effect.state is ProviderOutcome.NOT_APPLIED
    assert journal.get(op).state == "NOT_APPLIED"
    assert server.post_count == 1


def test_missing_issue_is_not_applied_without_post(tmp_path, server):
    provider, journal = make_provider(tmp_path, server)
    op = operation_id(9, "triage")
    effect = provider.add_label(
        issue_number=9, label="triage", operation_id=op, request_id="req-1", permit_id="p" * 64
    )
    assert effect.state is ProviderOutcome.NOT_APPLIED
    assert server.post_count == 0


def test_readback_wins_over_ambiguous_http_status(tmp_path, server):
    server.add_issue(7)
    server.apply_then_status = 403
    provider, _ = make_provider(tmp_path, server)
    effect = provider.add_label(
        issue_number=7,
        label="triage",
        operation_id=operation_id(7, "triage"),
        request_id="req-1",
        permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.SUCCEEDED
    assert effect.already_present is True
    assert server.labels[7] == {"triage"}


@pytest.mark.parametrize(
    "issue,label",
    [
        (0, "triage"),
        (-1, "triage"),
        (101, "triage"),
        (True, "triage"),
        (7, "forbidden"),
        (7, ""),
        (7, " triage"),
    ],
)
def test_bounds_and_label_allowlist_are_enforced(tmp_path, server, issue, label):
    server.add_issue(7)
    provider, _ = make_provider(tmp_path, server, max_issue=100)
    with pytest.raises(ProviderValidationError):
        provider.add_label(
            issue_number=issue,
            label=label,
            operation_id=operation_id(7, "triage"),
            request_id="req-1",
            permit_id="p" * 64,
        )
    assert server.post_count == 0
    assert server.get_count == 0


def test_handler_requires_kernel_scope_and_matching_params(tmp_path, server):
    server.add_issue(7)
    provider, _ = make_provider(tmp_path, server)
    with pytest.raises(ProviderValidationError, match="EXECUTION_SCOPE_REQUIRED"):
        provider.handle_issue_add_label(7, "triage")
    params = compute_hash_dict({"issue_number": 7, "label": "triage"})
    with execution_scope(
        ExecutionScope(
            request_id="req-1",
            actor="agent",
            tool_name=TOOL_NAME,
            permit_id="p" * 64,
            params_sha256=compute_hash_dict({"issue_number": 8, "label": "triage"}),
        )
    ):
        with pytest.raises(ProviderValidationError, match="EXECUTION_SCOPE_PARAMS_MISMATCH"):
            provider.handle_issue_add_label(7, "triage")
    assert server.post_count == 0
    with execution_scope(
        ExecutionScope(
            request_id="req-1",
            actor="agent",
            tool_name=TOOL_NAME,
            permit_id="p" * 64,
            params_sha256=params,
        )
    ):
        result = provider.handle_issue_add_label(7, "triage")
    assert result["state"] == "SUCCEEDED"
    assert server.post_count == 1


def test_unknown_and_not_applied_raise_sanitized_errors(tmp_path, server):
    server.add_issue(7)
    server.post_status = 500
    provider, _ = make_provider(tmp_path, server)
    with pytest.raises(ProviderEffectUnknown) as unknown:
        with execution_scope(
            ExecutionScope(
                request_id="req-1",
                actor="agent",
                tool_name=TOOL_NAME,
                permit_id="p" * 64,
                params_sha256=compute_hash_dict(
                    {"issue_number": 7, "label": "triage"}
                ),
            )
        ):
            provider.handle_issue_add_label(7, "triage")
    assert "PROVIDER_EFFECT_UNKNOWN" in str(unknown.value)

    server.post_status = 422
    provider2, _ = make_provider(tmp_path, server)
    op2 = operation_id(7, "triage", request_id="req-2")
    effect = provider2.add_label(
        issue_number=7, label="triage", operation_id=op2, request_id="req-2", permit_id="p" * 64
    )
    assert effect.state is ProviderOutcome.NOT_APPLIED


def test_token_never_appears_in_outcome_error_or_logs(tmp_path, server, caplog):
    token = "ghp_UNIQUE_SECRET_TOKEN_0123456789"
    server.add_issue(7)
    provider, _ = make_provider(tmp_path, server, token=token)
    with caplog.at_level(logging.DEBUG):
        effect = provider.add_label(
            issue_number=7,
            label="triage",
            operation_id=operation_id(7, "triage"),
            request_id="req-1",
            permit_id="p" * 64,
        )
    assert effect.state is ProviderOutcome.SUCCEEDED
    assert token not in repr(effect.to_mapping())
    assert token not in caplog.text
    assert server.token_seen[-1] == f"Bearer {token}"

    server.add_issue(8)
    server.post_status = 500
    second = tmp_path / "second"
    second.mkdir()
    provider2, _ = make_provider(second, server, token=token)
    effect2 = provider2.add_label(
        issue_number=8,
        label="triage",
        operation_id=operation_id(8, "triage", request_id="req-2"),
        request_id="req-2",
        permit_id="p" * 64,
    )
    assert effect2.state is ProviderOutcome.UNKNOWN
    assert token not in repr(effect2.to_mapping())
    assert token not in caplog.text


def test_journal_restart_preserves_success_without_second_post(tmp_path, server):
    server.add_issue(7)
    provider, journal = make_provider(tmp_path, server)
    op = operation_id(7, "triage")
    assert provider.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1", permit_id="p" * 64
    ).state is ProviderOutcome.SUCCEEDED
    journal.close()

    provider2, journal2 = make_provider(tmp_path, server)
    effect = provider2.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1", permit_id="p" * 64
    )
    assert effect.state is ProviderOutcome.SUCCEEDED
    assert server.post_count == 1
    assert journal2.get(op).state == SUCCEEDED


def test_crash_after_dispatch_reconciles_present_without_post(tmp_path, server):
    server.add_issue(7, {"triage"})
    journal = ProviderEffectJournal(str(tmp_path / "journal.sqlite3"))
    op = operation_id(7, "triage")
    params = compute_hash_dict({"issue_number": 7, "label": "triage"})
    journal.reserve(
        operation_id=op,
        provider="github",
        resource="octo/demo",
        action="add_label",
        params_sha256=params,
        request_id="req-1",
        permit_id="p" * 64,
    )
    journal.mark_dispatched(op)
    journal.close()

    provider, journal2 = make_provider(tmp_path, server)
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1", permit_id="p" * 64
    )
    assert effect.state is ProviderOutcome.SUCCEEDED
    assert effect.reconciled is True
    assert server.post_count == 0
    assert journal2.get(op).state == SUCCEEDED


def test_crash_after_dispatch_absent_stays_unknown_without_post(tmp_path, server):
    server.add_issue(7)
    journal = ProviderEffectJournal(str(tmp_path / "journal.sqlite3"))
    op = operation_id(7, "triage")
    params = compute_hash_dict({"issue_number": 7, "label": "triage"})
    journal.reserve(
        operation_id=op,
        provider="github",
        resource="octo/demo",
        action="add_label",
        params_sha256=params,
        request_id="req-1",
        permit_id="p" * 64,
    )
    journal.mark_dispatched(op)
    journal.close()

    provider, journal2 = make_provider(tmp_path, server)
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1", permit_id="p" * 64
    )
    assert effect.state is ProviderOutcome.UNKNOWN
    assert server.post_count == 0
    assert journal2.get(op).state == UNKNOWN


def test_journal_rejects_operation_id_reuse_with_different_params(tmp_path, server):
    journal = ProviderEffectJournal(str(tmp_path / "journal.sqlite3"))
    op = operation_id(7, "triage")
    journal.reserve(
        operation_id=op,
        provider="github",
        resource="octo/demo",
        action="add_label",
        params_sha256=compute_hash_dict({"issue_number": 7, "label": "triage"}),
        request_id="req-1",
        permit_id="p" * 64,
    )
    with pytest.raises(ProviderJournalError, match="JOURNAL_OPERATION_CONFLICT"):
        journal.reserve(
            operation_id=op,
            provider="github",
            resource="octo/demo",
            action="add_label",
            params_sha256=compute_hash_dict({"issue_number": 8, "label": "triage"}),
            request_id="req-1",
            permit_id="p" * 64,
        )


def test_journal_unavailable_fails_closed_before_any_post(tmp_path, server):
    server.add_issue(7)
    provider, journal = make_provider(tmp_path, server)
    journal.close()
    journal.path.unlink()
    journal.path.mkdir()
    with pytest.raises(ProviderEffectUnknown, match="PROVIDER_JOURNAL_UNAVAILABLE"):
        provider.add_label(
            issue_number=7,
            label="triage",
            operation_id=operation_id(7, "triage"),
            request_id="req-1",
            permit_id="p" * 64,
        )
    assert server.post_count == 0


def test_malformed_readback_is_not_success(tmp_path, server):
    server.add_issue(7)
    server.malformed_readback = True
    provider, _ = make_provider(tmp_path, server)
    effect = provider.add_label(
        issue_number=7,
        label="triage",
        operation_id=operation_id(7, "triage"),
        request_id="req-1",
        permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.NOT_APPLIED
    assert server.post_count == 0


def test_env_token_supplier_never_returns_invalid_values(monkeypatch):
    supplier = EnvTokenSupplier("SHARDS_KERNEL_TEST_GITHUB_TOKEN")
    monkeypatch.delenv("SHARDS_KERNEL_TEST_GITHUB_TOKEN", raising=False)
    with pytest.raises(ProviderValidationError, match="GITHUB_TOKEN_UNAVAILABLE"):
        supplier()
    monkeypatch.setenv("SHARDS_KERNEL_TEST_GITHUB_TOKEN", "short")
    with pytest.raises(ProviderValidationError, match="GITHUB_TOKEN_INVALID"):
        supplier()
    monkeypatch.setenv("SHARDS_KERNEL_TEST_GITHUB_TOKEN", "ghp_" + "a" * 40)
    assert supplier().startswith("ghp_")


def test_config_rejects_unsafe_scope_and_nonproduction_base():
    with pytest.raises(ProviderValidationError):
        GitHubIssueLabelConfig(owner="../x", repo="demo", allowed_labels=frozenset({"triage"}))
    with pytest.raises(ProviderValidationError):
        GitHubIssueLabelConfig(owner="octo", repo="demo", allowed_labels=frozenset())
    with pytest.raises(ProviderValidationError):
        GitHubIssueLabelConfig(
            owner="octo", repo="demo", allowed_labels=frozenset({"triage"}),
            api_base="http://127.0.0.1:1234",
        )
    with pytest.raises(ProviderValidationError):
        GitHubIssueLabelConfig(
            owner="octo", repo="demo", allowed_labels=frozenset({"triage"}),
            timeout_seconds=0.1,
        )


def test_check_label_present_is_read_only_and_fails_closed(tmp_path, server):
    server.add_issue(7, {"triage"})
    server.add_issue(8)
    provider, _ = make_provider(tmp_path, server)
    assert provider.check_label_present(7, "triage") is True
    assert provider.check_label_present(8, "triage") is False
    assert server.post_count == 0

    with pytest.raises(ProviderValidationError, match="LABEL_NOT_ALLOWED"):
        provider.check_label_present(7, "forbidden")

    server.get_status = 500
    with pytest.raises(ProviderEffectUnknown, match="READBACK_UNAVAILABLE"):
        provider.check_label_present(7, "triage")
    server.get_status = None
    server.malformed_readback = True
    with pytest.raises(ProviderEffectUnknown, match="READBACK_UNAVAILABLE"):
        provider.check_label_present(7, "triage")
    server.malformed_readback = False
    with pytest.raises(ProviderEffectUnknown, match="READBACK_UNAVAILABLE"):
        provider.check_label_present(9, "triage")


def test_unavailable_token_is_not_applied_and_never_posts(tmp_path, server):
    server.add_issue(7)

    def unavailable():
        raise ProviderValidationError("GITHUB_TOKEN_UNAVAILABLE")

    def unexpected():
        raise RuntimeError("supplier crashed")

    provider, journal = make_provider(tmp_path, server, token_supplier=unavailable)
    op = operation_id(7, "triage")
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1",
        permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.NOT_APPLIED
    assert journal.get(op).state == NOT_APPLIED

    provider2, _ = make_provider(tmp_path, server, token_supplier=unexpected)
    effect2 = provider2.add_label(
        issue_number=7, label="triage", operation_id=operation_id(7, "triage", request_id="r2"),
        request_id="r2", permit_id="p" * 64,
    )
    assert effect2.state is ProviderOutcome.NOT_APPLIED
    assert server.post_count == 0


def test_reconcile_without_token_never_posts_or_reports_success(tmp_path, server):
    server.add_issue(7)
    journal = ProviderEffectJournal(str(tmp_path / "journal.sqlite3"))
    op = operation_id(7, "triage")
    params = compute_hash_dict({"issue_number": 7, "label": "triage"})
    journal.reserve(
        operation_id=op,
        provider="github",
        resource="octo/demo",
        action="add_label",
        params_sha256=params,
        request_id="req-1",
        permit_id="p" * 64,
    )
    journal.mark_dispatched(op)
    assert journal.get(op).state == DISPATCHED

    def unavailable():
        raise ProviderValidationError("GITHUB_TOKEN_UNAVAILABLE")

    provider, _ = make_provider(tmp_path, server, token_supplier=unavailable)
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1",
        permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.UNKNOWN
    assert effect.reconciled is True
    assert server.post_count == 0


class _BadClock:
    def now_ms(self) -> int:
        return -1


def test_provider_journal_validates_paths_clock_and_outcome_transitions(tmp_path):
    with pytest.raises(ValueError, match="absolute"):
        ProviderEffectJournal("relative.sqlite3")
    with pytest.raises(ValueError, match="parent"):
        ProviderEffectJournal(str(tmp_path / "missing" / "journal.sqlite3"))
    with pytest.raises(ValueError, match="regular"):
        ProviderEffectJournal(str(tmp_path))
    real = tmp_path / "real.sqlite3"
    real.write_bytes(b"")
    link = tmp_path / "link.sqlite3"
    link.symlink_to(real)
    with pytest.raises(ValueError, match="symlink"):
        ProviderEffectJournal(str(link))

    bad = ProviderEffectJournal(str(tmp_path / "bad-clock.sqlite3"), clock=_BadClock())
    with pytest.raises(ProviderJournalError, match="JOURNAL_CLOCK_INVALID"):
        bad.reserve(
            operation_id="op-bad",
            provider="github",
            resource="octo/demo",
            action="add_label",
            params_sha256="a" * 64,
            request_id="req",
            permit_id="p" * 64,
        )

    journal = ProviderEffectJournal(str(tmp_path / "journal.sqlite3"))
    op = "op-transitions"
    params = "b" * 64
    journal.reserve(
        operation_id=op,
        provider="github",
        resource="octo/demo",
        action="add_label",
        params_sha256=params,
        request_id="req",
        permit_id="p" * 64,
    )
    assert journal.open_operations()[0].state == INTENT
    with pytest.raises(ValueError, match="outcome state"):
        journal.record_outcome(op, INTENT)
    with pytest.raises(ValueError, match="expected_provider"):
        journal.record_outcome(op, SUCCEEDED, expected_provider="bad\x01")
    with pytest.raises(ProviderJournalError, match="JOURNAL_OPERATION_MISSING"):
        journal.record_outcome("missing", SUCCEEDED)
    with pytest.raises(ProviderJournalError, match="JOURNAL_OPERATION_CONFLICT"):
        journal.record_outcome(op, SUCCEEDED, expected_params_sha256="0" * 64)
    with pytest.raises(ProviderJournalError, match="JOURNAL_STATE_CONFLICT"):
        journal.mark_dispatched("missing")

    unknown = journal.record_outcome(op, UNKNOWN, detail=None)
    assert unknown.state == UNKNOWN
    assert unknown.detail == ""
    assert journal.record_outcome(op, UNKNOWN).state == UNKNOWN
    assert journal.record_outcome(op, SUCCEEDED).state == SUCCEEDED
    with pytest.raises(ProviderJournalError, match="JOURNAL_STATE_CONFLICT"):
        journal.record_outcome(op, UNKNOWN)
    with pytest.raises(ValueError, match="provider_ref"):
        journal.record_outcome(op, SUCCEEDED, provider_ref="bad\x01")
    assert journal.count_by_state()[SUCCEEDED] == 1
    assert journal.open_operations() == ()


def test_urllib_transport_success_http_error_and_transport_failure(server):
    server.add_issue(7, {"triage"})
    transport = UrllibHttpTransport()
    response = transport.request(
        "GET", server.base_url + "/repos/octo/demo/issues/7/labels", {}, None, 5
    )
    assert response.status == 200
    assert b"triage" in response.body

    rejected = transport.request(
        "POST",
        server.base_url + "/repos/octo/demo/issues/99/labels",
        {"Content-Type": "application/json"},
        b'{"labels":["triage"]}',
        5,
    )
    assert rejected.status == 404

    with pytest.raises(TransportFailure, match="TRANSPORT_FAILURE"):
        transport.request("GET", "http://127.0.0.1:1/", {}, None, 1)
    assert _NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://example") is None


def test_provider_config_and_constructor_type_guards(tmp_path):
    journal = ProviderEffectJournal(str(tmp_path / "journal.sqlite3"))
    try:
        config = GitHubIssueLabelConfig(
            owner="octo", repo="demo", allowed_labels=frozenset({"triage"})
        )
        with pytest.raises(ProviderValidationError, match="INVALID_PROVIDER_CONFIG"):
            GitHubIssueLabelProvider(
                config=object(), journal=journal, token_supplier=lambda: "ghp_" + "a" * 40
            )
        with pytest.raises(ProviderValidationError, match="INVALID_PROVIDER_JOURNAL"):
            GitHubIssueLabelProvider(
                config=config, journal=object(), token_supplier=lambda: "ghp_" + "a" * 40
            )
        with pytest.raises(ProviderValidationError, match="INVALID_TOKEN_SUPPLIER"):
            GitHubIssueLabelProvider(config=config, journal=journal, token_supplier=None)
        with pytest.raises(ProviderValidationError, match="GITHUB_TOKEN_ENV_INVALID"):
            EnvTokenSupplier("lowercase-name")
        with pytest.raises(ProviderValidationError, match="LABEL_ALLOWLIST_TOO_LARGE"):
            GitHubIssueLabelConfig(
                owner="octo",
                repo="demo",
                allowed_labels=frozenset(f"label-{index}" for index in range(33)),
            )
        with pytest.raises(ProviderValidationError, match="INVALID_MAX_ISSUE_NUMBER"):
            GitHubIssueLabelConfig(
                owner="octo", repo="demo", allowed_labels=frozenset({"triage"}),
                max_issue_number=0,
            )
        with pytest.raises(ProviderValidationError, match="GITHUB_TOKEN_ENV_INVALID"):
            GitHubIssueLabelConfig(
                owner="octo", repo="demo", allowed_labels=frozenset({"triage"}),
                token_env="lowercase",
            )
        with pytest.raises(ProviderValidationError, match="INVALID_REQUEST_ID"):
            derive_operation_id(
                request_id=123, permit_id="p" * 64, params_sha256="a" * 64
            )
        with pytest.raises(ProviderValidationError, match="INVALID_PARAMS_SHA256"):
            derive_operation_id(
                request_id="req", permit_id="p" * 64, params_sha256="x" * 501
            )
        assert _safe_detail(123) == ""
    finally:
        journal.close()


def test_add_label_validates_operation_request_and_permit_ids(tmp_path, server):
    server.add_issue(7)
    provider, _ = make_provider(tmp_path, server)
    base = dict(issue_number=7, label="triage", operation_id=operation_id(7, "triage"),
                request_id="req-1", permit_id="p" * 64)
    with pytest.raises(ProviderValidationError, match="INVALID_OPERATION_ID"):
        provider.add_label(**{**base, "operation_id": "x" * 501})
    with pytest.raises(ProviderValidationError, match="INVALID_REQUEST_ID"):
        provider.add_label(**{**base, "request_id": 1})
    with pytest.raises(ProviderValidationError, match="PERMIT_ID_REQUIRED"):
        provider.add_label(**{**base, "permit_id": ""})
    assert server.post_count == 0


def test_handler_rejects_wrong_tool_missing_permit_and_not_applied(tmp_path, server):
    server.add_issue(7)
    provider, _ = make_provider(tmp_path, server)
    params = compute_hash_dict({"issue_number": 7, "label": "triage"})
    with execution_scope(
        ExecutionScope(
            request_id="req-1", actor="agent", tool_name="other",
            permit_id="p" * 64, params_sha256=params,
        )
    ):
        with pytest.raises(ProviderValidationError, match="EXECUTION_SCOPE_MISMATCH"):
            provider.handle_issue_add_label(7, "triage")
    with execution_scope(
        ExecutionScope(
            request_id="req-1", actor="agent", tool_name=TOOL_NAME,
            permit_id="", params_sha256=params,
        )
    ):
        with pytest.raises(ProviderValidationError, match="EXECUTION_SCOPE_PERMIT_REQUIRED"):
            provider.handle_issue_add_label(7, "triage")

    server.post_status = 422
    with execution_scope(
        ExecutionScope(
            request_id="req-2", actor="agent", tool_name=TOOL_NAME,
            permit_id="p" * 64, params_sha256=params,
        )
    ):
        with pytest.raises(ProviderNotApplied, match="PROVIDER_NOT_APPLIED"):
            provider.handle_issue_add_label(7, "triage")


def test_terminal_binding_mismatch_and_invalid_journal_state(tmp_path, server, monkeypatch):
    server.add_issue(7)
    provider, journal = make_provider(tmp_path, server)
    op = operation_id(7, "triage")
    params = compute_hash_dict({"issue_number": 7, "label": "triage"})
    journal.reserve(
        operation_id=op, provider="github", resource="octo/demo", action="add_label",
        params_sha256=params, request_id="req-1", permit_id="p" * 64,
    )
    journal.record_outcome(op, SUCCEEDED)
    record = journal.get(op)
    assert record is not None
    fake = SimpleNamespace(
        state=SUCCEEDED,
        provider=record.provider,
        resource="evil/other",
        action=record.action,
        params_sha256=record.params_sha256,
        operation_id=op,
        provider_ref=record.provider_ref,
        detail=record.detail,
    )
    monkeypatch.setattr(journal, "reserve", lambda **kwargs: fake)
    with pytest.raises(ProviderEffectUnknown, match="PROVIDER_JOURNAL_BINDING_MISMATCH"):
        provider.add_label(
            issue_number=7, label="triage", operation_id=op, request_id="req-1",
            permit_id="p" * 64,
        )

    monkeypatch.setattr(journal, "reserve", lambda **kwargs: SimpleNamespace(state="BROKEN"))
    with pytest.raises(ProviderEffectUnknown, match="PROVIDER_JOURNAL_STATE_INVALID"):
        provider.add_label(
            issue_number=7, label="triage", operation_id=op, request_id="req-1",
            permit_id="p" * 64,
        )


def test_mark_dispatched_failure_is_unknown_without_post(tmp_path, server, monkeypatch):
    server.add_issue(7)
    provider, journal = make_provider(tmp_path, server)

    def fail(operation_id):
        raise ProviderJournalError("JOURNAL_UNAVAILABLE")

    monkeypatch.setattr(journal, "mark_dispatched", fail)
    with pytest.raises(ProviderEffectUnknown, match="PROVIDER_JOURNAL_UNAVAILABLE"):
        provider.add_label(
            issue_number=7, label="triage", operation_id=operation_id(7, "triage"),
            request_id="req-1", permit_id="p" * 64,
        )
    assert server.post_count == 0


def _dispatched_journal(
    tmp_path, issue: int = 7, label: str = "triage"
) -> tuple[str, ProviderEffectJournal]:
    journal = ProviderEffectJournal(str(tmp_path / "journal.sqlite3"))
    op = operation_id(issue, label)
    journal.reserve(
        operation_id=op,
        provider="github",
        resource="octo/demo",
        action="add_label",
        params_sha256=compute_hash_dict({"issue_number": issue, "label": label}),
        request_id="req-1",
        permit_id="p" * 64,
    )
    journal.mark_dispatched(op)
    return op, journal


def test_reconcile_readback_unavailable_or_missing_stays_unknown(tmp_path, server):
    server.add_issue(7)
    server.get_status = 500
    op, _ = _dispatched_journal(tmp_path)
    provider, journal = make_provider(tmp_path, server)
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1",
        permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.UNKNOWN
    assert effect.reconciled is True
    assert journal.get(op).state == DISPATCHED
    assert server.post_count == 0

    server.get_status = None
    server.labels.pop(7)
    effect2 = provider.add_label(
        issue_number=7, label="triage", operation_id=op, request_id="req-1",
        permit_id="p" * 64,
    )
    assert effect2.state is ProviderOutcome.UNKNOWN
    assert journal.get(op).state == DISPATCHED
    assert server.post_count == 0


class _AfterPost:
    def __init__(self, inner, action):
        self.inner = inner
        self.action = action

    def request(self, method, url, headers, body, timeout):
        response = self.inner.request(method, url, headers, body, timeout)
        if method == "POST":
            self.action()
        return response


class _PostFailure:
    def __init__(self, inner):
        self.inner = inner

    def request(self, method, url, headers, body, timeout):
        if method == "POST":
            raise RuntimeError("post failed")
        return self.inner.request(method, url, headers, body, timeout)


def test_issue_missing_after_dispatch_is_quarantined(tmp_path, server):
    server.add_issue(7)
    transport = _AfterPost(LoopbackTransport(server.base_url), lambda: server.labels.pop(7))
    provider, _ = make_provider(tmp_path, server, transport=transport)
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=operation_id(7, "triage"),
        request_id="req-1", permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.UNKNOWN
    assert server.post_count == 1

    server.add_issue(8)
    server.post_status = 422
    second = tmp_path / "second"
    second.mkdir()
    transport2 = _AfterPost(LoopbackTransport(server.base_url), lambda: server.labels.pop(8))
    provider2, _ = make_provider(second, server, transport=transport2)
    effect2 = provider2.add_label(
        issue_number=8,
        label="triage",
        operation_id=operation_id(8, "triage", request_id="req-2"),
        request_id="req-2",
        permit_id="p" * 64,
    )
    assert effect2.state is ProviderOutcome.NOT_APPLIED


def test_readback_unavailable_after_dispatch_is_unknown(tmp_path, server):
    server.add_issue(7)
    transport = _AfterPost(
        LoopbackTransport(server.base_url), lambda: setattr(server, "get_status", 500)
    )
    provider, _ = make_provider(tmp_path, server, transport=transport)
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=operation_id(7, "triage"),
        request_id="req-1", permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.UNKNOWN
    assert server.post_count == 1

    server.get_status = None
    server.add_issue(8)
    server.post_status = 422
    second = tmp_path / "reject-readback"
    second.mkdir()
    transport2 = _AfterPost(
        LoopbackTransport(server.base_url), lambda: setattr(server, "get_status", 500)
    )
    provider2, _ = make_provider(second, server, transport=transport2)
    effect2 = provider2.add_label(
        issue_number=8,
        label="triage",
        operation_id=operation_id(8, "triage", request_id="req-2"),
        request_id="req-2",
        permit_id="p" * 64,
    )
    assert effect2.state is ProviderOutcome.UNKNOWN


class _GetFailure:
    def request(self, method, url, headers, body, timeout):
        raise RuntimeError("get failed")


def test_readback_transport_failure_is_not_applied(tmp_path, server):
    server.add_issue(7)
    provider, _ = make_provider(tmp_path, server, transport=_GetFailure())
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=operation_id(7, "triage"),
        request_id="req-1", permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.NOT_APPLIED
    assert server.post_count == 0


def test_provider_exposes_immutable_scope_and_tool_name(tmp_path, server):
    provider, _ = make_provider(tmp_path, server)
    assert provider.config.resource == "octo/demo"
    assert provider.tool_name == TOOL_NAME


def test_post_transport_failure_is_unknown_after_preflight(tmp_path, server):
    server.add_issue(7)
    provider, _ = make_provider(
        tmp_path, server, transport=_PostFailure(LoopbackTransport(server.base_url))
    )
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=operation_id(7, "triage"),
        request_id="req-1", permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.UNKNOWN
    assert server.post_count == 0


def test_readback_pagination_exhaustion_is_not_success(tmp_path, server):
    server.add_issue(7, {f"label-{index}" for index in range(500)})
    provider, _ = make_provider(tmp_path, server)
    effect = provider.add_label(
        issue_number=7, label="triage", operation_id=operation_id(7, "triage"),
        request_id="req-1", permit_id="p" * 64,
    )
    assert effect.state is ProviderOutcome.NOT_APPLIED
    assert server.post_count == 0


def test_parse_label_names_rejects_malformed_payloads(tmp_path, server):
    provider, _ = make_provider(tmp_path, server)
    parse = provider._parse_label_names
    assert parse(None) is None
    assert parse(b"not-json") is None
    assert parse(b"{}") is None
    assert parse(b'[{"x": 1}]') is None
    assert parse(b"x" * (1024 * 1024 + 1)) is None
    assert parse(b'[{"name": "triage"}]') == ["triage"]


def test_effect_from_record_maps_invalid_state_to_unknown(tmp_path, server):
    provider, _ = make_provider(tmp_path, server)
    fake = SimpleNamespace(
        state="BROKEN", operation_id="op", provider_ref="ref", detail=""
    )
    effect = provider._effect_from_record(fake, 7, "triage")
    assert effect.state is ProviderOutcome.UNKNOWN


def test_record_outcome_failure_never_reports_success(tmp_path, server, monkeypatch):
    server.add_issue(7)
    provider, journal = make_provider(tmp_path, server)

    def fail(*args, **kwargs):
        raise ProviderJournalError("JOURNAL_UNAVAILABLE")

    monkeypatch.setattr(journal, "record_outcome", fail)
    with pytest.raises(ProviderEffectUnknown, match="PROVIDER_JOURNAL_UNAVAILABLE"):
        provider.add_label(
            issue_number=7, label="triage", operation_id=operation_id(7, "triage"),
            request_id="req-1", permit_id="p" * 64,
        )
    assert server.post_count == 1
    assert journal.get(operation_id(7, "triage")).state == DISPATCHED


def test_journal_constructor_and_io_failures_are_sanitized(tmp_path, monkeypatch):
    corrupt = tmp_path / "corrupt.sqlite3"
    corrupt.write_bytes(b"not a sqlite database")
    with pytest.raises(ProviderJournalError, match="JOURNAL_UNAVAILABLE"):
        ProviderEffectJournal(str(corrupt))

    journal = ProviderEffectJournal(str(tmp_path / "journal.sqlite3"))
    op = operation_id(7, "triage")
    journal.reserve(
        operation_id=op,
        provider="github",
        resource="octo/demo",
        action="add_label",
        params_sha256=compute_hash_dict({"issue_number": 7, "label": "triage"}),
        request_id="req-1",
        permit_id="p" * 64,
    )

    def broken_connect():
        raise sqlite3.OperationalError("unavailable")

    monkeypatch.setattr(journal, "_connect", broken_connect)
    for call in (
        lambda: journal.get(op),
        lambda: journal.reserve(
            operation_id="op-new",
            provider="github",
            resource="octo/demo",
            action="add_label",
            params_sha256="a" * 64,
            request_id="req-2",
            permit_id="p" * 64,
        ),
        lambda: journal.mark_dispatched(op),
        lambda: journal.record_outcome(op, SUCCEEDED),
        journal.open_operations,
        journal.count_by_state,
    ):
        with pytest.raises(ProviderJournalError, match="JOURNAL_UNAVAILABLE"):
            call()
