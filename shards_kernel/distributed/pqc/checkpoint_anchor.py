"""Experimental transactional external authority anchor.

SQLite models an independently administered trust domain.
It does not protect itself against whole-store rollback.
"""

import codecs
import os
import re
import sqlite3
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .checkpoint_authority import CheckpointAuthorityError
from .checkpoint_link import verify_and_link
from .checkpoint_v3 import (
    MAX_ENVELOPE_BYTES,
    CheckpointSignatureError,
    CheckpointValidationError,
    TrustConfigurationError,
)

MAX_HISTORY = 1024

CHECKPOINT_SCHEMA = """
CREATE TABLE checkpoints (
    sequence INTEGER PRIMARY KEY,
    root TEXT NOT NULL,
    previous TEXT NOT NULL,
    digest TEXT NOT NULL UNIQUE,
    envelope TEXT NOT NULL
)
"""


def _storage_encoding(conn):
    encoding = conn.execute(
        "PRAGMA main.encoding"
    ).fetchone()[0]

    if encoding == "UTF-8":
        return 1, None

    if encoding == "UTF-16le":
        return 2, "utf-16-le"

    if encoding == "UTF-16be":
        return 2, "utf-16-be"

    raise AnchorError("Unsupported storage encoding")


def _check_utf16_envelopes(conn, table, limit, codec):
    """Enforce logical UTF-8 limits with bounded reads."""

    if codec is None:
        return

    if table == "checkpoints":
        rowids = "SELECT rowid FROM main.checkpoints"
    elif table == "lifecycle_policy":
        rowids = "SELECT rowid FROM main.lifecycle_policy"
    else:
        raise AnchorError("Invalid storage table")

    for (rowid,) in conn.execute(rowids):
        decoder = codecs.getincrementaldecoder(codec)(
            errors="strict"
        )

        total = 0

        try:
            with conn.blobopen(
                table,
                "envelope",
                rowid,
                readonly=True,
                name="main",
            ) as blob:
                if len(blob) > limit * 2:
                    raise AnchorError(
                        "Invalid stored physical bounds"
                    )

                while True:
                    chunk = blob.read(4096)

                    decoded = decoder.decode(
                        chunk, final=not chunk
                    )

                    total += len(decoded.encode("utf-8"))

                    if total > limit:
                        raise AnchorError(
                            f"Invalid stored {table} UTF-8 bounds"
                        )

                    if not chunk:
                        break

        except UnicodeError as exc:
            raise AnchorError(
                "Invalid stored Unicode encoding"
            ) from exc


class AnchorError(RuntimeError):
    """Authority state is missing, inconsistent or rejected."""


class AnchorConfigurationError(AnchorError):
    pass


class AnchorValidationError(AnchorError):
    pass


class AnchorSignatureError(AnchorValidationError):
    pass


class AnchorAuthorityError(AnchorValidationError):
    pass


@dataclass(frozen=True)
class AnchorHead:
    sequence: int
    root: str
    digest: str


class AuthorityAnchor:

    def __init__(
        self,
        path,
        *,
        trusted_pair,
        environment,
        revoked_key_ids,
        bootstrap_digest,
        trusted_watermark=None,
    ):
        self.path = Path(path).absolute()
        if type(trusted_pair) is not dict:
            raise AnchorConfigurationError(
                "Invalid trusted pair container"
            )

        self.trusted_pair = trusted_pair.copy()
        self.environment = environment
        self.revoked_key_ids = revoked_key_ids
        self.bootstrap_digest = bootstrap_digest
        self.trusted_watermark = trusted_watermark

    def _checked_watermark(self):
        watermark = self.trusted_watermark

        if watermark is None:
            return None

        if type(watermark) is not AnchorHead:
            raise AnchorError("Invalid trusted watermark")

        if (
            type(watermark.sequence) is not int
            or not 0 <= watermark.sequence <= 2**53 - 1
        ):
            raise AnchorError("Invalid watermark sequence")

        if (
            type(watermark.root) is not str
            or re.fullmatch(
                r"[0-9a-f]{64}", watermark.root
            ) is None
        ):
            raise AnchorError("Invalid watermark root")

        if (
            type(watermark.digest) is not str
            or re.fullmatch(
                r"sha384:[0-9a-f]{96}", watermark.digest
            ) is None
        ):
            raise AnchorError("Invalid watermark digest")

        return watermark

    @contextmanager
    def _transaction(self, *, write=False, path=None):
        conn = None

        try:
            conn = sqlite3.connect(
                (self.path if path is None else path).as_uri() + "?mode=rw",
                uri=True,
                timeout=5,
                isolation_level=None,
            )

            # Bound individual SQLite values and rows
            # before they can reach Python.
            scale, _ = _storage_encoding(conn)

            conn.setlimit(
                sqlite3.SQLITE_LIMIT_LENGTH,
                512 * 1024 * scale,
            )

            conn.execute("PRAGMA synchronous=FULL")
            conn.execute(
                "BEGIN IMMEDIATE" if write else "BEGIN"
            )

            yield conn

            conn.commit()

        except sqlite3.Error as exc:
            raise AnchorError(
                "Authority storage failure"
            ) from exc

        finally:
            if conn is not None:
                conn.close()

    @contextmanager
    def _bootstrap_transaction(self):
        """Publish a closed SQLite database once, in a trusted local directory."""
        if os.path.lexists(self.path):
            raise AnchorError("Authority storage already exists")

        # Opening a new main file beside a previous SQLite journal could replay
        # state from another store. Only the operator can reconcile these files.
        for suffix in ("-journal", "-wal", "-shm"):
            if os.path.lexists(str(self.path) + suffix):
                raise AnchorError("SQLite sidecar exists; reconcile authority storage")

        staged = None
        try:
            fd, name = tempfile.mkstemp(prefix=".pqc-bootstrap-", dir=self.path.parent)
            staged = Path(name)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)

            with self._transaction(write=True, path=staged) as conn:
                yield conn

            # The default rollback-journal transaction has committed and closed.
            # link() is an atomic no-replace operation on this local filesystem.
            try:
                os.link(staged, self.path)
            except FileExistsError as exc:
                raise AnchorError("Authority storage already exists") from exc
            except OSError as exc:
                raise AnchorError("Bootstrap publication uncertain; reconcile authority storage") from exc
        except OSError as exc:
            raise AnchorError("Cannot prepare private authority storage") from exc
        finally:
            if staged is not None:
                try:
                    staged.unlink()
                except OSError as exc:
                    raise AnchorError("Bootstrap cleanup failed; reconcile authority storage") from exc

    def _verify(self, raw, sequence, root, previous):
        try:
            digest = verify_and_link(
                raw,
                self.trusted_pair,
                expected_environment=self.environment,
                expected_sequence=sequence,
                expected_root=root,
                expected_previous_digest=previous,
                revoked_key_ids=self.revoked_key_ids,
            )
        except TrustConfigurationError as exc:
            raise AnchorConfigurationError(
                "Invalid authority configuration"
            ) from exc

        except CheckpointSignatureError as exc:
            raise AnchorSignatureError(
                "Checkpoint signature rejected"
            ) from exc

        except CheckpointAuthorityError as exc:
            raise AnchorAuthorityError(
                "Checkpoint authority rejected"
            ) from exc

        except CheckpointValidationError as exc:
            raise AnchorValidationError(
                "Invalid checkpoint"
            ) from exc

        except ValueError as exc:
            raise AnchorError(
                "Unexpected verifier value error"
            ) from exc

        return AnchorHead(sequence, root, digest)

    def _verify_schema(self, conn):
        rows = conn.execute(
            "SELECT type, sql FROM main.sqlite_schema "
            "WHERE name = ? COLLATE NOCASE",
            ("checkpoints",),
        ).fetchall()

        if (
            len(rows) != 1
            or rows[0][0] != "table"
            or type(rows[0][1]) is not str
        ):
            raise AnchorError(
                "Invalid authority storage object"
            )

        actual = " ".join(rows[0][1].split())
        expected = " ".join(CHECKPOINT_SCHEMA.split())

        if actual != expected:
            raise AnchorError(
                "Authority storage schema mismatch"
            )

    def _read_head(self, conn):
        self._verify_schema(conn)

        scale, codec = _storage_encoding(conn)

        count = conn.execute(
            "SELECT COUNT(*) FROM "
            "(SELECT 1 FROM main.checkpoints LIMIT ?)",
            (MAX_HISTORY + 1,),
        ).fetchone()[0]

        if count > MAX_HISTORY:
            raise AnchorError(
                "Authority history limit exceeded"
            )

        oversized = conn.execute(
            """
            SELECT 1 FROM main.checkpoints
            WHERE typeof(envelope) != 'text'
               OR length(CAST(envelope AS BLOB)) > ?
               OR typeof(sequence) != 'integer'
               OR typeof(root) != 'text'
               OR length(CAST(root AS BLOB)) != ?
               OR typeof(previous) != 'text'
               OR length(CAST(previous AS BLOB)) != ?
               OR typeof(digest) != 'text'
               OR length(CAST(digest AS BLOB)) != ?
            LIMIT 1
            """,
            (
                MAX_ENVELOPE_BYTES * scale,
                64 * scale,
                103 * scale,
                103 * scale,
            ),
        ).fetchone()

        if oversized is not None:
            raise AnchorError(
                "Invalid stored checkpoint bounds"
            )

        _check_utf16_envelopes(
            conn, "checkpoints",
            MAX_ENVELOPE_BYTES, codec,
        )
        watermark = self._checked_watermark()
        watermark_found = watermark is None

        rows = conn.execute(
            """
            SELECT sequence, root, previous, digest, envelope
            FROM checkpoints
            ORDER BY sequence
            LIMIT ?
            """,
            (MAX_HISTORY + 1,),
        ).fetchall()

        if not rows:
            raise AnchorError("Authority history missing")

        if len(rows) > MAX_HISTORY:
            raise AnchorError("Authority history limit exceeded")

        head = None

        for sequence, root, previous, digest, raw in rows:
            verified = self._verify(
                raw, sequence, root, previous
            )

            if verified.digest != digest:
                raise AnchorError("Stored digest mismatch")

            if head is None:
                if digest != self.bootstrap_digest:
                    raise AnchorError("Bootstrap pin mismatch")
            else:
                if sequence <= head.sequence:
                    raise AnchorError("Sequence did not advance")

                if previous != head.digest:
                    raise AnchorError("Authority chain broken")

            if (
                watermark is not None
                and sequence == watermark.sequence
            ):
                if verified != watermark:
                    raise AnchorError(
                        "Trusted watermark conflict"
                    )

                watermark_found = True

            head = verified

        if not watermark_found:
            raise AnchorError(
                "Trusted watermark missing from history"
            )

        return head, len(rows)

    def _bootstrap_head(
        self,
        raw,
        *,
        expected_sequence,
        expected_root,
        expected_previous_digest,
    ):
        head = self._verify(
            raw,
            expected_sequence,
            expected_root,
            expected_previous_digest,
        )

        if head.digest != self.bootstrap_digest:
            raise AnchorError("Bootstrap pin mismatch")

        watermark = self._checked_watermark()

        if watermark is not None and head != watermark:
            raise AnchorError(
                "Bootstrap conflicts with trusted watermark"
            )

        return head

    def bootstrap(
        self,
        raw,
        *,
        expected_sequence,
        expected_root,
        expected_previous_digest,
    ):
        head = self._bootstrap_head(
            raw, expected_sequence=expected_sequence, expected_root=expected_root,
            expected_previous_digest=expected_previous_digest,
        )
        with self._bootstrap_transaction() as conn:
            conn.execute(CHECKPOINT_SCHEMA)

            conn.execute(
                "INSERT INTO checkpoints VALUES (?, ?, ?, ?, ?)",
                (
                    head.sequence,
                    head.root,
                    expected_previous_digest,
                    head.digest,
                    raw,
                ),
            )

        return head

    def head(self):
        with self._transaction() as conn:
            head, _ = self._read_head(conn)
            return head

    def advance(
        self,
        raw,
        *,
        expected_head_digest,
        expected_sequence,
        expected_root,
    ):
        with self._transaction(write=True) as conn:
            current, count = self._read_head(conn)

            if count >= MAX_HISTORY:
                raise AnchorError("Authority history limit reached")

            if (
                type(expected_head_digest) is not str
                or expected_head_digest != current.digest
            ):
                raise AnchorError("Stale or conflicting authority head")

            if (
                type(expected_sequence) is not int
                or expected_sequence <= current.sequence
            ):
                raise AnchorError("Sequence must advance")

            candidate = self._verify(
                raw,
                expected_sequence,
                expected_root,
                current.digest,
            )

            conn.execute(
                "INSERT INTO checkpoints VALUES (?, ?, ?, ?, ?)",
                (
                    candidate.sequence,
                    candidate.root,
                    current.digest,
                    candidate.digest,
                    raw,
                ),
            )

            # Verify the resulting history inside the
            # same transaction, before committing.
            committed, new_count = self._read_head(conn)

            if committed != candidate:
                raise AnchorError(
                    "Post-insertion authority head mismatch"
                )

            if new_count != count + 1:
                raise AnchorError(
                    "Unexpected authority history change"
                )

        return candidate

    def verify_primary(self, *, sequence, root):
        current = self.head()

        if type(sequence) is not int:
            raise AnchorError("Invalid primary sequence")

        if sequence != current.sequence:
            raise AnchorError(
                "Primary rollback or unproved future history"
            )

        if type(root) is not str or root != current.root:
            raise AnchorError("Primary root mismatch")

        return current
