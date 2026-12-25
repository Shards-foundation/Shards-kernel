"""Verify GitHub Actions use reviewed immutable upstream commits.

Python 3.11+, standard library only. No GitHub API traffic, credentials or
workflow executions are involved.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from unittest.mock import patch

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
USES = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.MULTILINE)
SHA_PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.\-/]+@[a-f0-9]{40}$")
DOCKER_DIGEST = re.compile(r"^docker://[^#\s]+@sha256:[a-f0-9]{64}$")
CODEQL_COMMIT = "536ab0cf61cdc964bbc218ac93b5274e7c297b2c"
JEKYLL_COMMIT = "44a6e6beabd48582f863aeeb6cb2151cc1716697"


def workflow_filenames() -> list[str]:
    """Enumerate every GitHub workflow definition."""
    return sorted(path.name for path in [*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])


def is_codeql_action(ref: str) -> bool:
    """Match the upstream action repository, including any sub-action."""
    action = ref.split("@", 1)[0].lower()
    return action == "github/codeql-action" or action.startswith("github/codeql-action/")


def read_workflow(filename: str) -> str:
    """Read a known workflow as UTF-8 source."""
    return (WORKFLOWS / filename).read_text(encoding="utf-8")


class WorkflowPinContract(unittest.TestCase):
    """Fail closed when upstream action dependencies become floating."""

    def test_every_remote_action_is_immutable(self) -> None:
        files = sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])
        self.assertTrue(files, "No workflow definitions found")
        total = 0
        for path in files:
            source = path.read_text(encoding="utf-8")
            for match in USES.finditer(source):
                ref = match.group(1)
                total += 1
                if ref.startswith("./"):
                    continue
                with self.subTest(workflow=path.name, action=ref):
                    if ref.startswith("docker://"):
                        self.assertRegex(ref, DOCKER_DIGEST)
                    else:
                        self.assertRegex(ref, SHA_PINNED)
        self.assertGreater(total, 0, "No GitHub Actions references found")

    def test_codeql_actions_match_verified_release_commit(self) -> None:
        occurrences = 0
        for filename in workflow_filenames():
            source = read_workflow(filename)
            for match in USES.finditer(source):
                ref = match.group(1)
                if is_codeql_action(ref):
                    occurrences += 1
                    self.assertTrue(
                        ref.endswith("@" + CODEQL_COMMIT),
                        f"{filename}: unexpected CodeQL commit",
                    )
        self.assertEqual(occurrences, 5)

    def test_jekyll_build_pages_matches_verified_release_commit(self) -> None:
        source = read_workflow("jekyll-gh-pages.yml")
        uses = [match.group(1) for match in USES.finditer(source)]
        self.assertIn("actions/jekyll-build-pages@" + JEKYLL_COMMIT, uses)

    def test_pinned_release_annotations_are_present(self) -> None:
        for filename in workflow_filenames():
            source = read_workflow(filename)
            for line in source.splitlines():
                match = USES.match(line)
                if match and is_codeql_action(match.group(1)):
                    self.assertEqual(
                        line[match.end():].strip(),
                        "# v4.39.7",
                        f"{filename}: unexpected CodeQL release annotation "
                        f"for {match.group(1)}",
                    )
        self.assertIn(
            JEKYLL_COMMIT + " # v1.0.13",
            read_workflow("jekyll-gh-pages.yml"),
        )

    def test_stale_codeql_annotation_is_rejected(self) -> None:
        sources = {
            filename: read_workflow(filename)
            for filename in workflow_filenames()
        }
        for filename in workflow_filenames():
            lines = sources[filename].splitlines()
            for index, line in enumerate(lines):
                match = USES.match(line)
                if not match or not is_codeql_action(match.group(1)):
                    continue
                with self.subTest(workflow=filename, line=index + 1):
                    modified = lines.copy()
                    modified[index] = line.replace("# v4.39.7", "# v4.39.4")
                    self.assertNotEqual(modified[index], line)
                    fixtures = {**sources, filename: "\n".join(modified)}
                    with patch(
                        __name__ + ".read_workflow", side_effect=fixtures.__getitem__
                    ):
                        with self.assertRaisesRegex(
                            AssertionError, "CodeQL release annotation"
                        ):
                            WorkflowPinContract(
                                "test_pinned_release_annotations_are_present"
                            ).test_pinned_release_annotations_are_present()

    def test_stale_codeql_commit_is_rejected(self) -> None:
        sources = {name: read_workflow(name) for name in workflow_filenames()}
        for filename, source in sources.items():
            lines = source.splitlines()
            for index, line in enumerate(lines):
                match = USES.match(line)
                if not match or not is_codeql_action(match.group(1)):
                    continue
                with self.subTest(workflow=filename, line=index + 1):
                    modified = lines.copy()
                    modified[index] = line.replace(
                        CODEQL_COMMIT, "1bd86f2fdb4b86187fa4059f16f31a3202acc9ea"
                    )
                    self.assertNotEqual(modified[index], line)
                    fixtures = {**sources, filename: "\n".join(modified)}
                    with patch(
                        __name__ + ".read_workflow", side_effect=fixtures.__getitem__
                    ):
                        with self.assertRaisesRegex(
                            AssertionError, "unexpected CodeQL commit"
                        ):
                            self.test_codeql_actions_match_verified_release_commit()


if __name__ == "__main__":
    unittest.main()
