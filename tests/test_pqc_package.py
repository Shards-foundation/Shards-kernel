"""Distribution and import contracts for the opt-in PQC package."""

import pkgutil
import subprocess
import sys
from importlib.metadata import distribution

from packaging.requirements import Requirement


def test_pqc_extra_is_isolated():
    dist = distribution("shards-kernel")
    extras = dist.metadata.get_all("Provides-Extra")
    assert "pqc" in extras
    requirements = [Requirement(value) for value in dist.requires or ()]
    for extra in ["", *extras]:
        active = {
            req.name for req in requirements
            if req.marker is None or req.marker.evaluate({"extra": extra})
        }
        if extra == "pqc":
            assert active == {"cryptography", "rfc8785"}
        elif extra == "dev":
            assert {"packaging", "rich"} <= active
            assert "rfc8785" not in active
        elif extra:
            assert "rfc8785" not in active
        else:
            assert not active


def test_all_accepted_modules_are_discoverable():
    from shards_kernel.distributed import pqc

    assert {module.name for module in pkgutil.iter_modules(pqc.__path__)} == {
        "checkpoint_anchor", "checkpoint_authority", "checkpoint_lifecycle",
        "checkpoint_lifecycle_anchor", "checkpoint_lifecycle_rotation",
        "checkpoint_lifecycle_transition", "checkpoint_lifecycle_verify",
        "checkpoint_link", "checkpoint_v3",
    }


def test_default_and_legacy_imports_are_independent_of_pqc(tmp_path):
    subprocess.run(
        [sys.executable, "-I", "-c", """
import sys
sys.modules["cryptography"] = sys.modules["rfc8785"] = None
from shards_kernel import StrictKernel
from shards_kernel.distributed.checkpoint import SignedAuthorityCheckpoint
assert "shards_kernel.distributed.pqc" not in sys.modules
import shards_kernel.distributed.pqc
assert not any(name.startswith("shards_kernel.distributed.pqc.") for name in sys.modules)
"""],
        cwd=tmp_path,
        check=True,
    )
