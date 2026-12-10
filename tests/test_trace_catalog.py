"""Coverage over the 30-fault evalset catalog (offline).

This is not an accuracy number: it only checks that, for every fault, the
resource the fault breaks is in the flow map the engine builds and can reach
the request path, so the engine is able to look at it. Accuracy needs the
recorded runs. Skips when the catalog (branch feat/evalset-multi-iac) isn't
checked out; point CCTL_EVALSET_DIR at its e2e/evalset folder."""
import json
import os
import shutil
from pathlib import Path

import pytest

from cloudctl.debug.trace.flowmap import from_source

FIX = Path(__file__).parent / "fixtures" / "trace" / "apps"
CAT = Path(os.environ.get("CCTL_EVALSET_DIR", Path(__file__).parents[1] / "e2e" / "evalset")) / "catalog"
FAULTS = [(app, f) for app in ("orders", "pipeline", "worker") if (CAT / f"{app}.json").exists()
          for f in json.loads((CAT / f"{app}.json").read_text(encoding="utf-8"))["faults"]]


@pytest.mark.skipif(not FAULTS, reason="evalset catalog not checked out")
@pytest.mark.parametrize("app,fault", FAULTS, ids=[f["id"] for _a, f in FAULTS] or None)
def test_the_broken_resource_is_on_the_map_and_reaches_the_path(tmp_path, app, fault):
    root = tmp_path / app
    shutil.copytree(FIX / app, root)
    for ph in fault.get("phases", []):
        for e in ph.get("edits", []):
            p = root / e["file"]
            text = p.read_text(encoding="utf-8")
            assert e["before"] in text, f"{fault['id']}: edit doesn't apply to {e['file']}"
            p.write_text(text.replace(e["before"], e["after"]), encoding="utf-8")
    fm = from_source(root)
    blamed = [r for gf in fault["ground_truth"].get("faults", []) for r in gf.get("iac_resources", [])]
    if not blamed:
        pytest.skip("control: nothing is broken")
    missing = [r for r in blamed if r not in fm.nodes]
    assert not missing, f"{fault['id']}: not in the flow map: {missing}"
    assert any(fm.affected_hops(r) for r in blamed), f"{fault['id']}: no blamed resource reaches the path"
