"""Finding categories and code context: shown in place, never leaking a secret."""

import json

from code_assure.context import CATEGORIES, scrub
from code_assure.engine import assess

from test_engine import _git_repo


def _wf(extra: str) -> str:
    return ("on: pull_request_target\npermissions:\n  contents: read\njobs:\n  x:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: echo \"${{ github.event.pull_request.title }}\"\n        env:\n" + extra)


def test_category_and_context(tmp_path):
    rep = assess(str(_git_repo(tmp_path / "r", {".github/workflows/ci.yml": _wf("          MODE: fast\n")})))
    data = rep.to_json()
    f = next(x for x in data["findings"] if x["rule"] == "A9.script_injection")
    assert f["category"] == "trust"  # untrusted input, not "pipeline"
    ctx = f["location"]["context"]
    line = f["location"]["line"]
    assert ctx["start"] == max(1, line - 5)
    assert "github.event.pull_request.title" in ctx["lines"][line - ctx["start"]]
    assert all(x["category"] in CATEGORIES for x in data["findings"])


def test_secret_near_a_finding_never_leaks(tmp_path):
    key = "sk_live_" + "9Qx2Lr7Tz" + "Kp4Wm8Vn3Bd6"
    pw = "hunter2" + "Zq9!long"
    rep = assess(str(_git_repo(tmp_path / "r", {".github/workflows/ci.yml":
                                                 _wf(f"          STRIPE: {key}\n          password: {pw}\n")})))
    dumped = json.dumps(rep.to_json())
    assert key not in dumped and pw not in dumped
    inj = next(x for x in rep.to_json()["findings"] if x["rule"] == "A9.script_injection")
    assert any("redacted" in x for x in inj["location"]["context"]["lines"])
    # the secret finding itself carries no code at all
    assert all(x["location"]["context"] is None for x in rep.to_json()["findings"] if x["class"] == "S3")


def test_scrub_keeps_ordinary_code():
    assert scrub("    password = os.environ['DB_PASSWORD']") == "    password = os.environ['DB_PASSWORD']"
    assert scrub("def get_user_by_identifier(self, identifier):") == "def get_user_by_identifier(self, identifier):"
    import base64
    shaped = base64.b64encode(b"placeholder-" + bytes(range(65, 85))).decode()  # built at runtime: rule 3
    assert "redacted" in scrub(f"token = '{shaped}'")
    assert scrub("x" * 400).endswith("…")
