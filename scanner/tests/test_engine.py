import json
import subprocess
from pathlib import Path

import pytest

from code_assure.cli import main
from code_assure.engine import assess, diff
from code_assure.markdown import render
from code_assure.model import Finding, Location
from code_assure.verifier import verify

# Assembled at runtime so this test file never contains a secret-shaped literal itself.
FAKE_LIVE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc9Q2"


def _git_repo(tmp: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(tmp)], check=True)
    subprocess.run(["git", "-C", str(tmp), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(tmp), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "init"], check=True)
    return tmp


def _ids(rep, rule):
    return [f for f in rep.findings if f.rule == rule]


def test_proven_secret_is_critical_and_redacted(tmp_path):
    repo = _git_repo(tmp_path, {"app/pay.py": f'STRIPE = "{FAKE_LIVE}"\n'})
    rep = assess(str(repo))
    [f] = _ids(rep, "S3.secret.stripe_live")
    assert f.severity == "critical" and f.proof == "proven"
    assert FAKE_LIVE not in json.dumps(rep.to_json())  # never stored in clear
    assert rep.grade in ("D", "F")  # proven critical caps the grade at D
    assert rep.verdict["ship"] is False


def test_unproven_severity_is_capped_by_verifier():
    f = Finding(rule="x", cls="S1", title="t", severity="critical", proof="likely",
                location=Location("a.rules", 1), evidence="", impact="", fix="",
                agent_prompt="", regression_test="")
    [out] = verify([f])
    assert out.severity == "medium" and out.proposed_severity == "critical"


def test_open_firestore_rule_is_likely_not_proven(tmp_path):
    repo = _git_repo(tmp_path, {"firestore.rules":
                                "match /db {\n  allow read, write: if true;\n  allow read: if request.auth != null;\n}\n"})
    rep = assess(str(repo))
    fs = _ids(rep, "S1.open_data_rule")
    assert {f.proposed_severity for f in fs} == {"critical", "high"}
    assert all(f.severity == "medium" for f in fs)


def test_doc_mentioning_key_header_is_not_a_secret(tmp_path):
    repo = _git_repo(tmp_path, {"docs/setup.md": "# Copy everything from -----BEGIN OPENSSH PRIVATE KEY----- to the end\n"})
    assert not _ids(assess(str(repo)), "S3.secret.private_key")


def test_env_template_without_secrets_is_low(tmp_path):
    repo = _git_repo(tmp_path, {"backend/.env-vars": "PROJECT_ID=my-proj-123\nCREDS_FILE=/secrets/sa.json\nSMTP_PASS=\n"})
    rep = assess(str(repo))
    assert not _ids(rep, "S3.env_file_tracked")
    [f] = _ids(rep, "S3.env_file_tracked_config")
    assert f.severity == "low"


def test_env_name_mismatch_catches_smtp_pass_class(tmp_path):
    repo = _git_repo(tmp_path, {
        "server/mail.py": 'import os\npw = os.getenv("SMTP_PASS")\n',
        "infra/main.tf": 'env { name = "SMTP_PASSWORD" }\n',
    })
    [f] = _ids(assess(str(repo)), "S4.env_name_mismatch")
    assert "SMTP_PASSWORD" in f.title


def test_parameterised_dynamic_sql_is_low(tmp_path):
    repo = _git_repo(tmp_path, {"db.py": 'cur.execute(f"UPDATE t SET {cols} WHERE id = %s", (v, i))\n'})
    [f] = _ids(assess(str(repo)), "S6.sql_fstring")
    assert f.severity == "low" and f.proof == "hypothesis"


def test_unpinned_requirements_and_swallowed_exceptions(tmp_path):
    repo = _git_repo(tmp_path, {
        "requirements.txt": "fastapi\nuvicorn==0.30.0\n",
        "api.py": "from fastapi import FastAPI\napp = FastAPI()\ntry:\n    x()\nexcept Exception:\n    pass\n",
    })
    rep = assess(str(repo))
    assert _ids(rep, "S5.unpinned_python")[0].proof == "proven"
    assert _ids(rep, "A4.swallowed_exception")
    assert _ids(rep, "S10.no_rate_limit")
    rcs = {r["id"] for r in rep.root_causes}
    assert {"G2", "A4", "A6"} <= rcs


def test_ids_are_stable_and_diff_works(tmp_path):
    repo = _git_repo(tmp_path, {"requirements.txt": "flask\n", "a.py": f'K="{FAKE_LIVE}"\n'})
    old = assess(str(repo)).to_json()
    (repo / "a.py").write_text("K = None\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qam", "fix"], check=True)
    new = assess(str(repo)).to_json()
    d = diff(old, new)
    assert len(d["fixed"]) == 1 and d["fixed"][0].startswith("CA-S3-")
    assert d["still_open"] and not d["new"]


def test_cli_writes_json_and_markdown_and_gates(tmp_path):
    repo = _git_repo(tmp_path / "r", {"x.py": f'K="{FAKE_LIVE}"\n'})
    out, md = tmp_path / "r.json", tmp_path / "r.md"
    rc = main(["scan", str(repo), "-o", str(out), "--md", str(md), "--fail-on", "high"])
    assert rc == 1
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert rep["schema"] == "nivi-assure/report@1"
    assert "Executive brief" in md.read_text(encoding="utf-8")
    assert render(rep).startswith("# ")


@pytest.mark.parametrize("path", sorted((Path(__file__).parents[2] / "app" / "assets" / "reports").glob("*.json")))
def test_bundled_demo_reports_match_schema(path):
    rep = json.loads(path.read_text(encoding="utf-8"))
    assert rep["schema"] == "nivi-assure/report@1"
    ids = {f["id"] for f in rep["findings"]}
    for rc in rep["root_causes"]:
        assert set(rc["finding_ids"]) <= ids
    for f in rep["findings"]:
        # the non-negotiable rule holds in our own demo data too
        assert f["proof"] == "proven" or f["severity"] not in ("critical", "high")


def test_portfolio_summary_and_cli(tmp_path, capsys):
    from code_assure.portfolio import summarize

    demo = Path(__file__).resolve().parents[2] / "app" / "assets" / "reports"
    files = [demo / f"{k}.json" for k in ("acmehr_initial", "acmehr_retest", "portfolio_ledgerly",
                                          "portfolio_clinicq", "portfolio_shoplite")]
    s = summarize([json.loads(f.read_text(encoding="utf-8")) for f in files])
    # AcmeHR initial + retest are one app: only the newest (retest, B) counts.
    assert [a["name"].split(" (")[0] for a in s["apps"]] == ["ClinicQ Booking", "AcmeHR Portal", "Ledgerly API", "ShopLite Storefront"]
    assert s["apps"][1]["grade"] == "B"
    # Verify-next holds only capped findings, never proven ones.
    assert s["verify_next"] and all(v["proof"] != "proven" and v["severity"] == "medium" for v in s["verify_next"])
    assert next(g for g in s["gaps"] if g["id"] == "G2")["missing_in"].__len__() == 4
    assert s["root_causes"][0]["apps"].__len__() >= s["root_causes"][-1]["apps"].__len__()

    out = tmp_path / "p.md"
    assert main(["portfolio", *map(str, files), "--md", str(out)]) == 0
    assert "Apps by score" in out.read_text(encoding="utf-8")
    bad = tmp_path / "x.json"
    bad.write_text('{"schema": "other"}', encoding="utf-8")
    assert main(["portfolio", str(bad)]) == 2


def test_sarif_output(tmp_path):
    repo = _git_repo(tmp_path / "r", {"app/pay.py": f'STRIPE = "{FAKE_LIVE}"\n', "firestore.rules":
                                      "match /db {\n  allow read, write: if true;\n}\n"})
    out = tmp_path / "r.sarif"
    main(["scan", str(repo), "--sarif", str(out), "-o", str(tmp_path / "r.json")])
    sarif = json.loads(out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    secret = next(r for r in results if r["ruleId"] == "S3.secret.stripe_live")
    assert secret["level"] == "error" and secret["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    capped = next(r for r in results if r["ruleId"] == "S1.open_data_rule")
    assert capped["level"] == "warning" and "capped until proven" in capped["message"]["text"]
    assert FAKE_LIVE not in out.read_text(encoding="utf-8")  # redaction holds in SARIF too
    rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in results} <= rule_ids


def test_retest_matches_ids_from_before_the_prefix_change():
    """Audit trail across v0.2 -> v0.3: NA-S1-1234abcd and CA-S1-1234abcd are the same finding."""
    from code_assure.model import canonical_id
    f = {"severity": "high", "title": "t"}
    old = {"findings": [{**f, "id": "NA-S1-1234abcd"}, {**f, "id": "NA-S3-00000000"}]}
    new = {"findings": [{**f, "id": "CA-S1-1234abcd"}, {**f, "id": "CA-S5-99999999"}]}
    d = diff(old, new)
    assert d["still_open"] == ["CA-S1-1234abcd"]
    assert d["fixed"] == ["CA-S3-00000000"] and d["new"] == ["CA-S5-99999999"]
    assert canonical_id("CA-S1-1") == "CA-S1-1" and canonical_id("other") == "other"


def test_shallow_clone_leaves_ai_provenance_unassessed(tmp_path):
    """A depth-1 CI checkout of a merge commit can't show missing trailers: no G2b gap, a coverage note instead."""
    src = _git_repo(tmp_path / "src", {"a.py": "x = 1\n"})
    for i in range(2):  # history with AI trailers, then a merge-style commit without one on top
        (src / f"b{i}.py").write_text("y = 2\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(src), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(src), "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm",
                        "feat\n\nCo-Authored-By: Claude <noreply@example.com>" if i == 0 else "Merge pull request #1"],
                       check=True)
    full = assess(str(src))
    assert next(g for g in full.gaps if g.id == "G2b").present  # full history: the trailer is found
    shallow = tmp_path / "shallow"
    subprocess.run(["git", "clone", "-q", "--depth", "1", (src.resolve()).as_uri(), str(shallow)], check=True)
    rep = assess(str(shallow))
    assert not any(g.id == "G2b" for g in rep.gaps)
    assert any("shallow clone" in n for n in rep.coverage["not_covered"])
    assert rep.score >= full.score


def test_full_history_without_trailers_still_reports_g2b(tmp_path):
    rep = assess(str(_git_repo(tmp_path / "r", {"a.py": "x = 1\n"})))
    g = next(g for g in rep.gaps if g.id == "G2b")
    assert not g.present
    assert not any("shallow clone" in n for n in rep.coverage["not_covered"])


def test_markdown_lists_applicable_focus_scores(tmp_path):
    rep = assess(str(_git_repo(tmp_path / "r", {"app.py": "import stripe\n"}))).to_json()
    md = render(rep)
    assert "## Focus scores" in md and "| Payments |" in md
    assert "| Agentic AI |" not in md  # not applicable here, so not listed
    rep["subscores"] = []
    assert "## Focus scores" not in render(rep)
