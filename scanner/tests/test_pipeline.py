"""CI/CD pipeline pack: each rule's true positive and the false positive it must not produce."""

from code_assure.engine import assess
from code_assure.pipeline import run_lines, triggers

from test_engine import _git_repo

UPD = {".github/dependabot.yml": "version: 2\nupdates: []\n"}


def _rules(tmp_path, files, name="r"):
    rep = assess(str(_git_repo(tmp_path / name, {**UPD, **files})))
    return rep, {f.rule: f for f in rep.findings}


def _sub(rep):
    return next(s for s in rep.to_json()["subscores"] if s["id"] == "pipeline")


INJECT = """name: triage
on:
  issues:
    types: [opened]
permissions:
  issues: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "New issue: ${{ github.event.issue.title }}"
          ./label.sh
"""

SAFE_ENV = """name: triage
on:
  issues:
    types: [opened]
permissions:
  issues: write
jobs:
  label:
    runs-on: ubuntu-latest
    if: contains(github.event.issue.title, 'bug')
    steps:
      - uses: actions/github-script@0123456789abcdef0123456789abcdef01234567
        with:
          script: console.log(context.payload.issue.number)
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: |
          echo "New issue: $TITLE in ${{ github.repository }} #${{ github.event.issue.number }}"
"""


def test_parser_helpers():
    assert triggers(INJECT) == {"issues"}
    assert triggers("on: [push, pull_request]\njobs: {}\n") == {"push", "pull_request"}
    # permissions keys are not triggers (found dogfooding: `issues: write` made a pull_request workflow look privileged)
    assert triggers("on:\n  pull_request:\n    types: [closed]\npermissions:\n  issues: write\njobs: {}\n") == {"pull_request"}
    lines = [t for _, t in run_lines(INJECT)]
    assert any("issue.title" in t for t in lines) and not any("runs-on" in t for t in lines)


def test_script_injection_privileged_is_high(tmp_path):
    rep, r = _rules(tmp_path, {".github/workflows/triage.yml": INJECT})
    f = r["A9.script_injection"]
    assert f.severity == "high" and f.proof == "proven" and f.location.line == 12
    assert _sub(rep)["grade"] in ("C", "D", "F")


def test_script_injection_on_pull_request_is_medium(tmp_path):
    wf = "on: pull_request\npermissions: {contents: read}\njobs:\n  b:\n    runs-on: ubuntu-latest\n" \
         "    steps:\n      - run: echo ${{ github.head_ref }}\n"
    _, r = _rules(tmp_path, {".github/workflows/ci.yml": wf})
    assert r["A9.script_injection"].severity == "medium"


def test_no_injection_when_value_goes_through_env_or_if(tmp_path):
    _, r = _rules(tmp_path, {".github/workflows/triage.yml": SAFE_ENV})
    assert "A9.script_injection" not in r


def test_write_all_and_secret_echo(tmp_path):
    wf = """on: push
permissions: write-all
jobs:
  d:
    runs-on: ubuntu-latest
    steps:
      - run: echo "token is ${{ secrets.API_TOKEN }}"
"""
    _, r = _rules(tmp_path, {".github/workflows/d.yml": wf})
    assert r["A9.write_all_token"].severity == "medium"
    assert r["A9.secret_echo"].location.line == 7


def test_secret_piped_to_stdin_or_masked_is_not_echo(tmp_path):
    wf = """on: push
permissions:
  contents: read
jobs:
  d:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "::add-mask::${{ secrets.API_TOKEN }}"
          echo "${{ secrets.REGISTRY_PASSWORD }}" | docker login ghcr.io -u bot --password-stdin
"""
    _, r = _rules(tmp_path, {".github/workflows/d.yml": wf})
    assert "A9.secret_echo" not in r and "A9.write_all_token" not in r


def test_long_lived_cloud_key_vs_oidc(tmp_path):
    key = """on: push
permissions: {contents: read}
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/auth@0123456789abcdef0123456789abcdef01234567
        with:
          credentials_json: ${{ secrets.GCP_SA_KEY }}
"""
    oidc = key.replace("permissions: {contents: read}", "permissions: {contents: read, id-token: write}").replace(
        "credentials_json: ${{ secrets.GCP_SA_KEY }}",
        "workload_identity_provider: projects/1/locations/global/workloadIdentityPools/gh/providers/gh")
    _, r = _rules(tmp_path, {".github/workflows/deploy.yml": key}, "a")
    assert "GCP_SA_KEY" in r["S3.ci_long_lived_cloud_key"].evidence
    _, r = _rules(tmp_path, {".github/workflows/deploy.yml": oidc}, "b")
    assert "S3.ci_long_lived_cloud_key" not in r


def test_remote_script_in_ci_and_dockerfile_vs_verified_download(tmp_path):
    wf = "on: push\npermissions: {contents: read}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n" \
         "      - run: curl -fsSL https://get.example.dev/install.sh | sudo bash\n"
    _, r = _rules(tmp_path, {".github/workflows/b.yml": wf,
                             "Dockerfile": "FROM debian\nRUN wget -qO- https://x.example/i.sh | sh\n"}, "a")
    assert {f.location.file for f in assess(str(tmp_path / "a")).findings if f.rule == "S5.ci_remote_script"} \
        == {".github/workflows/b.yml", "Dockerfile"}
    safe = wf.replace("curl -fsSL https://get.example.dev/install.sh | sudo bash",
                      "curl -fsSLo i.sh https://get.example.dev/install.sh && echo \"abc  i.sh\" | sha256sum -c && bash i.sh")
    _, r = _rules(tmp_path, {".github/workflows/b.yml": safe}, "b")
    assert "S5.ci_remote_script" not in r


def test_workflow_run_artifacts_and_self_hosted(tmp_path):
    wr = """on:
  workflow_run:
    workflows: [ci]
    types: [completed]
permissions: {contents: read}
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@0123456789abcdef0123456789abcdef01234567
"""
    sh = "on: [pull_request]\npermissions: {contents: read}\njobs:\n  t:\n    runs-on: [self-hosted, linux]\n" \
         "    steps:\n      - run: make test\n"
    _, r = _rules(tmp_path, {".github/workflows/wr.yml": wr, ".github/workflows/t.yml": sh}, "a")
    assert r["A9.workflow_run_artifacts"].severity == "medium"  # likely → capped
    assert r["A9.workflow_run_artifacts"].proposed_severity == "high"
    assert r["A9.self_hosted_pr"].proposed_severity == "high"
    trusted = sh.replace("on: [pull_request]", "on:\n  push:\n    branches: [main]")
    _, r = _rules(tmp_path, {".github/workflows/t.yml": trusted}, "b")
    assert "A9.self_hosted_pr" not in r


def test_release_provenance(tmp_path):
    rel = """on:
  release:
    types: [published]
permissions: {contents: read, id-token: write}
jobs:
  pub:
    runs-on: ubuntu-latest
    steps:
      - run: npm publish
"""
    _, r = _rules(tmp_path, {".github/workflows/rel.yml": rel}, "a")
    assert r["A9.release_no_provenance"].severity == "low"
    _, r = _rules(tmp_path, {".github/workflows/rel.yml": rel.replace("npm publish", "npm publish --provenance")}, "b")
    assert "A9.release_no_provenance" not in r


def test_dependency_updates(tmp_path):
    rep = assess(str(_git_repo(tmp_path / "a", {"package.json": "{}"})))
    assert any(f.rule == "S5.no_dependency_updates" for f in rep.findings)
    _, r = _rules(tmp_path, {"package.json": "{}"}, "b")  # _rules adds dependabot.yml
    assert "S5.no_dependency_updates" not in r


def test_mobile_signing_material(tmp_path):
    pw = "Hunter" + "2pass" + "word9"
    files = {"android/key.properties": f"storePassword={pw}\nkeyAlias=upload\nstoreFile=upload.jks\n",
             "android/app/upload.jks": "binary-ish\n"}
    rep, _ = _rules(tmp_path, files, "a")
    found = [f for f in rep.findings if f.rule == "S3.mobile_signing_key"]
    assert {f.location.file for f in found} == set(files)
    assert pw not in str(rep.to_json()) and pw[:6] not in str(rep.to_json())  # no part of the password stored
    assert any(f.severity == "high" for f in found)
    _, r = _rules(tmp_path, {"android/key.properties": "storePassword=${STORE_PASSWORD}\n",
                             "test/fixtures/fake.p12": "x\n"}, "b")
    assert "S3.mobile_signing_key" not in r


def test_pipeline_subscore_not_applicable_without_ci(tmp_path):
    rep, _ = _rules(tmp_path, {"app.py": "print(1)\n"})
    s = _sub(rep)
    assert s["applicable"] is False and s["score"] is None
