"""Hosting & cloud posture (code_assure/hosting.py): each rule has a true positive
and the false positive it must not produce (CLAUDE.md rule 8)."""

import json
from pathlib import Path

from code_assure.cli import main
from code_assure.engine import assess
from code_assure.hosting import parse_cloudflare, posture_findings

from test_engine import _git_repo, _ids

# Fictional token summary, in the shape the Cloudflare dashboard shows after creating a token.
SUMMARY_BROAD = """Token Summary
Name
example-deploy
Expiration
No expiration
Permission policies
example.com
 in Example Account
Workers Routes: Edit
DNS: Read
Zone: Edit
Entire Example Account account
Workers KV Storage: Edit
Workers Scripts: Edit
Account Settings: Read
Workers Tail: Read
Cloudflare Pages: Edit
Workers Builds Configuration: Edit
Containers: Edit
User
User Details: Read
Memberships: Read
IP Address Filtering
All IP addresses allowed
"""

SUMMARY_MINIMAL = """Token Summary
Name
example-deploy-min
Expiration
2027-12-31
Permission policies
example.com
 in Example Account
Workers Routes: Edit
Zone: Read
DNS: Edit
Entire Example Account account
Workers Scripts: Edit
Account Settings: Read
IP Address Filtering
192.0.2.0/24
"""


def _rules(fs):
    return {f.rule for f in fs}


def test_cloudflare_summary_broad_token():
    [tok] = parse_cloudflare(SUMMARY_BROAD)
    assert tok.name == "example-deploy" and tok.expires is None and not tok.ip_filter
    assert ("zone", "example.com", "Zone", "Edit") in tok.grants
    fs = posture_findings("cf-token.txt", SUMMARY_BROAD)
    assert _rules(fs) == {"A9.cf_token_zone_admin", "A9.cf_token_unused_scopes", "G3.cf_token_no_expiry",
                          "A9.cf_token_no_ip_filter"}
    unused = next(f for f in fs if f.rule == "A9.cf_token_unused_scopes")
    assert "Containers" in unused.evidence and "Workers Scripts" not in unused.evidence
    assert "Cloudflare Pages" not in unused.evidence and unused.proof == "likely"


def test_cloudflare_minimal_token_is_clean():
    assert posture_findings("cf-token.txt", SUMMARY_MINIMAL) == []


def test_cloudflare_api_json_escalation_and_all_zones():
    api = {"result": [
        {"name": "ci", "status": "active", "policies": [
            {"effect": "allow", "resources": {"com.cloudflare.api.account.abc": {"com.cloudflare.api.account.zone.*": "*"}},
             "permission_groups": [{"name": "Workers Routes Write"}, {"name": "Zone Settings Write"}]},
            {"effect": "allow", "resources": {"com.cloudflare.api.account.abc": "*"},
             "permission_groups": [{"name": "API Tokens Write"}, {"name": "Workers Scripts Write"}]}],
         "expires_on": "2027-06-01T00:00:00Z", "condition": {"request_ip": {"in": ["192.0.2.1/32"]}}},
        {"name": "old", "status": "disabled", "policies": [
            {"effect": "allow", "resources": {"com.cloudflare.api.account.abc": "*"}, "permission_groups": [{"name": "API Tokens Write"}]}]},
    ]}
    fs = posture_findings("tokens.json", json.dumps(api))
    assert _rules(fs) == {"A9.cf_token_escalation", "A9.cf_token_zone_admin", "A9.cf_token_all_zones"}
    assert all("old" not in f.title for f in fs)  # disabled tokens are ignored
    esc = next(f for f in fs if f.rule == "A9.cf_token_escalation")
    assert esc.severity == "high" and esc.proof == "proven"


def test_scan_with_posture_flag(tmp_path):
    repo = _git_repo(tmp_path / "r", {"README.md": "x\n"})
    tok = tmp_path / "cf-token.txt"
    tok.write_text(SUMMARY_BROAD, encoding="utf-8")
    out = tmp_path / "r.json"
    assert main(["scan", str(repo), "--posture", str(tok), "-o", str(out)]) == 0
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert rep["coverage"]["posture_sources"] == ["cf-token.txt"]
    assert any(f["rule"] == "A9.cf_token_zone_admin" for f in rep["findings"])


def test_wrangler_workers_dev(tmp_path):
    routes = 'name = "x"\nroutes = [ { pattern = "x.example.com", custom_domain = true } ]\n'
    rep = assess(str(_git_repo(tmp_path / "a", {"wrangler.toml": routes + "workers_dev = true\n"})))
    [f] = _ids(rep, "A9.workers_dev_enabled")
    assert f.proof == "proven"
    rep = assess(str(_git_repo(tmp_path / "b", {"wrangler.toml": routes})))
    assert _ids(rep, "A9.workers_dev_enabled")[0].proof == "hypothesis"
    # FP guards: explicitly disabled, or no custom route at all.
    rep = assess(str(_git_repo(tmp_path / "c", {"wrangler.toml": routes + "workers_dev = false\n"})))
    assert not _ids(rep, "A9.workers_dev_enabled")
    rep = assess(str(_git_repo(tmp_path / "d", {"wrangler.toml": 'name = "x"\n# routes are set later\n'})))
    assert not _ids(rep, "A9.workers_dev_enabled")


def test_security_headers(tmp_path):
    rep = assess(str(_git_repo(tmp_path / "a", {"web/_headers": "/\n  Cache-Control: no-cache\n"})))
    [f] = _ids(rep, "S4.security_headers_missing")
    assert f.severity == "low" and "frame protection" in f.evidence
    full = ("/*\n  X-Frame-Options: DENY\n  X-Content-Type-Options: nosniff\n"
            "  Content-Security-Policy: default-src 'self'\n  Strict-Transport-Security: max-age=31536000\n")
    assert not _ids(assess(str(_git_repo(tmp_path / "b", {"web/_headers": full}))), "S4.security_headers_missing")
    # firebase.json without hosting is a Flutter/FlutterFire config, not a host.
    fb = '{"flutter": {"platforms": {}}}'
    assert not _ids(assess(str(_git_repo(tmp_path / "c", {"firebase.json": fb}))), "S4.security_headers_missing")


def test_terraform_iam(tmp_path):
    tf = '''
resource "google_project_iam_member" "ci_owner" {
  project = var.project
  role    = "roles/editor"
  member  = "serviceAccount:ci@p.iam.gserviceaccount.com"
}
resource "google_project_iam_member" "runtime_logs" {
  project = var.project
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:rt@p.iam.gserviceaccount.com"
}
resource "google_cloud_run_v2_service_iam_member" "public" {
  name   = google_cloud_run_v2_service.api.name
  role   = "roles/run.invoker"
  member = "allUsers"
}
resource "google_storage_bucket_iam_member" "uploads_public" {
  bucket = google_storage_bucket.uploads.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}
resource "google_service_account_key" "ci" {
  service_account_id = google_service_account.ci.name
}
resource "cloudflare_api_token" "deploy" {
  name = "deploy"
  policy {
    permission_groups = [data.cloudflare_api_token_permission_groups.all.zone["Zone Write"]]
  }
}
'''
    rep = assess(str(_git_repo(tmp_path, {"infra/main.tf": tf})))
    admin = _ids(rep, "A9.gcp_project_admin_role")
    assert [f.title for f in admin] == ["Project-wide roles/editor granted to `ci_owner`"]  # logWriter is fine
    pub = _ids(rep, "S1.gcp_public_iam")
    assert len(pub) == 1 and "uploads_public" in pub[0].title  # run.invoker for allUsers is a public API, not a leak
    assert pub[0].severity == "medium" and pub[0].proposed_severity == "high"  # proof gate
    assert _ids(rep, "G3.gcp_sa_key") and _ids(rep, "A9.cf_token_broad_tf") and _ids(rep, "G3.cf_token_no_expiry_tf")
