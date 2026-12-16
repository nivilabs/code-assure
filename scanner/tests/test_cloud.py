"""Cloud posture from owner exports (code_assure/cloud.py): every rule has a true positive and the
false positive it must not produce (CLAUDE.md rule 7). All accounts, projects and names are fictional."""

import datetime as dt
import json

import pytest

from code_assure import cloud
from code_assure.cli import main
from code_assure.engine import assess
from code_assure.hosting import posture_findings
from code_assure.mcp_server import ToolError, assess_posture
from code_assure.verifier import verify

from test_engine import _git_repo

NOW = dt.datetime(2026, 12, 1)


def _run(data, source="export.json"):
    return verify(cloud.findings(source, data, now=NOW))


def _rules(fs):
    return sorted(f.rule for f in fs)


# ---------------------------------------------------------------- GCP

def test_gcp_project_policy_public_admin_and_audit():
    policy = {"version": 1, "etag": "x", "bindings": [
        {"role": "roles/editor", "members": ["serviceAccount:ci@example-proj.iam.gserviceaccount.com",
                                             "user:owner@example.com"]},
        {"role": "roles/viewer", "members": ["allAuthenticatedUsers"]},
        {"role": "roles/run.invoker", "members": ["allUsers"]},  # a public API: fine
    ]}
    fs = _run(policy, "project-iam.json")
    assert _rules(fs) == ["A7.cloud_audit_logging", "A9.cloud_admin_identity", "S1.cloud_public_access"]
    admin = next(f for f in fs if f.rule == "A9.cloud_admin_identity")
    assert "ci@example-proj" in admin.evidence and admin.proof == "proven" and admin.severity == "medium"
    pub = next(f for f in fs if f.rule == "S1.cloud_public_access")
    assert pub.severity == "medium" and pub.proposed_severity == "high"  # capped: data exposure isn't proven
    assert pub.location.file == "project-iam.json" and pub.location.endpoint.startswith("gcp:")


def test_gcp_project_policy_narrow_is_clean():
    policy = {"bindings": [
        {"role": "roles/owner", "members": ["user:owner@example.com"]},  # people with owner: not flagged
        {"role": "roles/run.developer", "members": ["serviceAccount:ci@example-proj.iam.gserviceaccount.com"]},
        {"role": "roles/run.invoker", "members": ["allUsers"]},
    ], "auditConfigs": [{"service": "allServices", "auditLogConfigs": [{"logType": "DATA_WRITE"}]}]}
    assert _run(policy) == []


def test_gcp_bucket_policy_public_vs_private():
    public = {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]},
                           {"role": "roles/storage.legacyBucketOwner", "members": ["projectOwner:example-proj"]}]}
    [f] = _run(public)
    assert f.rule == "S1.cloud_public_access" and "bucket" in f.title
    private = {"bindings": [{"role": "roles/storage.objectViewer", "members": ["projectViewer:example-proj"]}]}
    assert _run(private) == []  # and no audit-log finding: that belongs to the project policy


def test_gcp_firewall_open_ssh_but_not_https():
    rules = [
        {"name": "allow-ssh", "network": "global/networks/default", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
         "allowed": [{"IPProtocol": "tcp", "ports": ["22", "80"]}]},
        {"name": "allow-web", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
         "allowed": [{"IPProtocol": "tcp", "ports": ["80", "443"]}]},
        {"name": "allow-db-office", "direction": "INGRESS", "sourceRanges": ["198.51.100.0/24"],
         "allowed": [{"IPProtocol": "tcp", "ports": ["5432"]}]},
        {"name": "old-open", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"], "disabled": True,
         "allowed": [{"IPProtocol": "all"}]},
        {"name": "egress-all", "direction": "EGRESS", "destinationRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "all"}]},
    ]
    [f] = _run(rules)
    assert f.rule == "S4.cloud_open_port" and "SSH (22)" in f.title and "allow-ssh" in f.evidence
    assert f.proof == "proven" and f.severity == "medium"


def test_gcp_keys_long_lived_vs_system_and_short():
    keys = [
        {"name": "projects/p/serviceAccounts/ci@p.iam.gserviceaccount.com/keys/k1", "keyType": "USER_MANAGED",
         "validAfterTime": "2025-01-01T00:00:00Z", "validBeforeTime": "9999-12-31T23:59:59Z"},
        {"name": "projects/p/serviceAccounts/app@p.iam.gserviceaccount.com/keys/k2", "keyType": "SYSTEM_MANAGED",
         "validAfterTime": "2026-11-01T00:00:00Z", "validBeforeTime": "2026-11-17T00:00:00Z"},
        {"name": "projects/p/serviceAccounts/job@p.iam.gserviceaccount.com/keys/k3", "keyType": "USER_MANAGED",
         "validAfterTime": "2026-11-01T00:00:00Z", "validBeforeTime": "2026-12-01T00:00:00Z"},  # expires in 30 days
    ]
    [f] = _run(keys)
    assert f.rule == "G3.cloud_long_lived_key" and "ci@p.iam" in f.title and "2025-01-01" in f.evidence
    assert f.root_cause == "G3" and "k1" not in f.evidence


# ---------------------------------------------------------------- AWS

def _authz(role_policies=None, trust=None, user_attached=None, path="/"):
    return {
        "RoleDetailList": [{"RoleName": "deploy", "Path": path, "Arn": "arn:aws:iam::111122223333:role/deploy",
                            "AssumeRolePolicyDocument": trust or {"Statement": []},
                            "RolePolicyList": role_policies or [], "AttachedManagedPolicies": []}],
        "UserDetailList": [{"UserName": "alice", "AttachedManagedPolicies": user_attached or [], "UserPolicyList": []}],
        "GroupDetailList": [], "Policies": [],
    }


def test_aws_admin_identity_inline_and_managed():
    inline = [{"PolicyName": "everything", "PolicyDocument": {"Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]
    admin = [{"PolicyName": "AdministratorAccess", "PolicyArn": cloud.AWS_ADMIN_POLICY}]
    fs = _run(_authz(inline, user_attached=admin))
    assert _rules(fs) == ["A9.cloud_admin_identity", "A9.cloud_admin_identity"]
    assert {f.title for f in fs} == {"IAM role deploy is an account administrator", "IAM user alice is an account administrator"}


def test_aws_scoped_policies_are_clean():
    scoped = [{"PolicyName": "s3-deploy", "PolicyDocument": {"Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:*"], "Resource": "arn:aws:s3:::example-site/*"},
        {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::example-site"},  # wildcard action, one resource
        {"Effect": "Deny", "Action": "*", "Resource": "*"}]}}]
    assert _run(_authz(scoped)) == []
    # AWS service-linked roles are AWS's to manage, even with broad policies
    broad = [{"PolicyName": "x", "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]
    assert _run(_authz(broad, path="/aws-service-role/x.amazonaws.com/")) == []


def test_aws_url_encoded_policy_document():
    doc = "%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22%2A%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D"
    fs = _run(_authz([{"PolicyName": "enc", "PolicyDocument": doc}]))
    assert _rules(fs) == ["A9.cloud_admin_identity"]


def test_aws_trust_anyone_and_github_oidc():
    anyone = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}
    [f] = _run(_authz(trust=anyone))
    assert f.rule == "A9.cloud_trust_anyone" and f.severity == "high" and f.proof == "proven"
    oidc = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
    loose = {"Statement": [{"Effect": "Allow", "Principal": {"Federated": oidc}, "Action": "sts:AssumeRoleWithWebIdentity",
                            "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}}]}
    [f] = _run(_authz(trust=loose))
    assert f.rule == "A9.cloud_oidc_any_repo" and f.severity == "high"
    star = {"Statement": [{**loose["Statement"][0], "Condition": {
        "StringLike": {"token.actions.githubusercontent.com:sub": "repo:*"}}}]}
    assert _rules(_run(_authz(trust=star))) == ["A9.cloud_oidc_any_repo"]


def test_aws_trust_scoped_is_clean():
    oidc = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
    pinned = {"Statement": [
        {"Effect": "Allow", "Principal": {"Federated": oidc}, "Action": "sts:AssumeRoleWithWebIdentity",
         "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                                        "token.actions.githubusercontent.com:sub": "repo:example-org/app:environment:prod"}}},
        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole",
         "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}}},  # anyone in our org: conditioned
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    assert _run(_authz(trust=pinned)) == []


def test_aws_bucket_policy_public_vs_cloudfront():
    public = {"Policy": json.dumps({"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example-data/*"}]})}
    [f] = _run(public, "example-data-policy.json")
    assert f.rule == "S1.cloud_public_access" and "example-data-policy" in f.title and f.proposed_severity == "high"
    cf = {"Policy": json.dumps({"Statement": [
        {"Effect": "Allow", "Principal": {"Service": "cloudfront.amazonaws.com"}, "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::example-data/*",
         "Condition": {"StringEquals": {"AWS:SourceArn": "arn:aws:cloudfront::111122223333:distribution/EXAMPLE"}}}]})}
    assert _run(cf) == []


def test_aws_standalone_identity_policy():
    admin = {"PolicyVersion": {"Document": {"Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]},
                               "IsDefaultVersion": True}}
    assert _rules(_run(admin, "ci-policy.json")) == ["A9.cloud_admin_identity"]
    assert _run({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}) == []


def test_aws_security_groups():
    sgs = {"SecurityGroups": [
        {"GroupName": "db", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
        {"GroupName": "everything", "IpPermissions": [
            {"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]},
        {"GroupName": "web", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.7/32"}]},
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "UserIdGroupPairs": [{"GroupId": "sg-app"}]}]},
    ]}
    fs = _run(sgs)
    assert sorted(f.title for f in fs) == ["PostgreSQL (5432) open to the whole internet (db)",
                                           "all ports open to the whole internet (everything)"]


def test_aws_access_keys_old_vs_recent_and_inactive():
    kid = "AK" + "IA" + "EXAMPLE" + "0" * 9  # built at runtime; never echoed
    keys = {"AccessKeyMetadata": [
        {"UserName": "ci-bot", "AccessKeyId": kid, "Status": "Active", "CreateDate": "2025-03-01T10:00:00+00:00"},
        {"UserName": "bob", "AccessKeyId": kid, "Status": "Active", "CreateDate": "2026-11-20T10:00:00Z"},
        {"UserName": "carol", "AccessKeyId": kid, "Status": "Inactive", "CreateDate": "2024-01-01T00:00:00Z"},
    ]}
    [f] = _run(keys)
    assert f.rule == "G3.cloud_long_lived_key" and "ci-bot" in f.title
    assert kid not in json.dumps(f.to_json())


def test_aws_cloudtrail_and_public_access_block():
    assert _rules(_run({"trailList": []})) == ["A7.cloud_audit_logging"]
    assert _rules(_run({"trailList": [{"Name": "t", "IsMultiRegionTrail": False}]})) == ["A7.cloud_audit_logging"]
    assert _run({"trailList": [{"Name": "t", "IsMultiRegionTrail": True}]}) == []
    pab = {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                              "BlockPublicPolicy": False, "RestrictPublicBuckets": True}}
    [f] = _run(pab)
    assert f.rule == "S4.cloud_storage_public_allowed" and "BlockPublicPolicy" in f.evidence
    pab["PublicAccessBlockConfiguration"]["BlockPublicPolicy"] = True
    assert _run(pab) == []


# ---------------------------------------------------------------- Azure

def test_azure_role_assignments():
    roles = [
        {"principalName": "gh-deploy", "principalType": "ServicePrincipal", "roleDefinitionName": "Contributor",
         "scope": "/subscriptions/00000000-0000-0000-0000-000000000000"},
        {"principalName": "owner@example.com", "principalType": "User", "roleDefinitionName": "Owner",
         "scope": "/subscriptions/00000000-0000-0000-0000-000000000000"},
        {"principalName": "web-deploy", "principalType": "ServicePrincipal", "roleDefinitionName": "Contributor",
         "scope": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/web"},
        {"principalName": "reader-bot", "principalType": "ServicePrincipal", "roleDefinitionName": "Reader",
         "scope": "/subscriptions/00000000-0000-0000-0000-000000000000"},
    ]
    [f] = _run(roles)
    assert f.rule == "A9.cloud_admin_identity" and "gh-deploy" in f.title and "subscription" in f.title


def test_azure_nsg_open_rdp_not_web():
    nsgs = [{"name": "vm-nsg", "securityRules": [
        {"name": "rdp", "access": "Allow", "direction": "Inbound", "protocol": "Tcp",
         "sourceAddressPrefix": "Internet", "destinationPortRange": "3389"},
        {"name": "web", "access": "Allow", "direction": "Inbound", "protocol": "Tcp",
         "sourceAddressPrefix": "*", "destinationPortRanges": ["80", "443"]},
        {"name": "ssh-office", "access": "Allow", "direction": "Inbound", "protocol": "Tcp",
         "sourceAddressPrefix": "198.51.100.0/24", "destinationPortRange": "22"},
        {"name": "deny-all", "access": "Deny", "direction": "Inbound", "protocol": "*",
         "sourceAddressPrefix": "*", "destinationPortRange": "*"},
    ]}]
    [f] = _run(nsgs)
    assert f.rule == "S4.cloud_open_port" and "RDP (3389)" in f.title


def test_azure_storage_accounts():
    accts = [
        {"name": "examplepublic", "allowBlobPublicAccess": True, "enableHttpsTrafficOnly": False,
         "minimumTlsVersion": "TLS1_0"},
        {"name": "examplesafe", "allowBlobPublicAccess": False, "enableHttpsTrafficOnly": True,
         "minimumTlsVersion": "TLS1_2"},
    ]
    fs = _run(accts)
    assert _rules(fs) == ["S4.cloud_storage_public_allowed", "S4.cloud_storage_weak_transport"]
    assert all("examplepublic" in f.title for f in fs)


def test_azure_client_secret_lifetime():
    creds = [{"keyId": "k1", "displayName": "ci", "startDateTime": "2025-06-01T00:00:00Z", "endDateTime": "2027-06-01T00:00:00Z"},
             {"keyId": "k2", "displayName": "short", "startDateTime": "2026-06-01T00:00:00Z", "endDateTime": "2027-03-01T00:00:00Z"},
             {"keyId": "k3", "displayName": "expired", "startDateTime": "2020-01-01T00:00:00Z", "endDateTime": "2022-01-01T00:00:00Z"}]
    [f] = _run(creds, "example-app-creds.json")
    assert f.rule == "G3.cloud_long_lived_key" and "ci (730 days)" in f.evidence and "short" not in f.evidence


# ---------------------------------------------------------------- dispatch, engine, MCP

def test_unknown_json_and_cloudflare_are_not_cloud():
    assert cloud.detect({"something": 1}) is None and cloud.detect([]) is None and cloud.detect([1, 2]) is None
    assert cloud.parse("Token Summary\nName\nx") is None
    cf = {"result": [{"name": "ci", "status": "active", "policies": [], "expires_on": "2027-01-01T00:00:00Z",
                      "condition": {"request_ip": {"in": ["192.0.2.1/32"]}}}]}
    assert cloud.detect(cf) is None and posture_findings("cf.json", json.dumps(cf)) == []


def test_scan_with_cloud_exports_adds_cloud_score(tmp_path):
    repo = _git_repo(tmp_path / "r", {"README.md": "x\n"})
    sg = tmp_path / "sgs.json"
    sg.write_text(json.dumps({"SecurityGroups": [{"GroupName": "db", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}), encoding="utf-8")
    iam = tmp_path / "project-iam.json"
    iam.write_text(json.dumps({"bindings": [{"role": "roles/viewer", "members": ["user:a@example.com"]}]}), encoding="utf-8")
    out = tmp_path / "r.json"
    assert main(["scan", str(repo), "--posture", str(sg), "--posture", str(iam), "-o", str(out)]) == 0
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert rep["coverage"]["posture_sources"] == ["sgs.json", "project-iam.json"]
    [score] = [s for s in rep["subscores"] if s["id"] == "cloud"]
    assert score["applicable"] and "GCP, AWS" in score["explanation"] and len(score["finding_ids"]) == 2
    assert any("aws_sg" in n for n in rep["coverage"]["not_covered"])
    port = next(f for f in rep["findings"] if f["rule"] == "S4.cloud_open_port")
    assert port["location"]["file"] == "sgs.json" and port["category"] == "resilience"
    audit = next(f for f in rep["findings"] if f["rule"] == "A7.cloud_audit_logging")
    assert audit["root_cause"] == "A7" and any(rc["id"] == "A7" and rc["title"] == "No security observability"
                                               for rc in rep["root_causes"])


def test_no_cloud_score_without_cloud_exports(tmp_path):
    rep = assess(str(_git_repo(tmp_path / "r", {"README.md": "x\n"})))
    assert all(s["id"] != "cloud" for s in rep.to_json()["subscores"])


def test_mcp_assess_posture_cloud():
    sg = json.dumps({"SecurityGroups": [{"GroupName": "db", "IpPermissions": [
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]})
    res = assess_posture("aws", export_text=sg)
    assert [f["title"] for f in res["findings"]] == ["all ports open to the whole internet (db)"]
    with pytest.raises(ToolError):
        assess_posture("gcp", export_text=sg)  # wrong provider for this export
    with pytest.raises(ToolError):
        assess_posture("cloudflare", export_text=sg)
    with pytest.raises(ToolError):
        assess_posture("oracle", export_text=sg)
