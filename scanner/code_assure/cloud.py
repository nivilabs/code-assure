"""Cloud posture from owner-made exports: GCP, AWS, Azure (taxonomy S1 / S4 / A7 / A9 / G3).

The owner runs read-only CLI commands (docs/CLOUD_POSTURE.md lists them) and passes the JSON files with
``--posture``. Each file is recognised from its shape, so no provider flag is needed. We never call a cloud
API and never receive a credential: these exports hold role names, policy documents, firewall rules and
key *metadata* (ids and dates), never key material.

What an export says is a fact about configuration, so over-privilege, open ports and missing logs are
PROVEN at Medium or below: they shape the grade without claiming a breach. Whether a public bucket holds
private data is unknown from its policy, so that is LIKELY High, capped by the verifier until proven. The
only proven Highs are trust policies that let anyone (or any GitHub repository) assume a role: the export
itself shows that an outsider can get in.

Exports are data: parsed as JSON, never executed, and no instruction inside them is followed.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from urllib.parse import unquote

from .model import LIKELY, PROVEN, Finding, Location

CLOUD_RULES = (
    "S1.cloud_public_access", "A9.cloud_admin_identity", "A9.cloud_trust_anyone", "A9.cloud_oidc_any_repo",
    "S4.cloud_open_port", "S4.cloud_storage_public_allowed", "S4.cloud_storage_weak_transport",
    "G3.cloud_long_lived_key", "A7.cloud_audit_logging",
)

# Roles that let the holder change or impersonate anything in a GCP project.
GCP_ADMIN_ROLES = ("roles/owner", "roles/editor", "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser",
                   "roles/resourcemanager.projectIamAdmin", "roles/iam.securityAdmin", "roles/iam.serviceAccountKeyAdmin")
GCP_PUBLIC = ("allUsers", "allAuthenticatedUsers")
GCP_PUBLIC_OK = re.compile(r"roles/(run|cloudfunctions)\.invoker")  # a public API or site is normal
GCP_MACHINE = ("serviceAccount:", "principal://", "principalSet://")
AZURE_ADMIN_ROLES = {"Owner", "Contributor", "User Access Administrator", "Role Based Access Control Administrator"}
AWS_ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
GITHUB_OIDC = "token.actions.githubusercontent.com"

OPEN_SOURCES = {"0.0.0.0/0", "::/0", "*", "internet", "any"}
SENSITIVE_PORTS = {22: "SSH", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 2375: "Docker API", 3306: "MySQL",
                   3389: "RDP", 5432: "PostgreSQL", 5601: "Kibana", 5900: "VNC", 5984: "CouchDB", 6379: "Redis",
                   9042: "Cassandra", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}
KEY_MAX_DAYS = 90  # rotation window for access keys
SECRET_MAX_DAYS = 365  # longest acceptable lifetime for a client secret


# ---------------------------------------------------------------- recognising an export

def detect(data) -> str | None:
    """The kind of export, e.g. ``gcp_iam`` or ``aws_sg``; None if this isn't a cloud export we read."""
    if isinstance(data, dict):
        if isinstance(data.get("bindings"), list):
            return "gcp_iam"
        if any(k in data for k in ("RoleDetailList", "UserDetailList", "GroupDetailList")):
            return "aws_authz"
        if isinstance(data.get("SecurityGroups"), list):
            return "aws_sg"
        if isinstance(data.get("AccessKeyMetadata"), list):
            return "aws_keys"
        if isinstance(data.get("trailList"), list):
            return "aws_trails"
        if isinstance(data.get("PublicAccessBlockConfiguration"), dict):
            return "aws_pab"
        if isinstance(data.get("Policy"), str) or "Statement" in data or isinstance(data.get("PolicyVersion"), dict):
            return "aws_policy"
        return None
    if not isinstance(data, list) or not data or not all(isinstance(x, dict) for x in data):
        return None
    first = data[0]
    if "keyType" in first:
        return "gcp_keys"
    if "direction" in first and ("allowed" in first or "denied" in first or "sourceRanges" in first):
        return "gcp_firewall"
    if "roleDefinitionName" in first and "scope" in first:
        return "azure_roles"
    if "securityRules" in first or "defaultSecurityRules" in first:
        return "azure_nsg"
    if "allowBlobPublicAccess" in first or "primaryEndpoints" in first:
        return "azure_storage"
    if "keyId" in first and "endDateTime" in first:
        return "azure_creds"
    return None


def parse(text: str):
    """JSON from the export, or None when the text isn't JSON (e.g. a Cloudflare dashboard summary)."""
    s = text.strip()
    if not s.startswith(("{", "[")):
        return None
    try:
        return json.loads(s)
    except ValueError:
        return None


def findings(source: str, data, now: dt.datetime | None = None) -> list[Finding]:
    kind = detect(data)
    if not kind:
        return []
    now = now or dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    return _READERS[kind](_Ctx(source, kind.split("_")[0]), data, now)


# ---------------------------------------------------------------- shared helpers

class _Ctx:
    def __init__(self, source: str, provider: str):
        self.source, self.provider = source, provider

    def f(self, rule: str, resource: str, title: str, sev: str, proof: str, evidence: str, impact: str, fix: str,
          prompt: str, cwe: str, owasp: str = "A01:2021", days: float = 0.25, rc: str | None = None) -> Finding:
        cls = rule.split(".", 1)[0]
        return Finding(rule=rule, cls=cls, title=title, severity=sev, proof=proof,
                       location=Location(self.source, endpoint=f"{self.provider}: {resource}"), evidence=evidence,
                       impact=impact, fix=fix, agent_prompt=prompt,
                       regression_test="Re-run the export command and `code-assure scan --posture`: the finding is gone.",
                       cwe=cwe, owasp=owasp, effort_days=days, root_cause=rc,
                       fingerprint_basis=f"{self.provider}:{resource}")


def _when(s) -> dt.datetime | None:
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})", str(s or ""))
    return dt.datetime(*map(int, m.groups())) if m else None


def _as_list(v) -> list:
    return v if isinstance(v, list) else [] if v is None else [v]


def _doc(d) -> dict:
    """AWS policy documents come as objects, JSON strings, or URL-encoded JSON strings."""
    if isinstance(d, dict):
        return d
    if isinstance(d, str):
        for s in (d, unquote(d)):
            try:
                v = json.loads(s)
                return v if isinstance(v, dict) else {}
            except ValueError:
                continue
    return {}


def _statements(doc) -> list[dict]:
    return [s for s in _as_list(_doc(doc).get("Statement")) if isinstance(s, dict)]


def _is_admin_statement(s: dict) -> bool:
    if s.get("Effect") != "Allow" or "NotAction" in s:
        return False
    actions = {str(a).lower() for a in _as_list(s.get("Action"))}
    return bool(actions & {"*", "*:*", "iam:*"}) and "*" in {str(r) for r in _as_list(s.get("Resource"))}


def _anyone(principal) -> bool:
    if principal == "*":
        return True
    return isinstance(principal, dict) and "*" in {str(p) for p in _as_list(principal.get("AWS"))}


def _port_ranges(spec) -> list[tuple[int, int]]:
    out = []
    for p in _as_list(spec):
        p = str(p).strip()
        if p in ("*", "", "0-65535", "1-65535"):
            out.append((0, 65535))
        elif re.fullmatch(r"\d+-\d+", p):
            lo, hi = p.split("-")
            out.append((int(lo), int(hi)))
        elif p.isdigit():
            out.append((int(p), int(p)))
    return out


def _exposed(ranges: list[tuple[int, int]]) -> list[str]:
    if any(lo <= 1 and hi >= 65535 for lo, hi in ranges):
        return ["all ports"]
    return [f"{SENSITIVE_PORTS[p]} ({p})" for p in sorted(SENSITIVE_PORTS) if any(lo <= p <= hi for lo, hi in ranges)]


def _open_port(c: _Ctx, resource: str, rule_name: str, exposed: list[str], sources: list[str]) -> Finding:
    what = ", ".join(exposed)
    return c.f("S4.cloud_open_port", f"{resource}:{rule_name}",
               f"{what} open to the whole internet ({resource})", "medium", PROVEN,
               f"Inbound rule `{rule_name}` allows {what} from {', '.join(sorted(set(sources)))}.",
               "Admin and database ports reachable from anywhere are scanned within minutes; one weak password, "
               "default credential or unpatched service is then a breach.",
               "Limit the source to your own addresses or a bastion/VPN, or use the provider's identity-aware access "
               "(IAP, SSM Session Manager, Azure Bastion). Databases should have no public ingress at all.",
               f"In the {c.provider} network rule `{rule_name}` on {resource}, replace the internet-wide source with the "
               f"specific address ranges that need {what}, or remove the rule and use identity-aware access instead.",
               "CWE-284", "A05:2021", 0.25)


def _key(c: _Ctx, resource: str, title: str, evidence: str, fix: str, prompt: str) -> Finding:
    return c.f("G3.cloud_long_lived_key", resource, title, "low", PROVEN, evidence,
               "A key or secret that never expires keeps working from anywhere once it leaks (a laptop, a CI log, "
               "a coding agent's context) until someone notices.", fix, prompt, "CWE-324", "A07:2021", 0.5, "G3")


def _admin(c: _Ctx, resource: str, title: str, evidence: str, fix: str, prompt: str) -> Finding:
    return c.f("A9.cloud_admin_identity", resource, title, "medium", PROVEN, evidence,
               "Whoever holds this identity (a CI job, a runtime, an agent, a leaked key) can change, read or delete "
               "anything in scope, including granting itself more.", fix, prompt, "CWE-250", "A01:2021", 0.5)


def _audit(c: _Ctx, resource: str, title: str, proof: str, evidence: str, fix: str, prompt: str) -> Finding:
    return c.f("A7.cloud_audit_logging", resource, title, "low", proof, evidence,
               "After an incident you can't answer who read or changed what, which regulators and customers will ask.",
               fix, prompt, "CWE-778", "A09:2021", 0.25, "A7")


# ---------------------------------------------------------------- GCP

def _gcp_iam(c: _Ctx, data: dict, now) -> list[Finding]:
    bindings = [b for b in data.get("bindings", []) if isinstance(b, dict)]
    roles = [str(b.get("role", "")) for b in bindings]
    bucket = bool(roles) and all(r.startswith("roles/storage.") for r in roles)
    resource = "bucket" if bucket else "project"
    out = []
    for b in bindings:
        role, members = str(b.get("role", "")), [str(m) for m in _as_list(b.get("members"))]
        public = [m for m in members if m in GCP_PUBLIC]
        if public and not GCP_PUBLIC_OK.search(role) and not b.get("condition"):
            out.append(c.f("S1.cloud_public_access", f"{resource}:{role}",
                           f"GCP {resource} grants {role} to everyone", "high", LIKELY,
                           f"Binding {role} → {', '.join(public)}.",
                           "Anyone on the internet (or any Google account) gets this access; if the "
                           f"{resource} holds user data, that data is public.",
                           "Remove allUsers/allAuthenticatedUsers. Serve public files from a bucket that holds only public "
                           "assets, or use signed URLs.",
                           f"Remove {', '.join(public)} from the {role} binding on the GCP {resource}; if public delivery is "
                           "intended, move those files to a dedicated public-assets bucket.",
                           "CWE-284", "A01:2021", 0.25))
        if resource == "project" and role in GCP_ADMIN_ROLES:
            for m in members:
                if m.startswith(GCP_MACHINE):
                    out.append(_admin(c, f"project:{role}:{m}", f"Service identity holds {role} on the whole GCP project",
                                      f"{m} → {role} at project level.",
                                      "Grant narrow roles on the specific resources it uses (one Cloud Run service, named "
                                      "secrets, one bucket) instead of a project-wide admin role.",
                                      f"Replace the project-level {role} binding for {m} with resource-level bindings that "
                                      "carry only the permissions it uses (e.g. roles/run.developer on one service)."))
    if resource == "project" and bindings and not data.get("auditConfigs"):
        out.append(_audit(c, "project:audit", "GCP Data Access audit logs are off", LIKELY,
                          "The project IAM policy has no auditConfigs: only Admin Activity is logged, not who read data.",
                          "Turn on Data Access audit logs (at least DATA_WRITE, and DATA_READ for services that hold "
                          "personal data) and keep them in a locked log bucket.",
                          "Add an auditConfigs entry for allServices with DATA_READ and DATA_WRITE (or for the specific "
                          "data services) to the project IAM policy."))
    return out


def _gcp_firewall(c: _Ctx, data: list, now) -> list[Finding]:
    out = []
    for r in data:
        if r.get("disabled") or str(r.get("direction", "INGRESS")).upper() != "INGRESS":
            continue
        sources = [s for s in _as_list(r.get("sourceRanges")) if str(s).lower() in OPEN_SOURCES]
        if not sources or r.get("sourceTags") or r.get("sourceServiceAccounts"):
            continue
        ranges = []
        for a in _as_list(r.get("allowed")):
            proto = str((a or {}).get("IPProtocol", "")).lower()
            if proto in ("all", "tcp", "6"):
                ranges += _port_ranges(a.get("ports")) if a.get("ports") else [(0, 65535)]
        exposed = _exposed(ranges)
        if exposed:
            net = str(r.get("network", "")).rsplit("/", 1)[-1] or "network"
            out.append(_open_port(c, net, str(r.get("name", "rule")), exposed, sources))
    return out


def _gcp_keys(c: _Ctx, data: list, now) -> list[Finding]:
    by_sa: dict[str, list[dict]] = {}
    for k in data:
        if k.get("keyType") != "USER_MANAGED" or k.get("disabled"):
            continue
        m = re.search(r"serviceAccounts/([^/]+)/keys/", str(k.get("name", "")))
        by_sa.setdefault(m.group(1) if m else "service account", []).append(k)
    out = []
    for sa, keys in by_sa.items():
        lasting = [k for k in keys if (_when(k.get("validBeforeTime")) or dt.datetime.max)
                   - (_when(k.get("validAfterTime")) or now) > dt.timedelta(days=KEY_MAX_DAYS)]
        if not lasting:
            continue
        oldest = min((_when(k.get("validAfterTime")) for k in lasting if _when(k.get("validAfterTime"))), default=None)
        age = f"; oldest created {oldest:%Y-%m-%d}" if oldest else ""
        out.append(_key(c, f"sa:{sa}", f"Service account {sa} has {len(lasting)} long-lived JSON key(s)",
                        f"{len(lasting)} user-managed key(s) valid for more than {KEY_MAX_DAYS} days{age}.",
                        "Use Workload Identity Federation (GitHub Actions, other clouds) or the attached service account "
                        "(Cloud Run, GKE) instead of keys; then delete the keys.",
                        f"Switch whatever uses {sa}'s JSON key to Workload Identity Federation, then delete the key(s) and "
                        "set the iam.disableServiceAccountKeyCreation org policy."))
    return out


# ---------------------------------------------------------------- AWS

def _aws_trust(c: _Ctx, role: str, doc) -> list[Finding]:
    out = []
    for s in _statements(doc):
        if s.get("Effect") != "Allow":
            continue
        principal, cond = s.get("Principal"), s.get("Condition") or {}
        fed = [str(p) for p in _as_list(principal.get("Federated"))] if isinstance(principal, dict) else []
        if _anyone(principal) and not cond:
            out.append(c.f("A9.cloud_trust_anyone", f"role:{role}", f"Any AWS account can assume role {role}",
                           "high", PROVEN, f"Trust policy of {role}: Principal \"*\" with no Condition.",
                           "Anyone with an AWS account can take this role and act with its permissions.",
                           "Name the exact accounts or roles allowed to assume it, and add an sts:ExternalId condition for "
                           "third parties.",
                           f"Edit the trust policy of IAM role {role}: replace Principal \"*\" with the specific account or role "
                           "ARNs that need it, and add aws:PrincipalOrgID or sts:ExternalId conditions.",
                           "CWE-284", "A01:2021", 0.25))
        if any(GITHUB_OIDC in f for f in fed):
            subs = [str(v) for op in cond.values() if isinstance(op, dict)
                    for k, v_ in op.items() if k.endswith(":sub") for v in _as_list(v_)]
            if not subs or any(re.fullmatch(r"repo:\*.*|\*", v) for v in subs):
                out.append(c.f("A9.cloud_oidc_any_repo", f"role:{role}",
                               f"Any GitHub repository's workflow can assume role {role}", "high", PROVEN,
                               f"Trust policy of {role} accepts GitHub's OIDC provider without restricting the token's "
                               "`sub` claim to your repository.",
                               "A workflow in anyone's repository can request a token from GitHub and act as this role.",
                               "Add a StringEquals/StringLike condition on token.actions.githubusercontent.com:sub for your "
                               "repository and branch or environment (e.g. repo:org/app:ref:refs/heads/main).",
                               f"Edit the trust policy of IAM role {role}: add a condition on "
                               "token.actions.githubusercontent.com:sub limited to the repository (and environment or "
                               "branch) that deploys with it, and keep the aud condition.",
                               "CWE-284", "A07:2021", 0.25))
    return out


def _aws_authz(c: _Ctx, data: dict, now) -> list[Finding]:
    managed_admin = {AWS_ADMIN_POLICY}
    for p in _as_list(data.get("Policies")):
        for v in _as_list((p or {}).get("PolicyVersionList")):
            if (v or {}).get("IsDefaultVersion") and any(_is_admin_statement(s) for s in _statements(v.get("Document"))):
                managed_admin.add(str(p.get("Arn")))
    out = []
    for kind, key, inline in (("role", "RoleDetailList", "RolePolicyList"), ("user", "UserDetailList", "UserPolicyList"),
                              ("group", "GroupDetailList", "GroupPolicyList")):
        for e in _as_list(data.get(key)):
            if not isinstance(e, dict):
                continue
            name = str(e.get(f"{kind.capitalize()}Name") or e.get("Arn") or kind)
            if kind == "role" and str(e.get("Path", "")).startswith("/aws-service-role/"):
                continue  # AWS-managed service-linked roles: not yours to change
            via = [str(a.get("PolicyName")) for a in _as_list(e.get("AttachedManagedPolicies"))
                   if isinstance(a, dict) and a.get("PolicyArn") in managed_admin]
            via += [str(p.get("PolicyName")) + " (inline)" for p in _as_list(e.get(inline))
                    if isinstance(p, dict) and any(_is_admin_statement(s) for s in _statements(p.get("PolicyDocument")))]
            if via:
                out.append(_admin(c, f"{kind}:{name}", f"IAM {kind} {name} is an account administrator",
                                  f"{kind} {name} has Action \"*\" on Resource \"*\" via {', '.join(via)}.",
                                  "Replace the admin policy with one listing the actions and resources it uses (IAM Access "
                                  "Analyzer can generate it from CloudTrail). People should get admin through SSO with "
                                  "MFA, not standing IAM users.",
                                  f"Detach {', '.join(via)} from IAM {kind} {name} and attach a least-privilege policy "
                                  "generated from its last 90 days of CloudTrail activity."))
            if kind == "role":
                out += _aws_trust(c, name, e.get("AssumeRolePolicyDocument"))
    return out


def _aws_policy(c: _Ctx, data: dict, now) -> list[Finding]:
    doc = _doc(data.get("Policy")) if "Policy" in data else _doc((data.get("PolicyVersion") or {}).get("Document") or data)
    name = c.source.rsplit(".", 1)[0]
    stmts = _statements(doc)
    if any("Principal" in s for s in stmts):  # a resource policy (bucket, queue, topic...)
        public = [s for s in stmts if s.get("Effect") == "Allow" and _anyone(s.get("Principal")) and not s.get("Condition")]
        if not public:
            return []
        actions = sorted({str(a) for s in public for a in _as_list(s.get("Action"))})
        return [c.f("S1.cloud_public_access", f"policy:{name}", f"Resource policy `{name}` lets anyone in",
                    "high", LIKELY, f"Allow to Principal \"*\" with no Condition: {', '.join(actions)[:160]}.",
                    "Anyone on the internet can perform these actions; for a bucket, every object is readable (or writable).",
                    "Remove the public statement and turn on Block Public Access; serve public assets through CloudFront "
                    "with origin access control.",
                    f"Remove the Principal \"*\" statement from `{name}` (or add a condition limiting it to your account or "
                    "CloudFront distribution) and enable S3 Block Public Access.",
                    "CWE-284", "A01:2021", 0.25)]
    if any(_is_admin_statement(s) for s in stmts):
        return [_admin(c, f"policy:{name}", f"IAM policy `{name}` grants every action on every resource",
                       "Statement with Effect Allow, Action \"*\", Resource \"*\".",
                       "List the specific actions and resources the holder uses.",
                       f"Replace the wildcard statement in `{name}` with the specific actions and resource ARNs its holder "
                       "uses (IAM Access Analyzer can generate this from CloudTrail).")]
    return []


def _aws_sg(c: _Ctx, data: dict, now) -> list[Finding]:
    out = []
    for g in _as_list(data.get("SecurityGroups")):
        if not isinstance(g, dict):
            continue
        name = str(g.get("GroupName") or g.get("GroupId") or "security group")
        for i, p in enumerate(_as_list(g.get("IpPermissions"))):
            sources = [str(r.get("CidrIp")) for r in _as_list(p.get("IpRanges")) if str((r or {}).get("CidrIp")) in OPEN_SOURCES]
            sources += [str(r.get("CidrIpv6")) for r in _as_list(p.get("Ipv6Ranges")) if str((r or {}).get("CidrIpv6")) in OPEN_SOURCES]
            if not sources:
                continue
            proto = str(p.get("IpProtocol", "")).lower()
            if proto == "-1":
                ranges = [(0, 65535)]
            elif proto in ("tcp", "6"):
                lo, hi = p.get("FromPort"), p.get("ToPort")
                ranges = [(int(lo or 0), int(65535 if hi is None else hi))]
            else:
                continue
            exposed = _exposed(ranges)
            if exposed:
                out.append(_open_port(c, name, f"{name} inbound #{i + 1}", exposed, sources))
    return out


def _aws_keys(c: _Ctx, data: dict, now) -> list[Finding]:
    by_user: dict[str, list[int]] = {}
    for k in _as_list(data.get("AccessKeyMetadata")):
        created = _when((k or {}).get("CreateDate"))
        if k.get("Status") == "Active" and created and (now - created).days > KEY_MAX_DAYS:
            by_user.setdefault(str(k.get("UserName", "user")), []).append((now - created).days)
    # key ids are identifiers, but we still don't repeat them: the user name is enough to act on
    return [_key(c, f"user:{u}", f"IAM user {u} has an access key older than {KEY_MAX_DAYS} days",
                 f"{len(ages)} active access key(s), oldest {max(ages)} days old.",
                 "Machines: use an IAM role (OIDC for CI, instance or task roles). People: use SSO. If a key must stay, "
                 "rotate it every 90 days.",
                 f"Replace IAM user {u}'s access key with a role (GitHub OIDC for CI, an instance/task role for "
                 "workloads, SSO for people), then deactivate and delete the key.")
            for u, ages in by_user.items()]


def _aws_trails(c: _Ctx, data: dict, now) -> list[Finding]:
    trails = [t for t in _as_list(data.get("trailList")) if isinstance(t, dict)]
    if not trails:
        return [_audit(c, "cloudtrail", "No CloudTrail trail: API activity is kept for 90 days only", PROVEN,
                       "describe-trails returned no trails.",
                       "Create an organisation or multi-region trail to a locked S3 bucket, with log file validation.",
                       "Create a multi-region CloudTrail trail (management events, plus S3/Lambda data events for buckets "
                       "with personal data) writing to a dedicated bucket with Object Lock and log file validation on.")]
    if not any(t.get("IsMultiRegionTrail") or t.get("IsOrganizationTrail") for t in trails):
        return [_audit(c, "cloudtrail", "CloudTrail records only some regions", PROVEN,
                       f"{len(trails)} trail(s), none multi-region.",
                       "Make the trail multi-region so activity in unused regions (a favourite for attackers) is logged.",
                       "Set IsMultiRegionTrail=true on the main CloudTrail trail.")]
    return []


def _aws_pab(c: _Ctx, data: dict, now) -> list[Finding]:
    cfg = data["PublicAccessBlockConfiguration"]
    off = [k for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets") if not cfg.get(k)]
    if not off:
        return []
    return [c.f("S4.cloud_storage_public_allowed", "s3-public-access-block",
                "S3 Block Public Access is not fully on", "medium", LIKELY, "Off: " + ", ".join(off) + ".",
                "One ACL or bucket-policy change (by a person, a script or a coding agent) can make a bucket public.",
                "Turn on all four Block Public Access settings at the account level; serve public assets through CloudFront.",
                "Enable all four S3 Block Public Access settings (aws s3control put-public-access-block) for the account.",
                "CWE-284", "A05:2021", 0.1)]


# ---------------------------------------------------------------- Azure

def _azure_roles(c: _Ctx, data: list, now) -> list[Finding]:
    out = []
    for a in data:
        role, scope = str(a.get("roleDefinitionName", "")), str(a.get("scope", ""))
        top = scope in ("/", "") or re.fullmatch(r"/subscriptions/[^/]+/?|/providers/Microsoft\.Management/managementGroups/[^/]+/?",
                                                  scope, re.I)
        if role in AZURE_ADMIN_ROLES and top and a.get("principalType") in ("ServicePrincipal", "ManagedIdentity"):
            who = str(a.get("principalName") or a.get("principalId") or "service principal")
            level = "management group" if "managementGroups" in scope else "subscription"
            out.append(_admin(c, f"{who}:{role}:{scope}", f"Service principal {who} is {role} of the whole {level}",
                              f"{who} ({a.get('principalType')}) → {role} at {scope}.",
                              "Assign a narrower role (e.g. Website Contributor, AcrPush) on the one resource group or "
                              "resource it deploys to.",
                              f"Remove the {role} assignment for {who} at {scope} and assign only the built-in role it "
                              "needs on the specific resource group or resource."))
    return out


def _azure_nsg(c: _Ctx, data: list, now) -> list[Finding]:
    out = []
    for nsg in data:
        name = str(nsg.get("name", "nsg"))
        for r in _as_list(nsg.get("securityRules")):
            props = (r or {}).get("properties", r) or {}
            if str(props.get("access", "")).lower() != "allow" or str(props.get("direction", "")).lower() != "inbound":
                continue
            if str(props.get("protocol", "*")).lower() not in ("*", "tcp"):
                continue
            srcs = [str(s) for s in _as_list(props.get("sourceAddressPrefix")) + _as_list(props.get("sourceAddressPrefixes"))
                    if str(s).lower() in OPEN_SOURCES]
            if not srcs:
                continue
            exposed = _exposed(_port_ranges(_as_list(props.get("destinationPortRange"))
                                            + _as_list(props.get("destinationPortRanges"))))
            if exposed:
                out.append(_open_port(c, name, str(r.get("name", "rule")), exposed, srcs))
    return out


def _azure_storage(c: _Ctx, data: list, now) -> list[Finding]:
    out = []
    for s in data:
        name = str(s.get("name", "storage account"))
        if s.get("allowBlobPublicAccess") is True:
            out.append(c.f("S4.cloud_storage_public_allowed", f"storage:{name}",
                           f"Storage account {name} allows public blob containers", "medium", LIKELY,
                           "allowBlobPublicAccess: true.",
                           "Any container in the account can be switched to anonymous read with one setting change.",
                           "Set allowBlobPublicAccess to false; serve public assets through a CDN or SAS tokens.",
                           f"Run `az storage account update -n {name} --allow-blob-public-access false` after moving any "
                           "intentionally public files behind a CDN.",
                           "CWE-284", "A05:2021", 0.1))
        weak = []
        if s.get("enableHttpsTrafficOnly") is False:
            weak.append("plain HTTP allowed")
        if str(s.get("minimumTlsVersion", "TLS1_2")).upper() in ("TLS1_0", "TLS1_1"):
            weak.append(f"minimum TLS {s.get('minimumTlsVersion')}")
        if weak:
            out.append(c.f("S4.cloud_storage_weak_transport", f"storage:{name}",
                           f"Storage account {name} accepts weak transport", "low", PROVEN, "; ".join(weak) + ".",
                           "Data and SAS tokens can travel unencrypted or over deprecated TLS.",
                           "Require HTTPS only and TLS 1.2 or later.",
                           f"Run `az storage account update -n {name} --https-only true --min-tls-version TLS1_2`.",
                           "CWE-319", "A02:2021", 0.1))
    return out


def _azure_creds(c: _Ctx, data: list, now) -> list[Finding]:
    long = []
    for k in data:
        start, end = _when(k.get("startDateTime")) or now, _when(k.get("endDateTime"))
        if end and end > now and (end - start).days > SECRET_MAX_DAYS:
            long.append((str(k.get("displayName") or "unnamed"), (end - start).days))
    if not long:
        return []
    app = c.source.rsplit(".", 1)[0]
    return [_key(c, f"app:{app}", f"App registration `{app}` has a client secret valid for over a year",
                 "Credentials: " + ", ".join(f"{n} ({d} days)" for n, d in long) + ".",
                 "Use a managed identity (Azure workloads) or workload identity federation (GitHub Actions and other "
                 "clouds) instead of client secrets; if one must stay, keep it under a year and rotate.",
                 f"Replace the client secret(s) on app `{app}` with a federated credential for the CI or a managed identity "
                 "for the workload, then delete the secrets.")]


_READERS = {
    "gcp_iam": _gcp_iam, "gcp_firewall": _gcp_firewall, "gcp_keys": _gcp_keys,
    "aws_authz": _aws_authz, "aws_policy": _aws_policy, "aws_sg": _aws_sg, "aws_keys": _aws_keys,
    "aws_trails": _aws_trails, "aws_pab": _aws_pab,
    "azure_roles": _azure_roles, "azure_nsg": _azure_nsg, "azure_storage": _azure_storage, "azure_creds": _azure_creds,
}
