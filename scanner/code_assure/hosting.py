"""Hosting and cloud posture (taxonomy A9 / S4 / G3 in docs/TAXONOMY.md).

Two halves:

* ``hosting_config`` — an L1 rule over files in the repo: Cloudflare
  ``wrangler.toml``, static-host header files (``_headers``, ``firebase.json``,
  ``vercel.json``, ``netlify.toml``) and Terraform (Cloudflare API tokens,
  GCP IAM, AWS IAM).
* ``posture_findings`` — reads an *export* of hosting-provider settings that
  the customer produced themselves: Cloudflare API-token policies (the API's
  JSON or the dashboard's "Token Summary" text) here, and GCP / AWS / Azure
  CLI exports in cloud.py. We never receive or handle a token value, only its
  permission list.

Over-privilege is a fact about configuration, not an exploit: it is reported
as PROVEN (the export says so) at Medium, so it shapes the grade without
pretending to be a breach. "Probably unused" permissions are LIKELY, because
only the owner knows what the token is used for.
"""

from __future__ import annotations

import json
import re

from . import cloud
from .cloud import GCP_ADMIN_ROLES
from .model import HYPOTHESIS, LIKELY, PROVEN, Finding, Location
from .repo import Repo, line_of
from .rules import rule

# ---------------------------------------------------------------- repo files

SEC_HEADERS = {
    "frame protection (X-Frame-Options or CSP frame-ancestors)": ("x-frame-options", "frame-ancestors"),
    "X-Content-Type-Options: nosniff": ("x-content-type-options",),
    "Content-Security-Policy": ("content-security-policy",),
    "Strict-Transport-Security": ("strict-transport-security",),
}

PUBLIC_MEMBERS = re.compile(r"\"(allUsers|allAuthenticatedUsers)\"")
# Public invocation of an API or site is normal; public read of data is not.
PUBLIC_OK = re.compile(r"roles/(run|cloudfunctions)\.invoker")
CF_TF_BROAD = ("Zone Write", "Zone Settings Write", "Account Settings Write", "API Tokens Write",
               "SSL and Certificates Write", "Firewall Services Write", "Access: Organizations, Identity Providers, and Groups Write")


def _tf_blocks(text: str, kinds: tuple[str, ...]):
    """Yield (type, name, start offset, block text) for ``resource "<type>" "<name>" {...}``."""
    for m in re.finditer(r'resource\s+"([a-z0-9_]+)"\s+"([^"]+)"\s*\{', text):
        if not m.group(1).startswith(kinds):
            continue
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        yield m.group(1), m.group(2), m.start(), text[m.start():i]


@rule
def hosting_config(repo: Repo) -> list[Finding]:
    out: list[Finding] = []
    out += _wrangler(repo)
    out += _headers(repo)
    out += _terraform(repo)
    return out


def _wrangler(repo: Repo) -> list[Finding]:
    out = []
    for rel in repo.files:
        if rel.rsplit("/", 1)[-1] not in ("wrangler.toml", "wrangler.json", "wrangler.jsonc"):
            continue
        text = repo.text(rel) or ""
        code = "\n".join(l.split("#", 1)[0] for l in text.splitlines()) if rel.endswith(".toml") else text
        if not re.search(r"\broutes?\b", code):
            continue  # workers.dev is the only address: nothing is bypassed
        explicit = re.search(r"\"?workers_dev\"?\s*[=:]\s*true", code)
        if re.search(r"\"?workers_dev\"?\s*[=:]\s*false", code) and not explicit:
            continue
        out.append(Finding(
            rule="A9.workers_dev_enabled", cls="S4",
            title="Worker on a custom domain may also be reachable at its *.workers.dev address",
            severity="low", proof=PROVEN if explicit else HYPOTHESIS,
            location=Location(rel, line_of(text, explicit.start()) if explicit else None),
            evidence=("`workers_dev = true` alongside a custom route." if explicit else
                      "Custom route set but `workers_dev` is not set to false; depending on the Wrangler version the "
                      "workers.dev address stays enabled. Check Worker → Settings → Domains & Routes; if the account has no "
                      "workers.dev subdomain there is nothing to bypass."),
            impact="Zone-level protections (WAF, rate limiting, Cloudflare Access, cache rules) on the custom domain do not "
                   "apply on the workers.dev address, so they can be bypassed.",
            fix="Set `workers_dev = false` (and `preview_urls = false`) in the Wrangler config, or turn the workers.dev route "
                "off in the dashboard if the API call to change it fails.",
            agent_prompt=f"In {rel}, add `workers_dev = false` and `preview_urls = false` at the top level.",
            regression_test="curl https://<name>.<account>.workers.dev returns an error after deploy.",
            cwe="CWE-284", owasp="A05:2021", effort_days=0.05, fingerprint_basis=rel,
        ))
    return out


def _headers(repo: Repo) -> list[Finding]:
    out = []
    for rel in repo.files:
        base = rel.rsplit("/", 1)[-1]
        if base not in ("_headers", "firebase.json", "vercel.json", "netlify.toml"):
            continue
        text = repo.text(rel) or ""
        if base == "firebase.json" and '"hosting"' not in text:
            continue
        low = text.lower()
        missing = [name for name, keys in SEC_HEADERS.items() if not any(k in low for k in keys)]
        if not missing:
            continue
        out.append(Finding(
            rule="S4.security_headers_missing", cls="S4",
            title=f"Hosting config sets no {missing[0].split(' (')[0]}" + (f" (+{len(missing) - 1} more security headers)" if len(missing) > 1 else ""),
            severity="low", proof=LIKELY, location=Location(rel),
            evidence=f"{rel} does not set: " + "; ".join(missing) + ". (A Worker, transform rule or the platform could still add them: "
                     "Firebase Hosting adds HSTS by itself.)",
            impact="Without frame protection the app can be framed for clickjacking; without CSP an injected script runs unrestricted.",
            fix="Add the missing headers for every path in this file.",
            agent_prompt=(f"In {rel}, add response headers for all paths: X-Frame-Options: DENY (or CSP frame-ancestors 'none'), "
                          "X-Content-Type-Options: nosniff, Referrer-Policy: strict-origin-when-cross-origin, Strict-Transport-Security: "
                          "max-age=31536000, and a Content-Security-Policy that the app has been tested with."),
            regression_test="curl -sI the deployed URL and assert each header is present.",
            cwe="CWE-693", owasp="A05:2021", effort_days=0.25, fingerprint_basis=rel,
        ))
    return out


def _terraform(repo: Repo) -> list[Finding]:
    out = []
    for rel, text in repo.texts(".tf"):
        for kind, name, at, block in _tf_blocks(text, ("cloudflare_api_token", "cloudflare_account_token")):
            broad = [p for p in CF_TF_BROAD if f'"{p}"' in block]
            if broad:
                out.append(_cf_tf(rel, text, at, name, broad))
            if "expires_on" not in block:
                out.append(Finding(
                    rule="G3.cf_token_no_expiry_tf", cls="A9", root_cause="G3",
                    title=f"Cloudflare API token `{name}` never expires", severity="low", proof=PROVEN,
                    location=Location(rel, line_of(text, at)), evidence=f"{kind}.{name} has no expires_on.",
                    impact="A leaked token stays valid until someone notices.", fix="Set expires_on and rotate before it lapses.",
                    agent_prompt=f"In {rel}, add expires_on to {kind}.{name} (one year ahead) and document the rotation.",
                    regression_test="terraform plan shows expires_on set.", cwe="CWE-324", owasp="A07:2021",
                    effort_days=0.1, fingerprint_basis=f"{rel}:{name}",
                ))
        for kind, name, at, block in _tf_blocks(text, ("google_project_iam_member", "google_project_iam_binding")):
            role = re.search(r'role\s*=\s*"([^"]+)"', block)
            if role and role.group(1) in GCP_ADMIN_ROLES:
                out.append(Finding(
                    rule="A9.gcp_project_admin_role", cls="A9",
                    title=f"Project-wide {role.group(1)} granted to `{name}`", severity="medium", proof=PROVEN,
                    location=Location(rel, line_of(text, at)),
                    evidence=f"{kind}.{name}: role = {role.group(1)} at project level.",
                    impact="Whoever holds this identity (a CI job, a runtime, an agent) can change or impersonate anything in the project.",
                    fix="Grant narrow roles on the specific resource (service, bucket, secret) instead of the project.",
                    agent_prompt=f"In {rel}, replace {kind}.{name} with resource-level IAM bindings carrying only the permissions the "
                                 "member uses (e.g. roles/run.developer on one service, roles/secretmanager.secretAccessor on named secrets).",
                    regression_test="Policy check in CI (e.g. a conftest rule) rejects project-level owner/editor/actAs grants.",
                    cwe="CWE-250", owasp="A01:2021", effort_days=0.5, fingerprint_basis=f"{rel}:{name}",
                ))
        for kind, name, at, block in _tf_blocks(text, ("google_",)):
            if "_iam_" not in kind or not PUBLIC_MEMBERS.search(block) or PUBLIC_OK.search(block):
                continue
            out.append(Finding(
                rule="S1.gcp_public_iam", cls="S1",
                title=f"{kind.replace('google_', '').replace('_iam_member', '').replace('_iam_binding', '')} `{name}` is granted to everyone",
                severity="high", proof=LIKELY, location=Location(rel, line_of(text, at)),
                evidence=f"{kind}.{name} grants a role to allUsers/allAuthenticatedUsers.",
                impact="Anyone on the internet (or any Google account) gets this access; if the resource holds user data it is public.",
                fix="Remove the public member; serve public files through a CDN path or signed URLs instead.",
                agent_prompt=f"In {rel}, remove allUsers/allAuthenticatedUsers from {kind}.{name}; if public delivery is intended, "
                             "document it and limit the role to object read on a bucket that holds only public assets.",
                regression_test="Unauthenticated request to the resource is denied.",
                cwe="CWE-284", owasp="A01:2021", effort_days=0.25, fingerprint_basis=f"{rel}:{name}",
            ))
        for kind, name, at, block in _tf_blocks(text, ("google_service_account_key",)):
            out.append(Finding(
                rule="G3.gcp_sa_key", cls="A9", root_cause="G3",
                title=f"Long-lived service-account key `{name}` created in Terraform", severity="low", proof=PROVEN,
                location=Location(rel, line_of(text, at)), evidence=f"{kind}.{name} (the key also lands in Terraform state).",
                impact="A JSON key works from anywhere until deleted.", fix="Use Workload Identity Federation for CI instead of keys.",
                agent_prompt=f"Replace {kind}.{name} in {rel} with Workload Identity Federation for the CI that uses it.",
                regression_test="No google_service_account_key resources in Terraform.", cwe="CWE-324", owasp="A07:2021",
                effort_days=0.5, fingerprint_basis=f"{rel}:{name}",
            ))
        for kind, name, at, block in _tf_blocks(text, ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy")):
            if re.search(r'"?Action"?\s*[:=]\s*\[?\s*"\*"', block) or re.search(r'actions\s*=\s*\[\s*"\*"\s*\]', block):
                out.append(Finding(
                    rule="A9.aws_wildcard_action", cls="A9", title=f"AWS policy `{name}` allows every action", severity="medium",
                    proof=PROVEN, location=Location(rel, line_of(text, at)), evidence=f"{kind}.{name} has Action \"*\".",
                    impact="The holder is effectively an administrator.", fix="List the specific actions used.",
                    agent_prompt=f"In {rel}, replace the wildcard action in {kind}.{name} with the specific actions the workload uses.",
                    regression_test="IAM Access Analyzer / policy lint in CI.", cwe="CWE-250", owasp="A01:2021",
                    effort_days=0.5, fingerprint_basis=f"{rel}:{name}",
                ))
    return out


def _cf_tf(rel: str, text: str, at: int, name: str, broad: list[str]) -> Finding:
    return Finding(
        rule="A9.cf_token_broad_tf", cls="A9", title=f"Cloudflare API token `{name}` can change zone or account settings",
        severity="medium", proof=PROVEN, location=Location(rel, line_of(text, at)), evidence="Permission groups: " + ", ".join(broad),
        impact="If the token leaks (CI logs, a compromised action, an agent), the holder can change DNS/TLS/firewall for the domain.",
        fix="Drop zone/account-wide write groups; keep only what the deploy uses (e.g. Workers Scripts Write, Workers Routes Write).",
        agent_prompt=f"In {rel}, remove {', '.join(broad)} from cloudflare token `{name}` and keep only the groups its workflow uses.",
        regression_test="terraform plan shows only the expected permission groups.", cwe="CWE-250", owasp="A01:2021",
        effort_days=0.1, fingerprint_basis=f"{rel}:{name}",
    )


# ---------------------------------------------------------------- exported posture

# Cloudflare permission groups that change a whole zone or account. A deploy
# token should not need them. (The API says "Write", the dashboard "Edit".)
CF_ZONE_ADMIN = {"Zone", "Zone Settings", "SSL and Certificates", "Firewall Services", "Page Rules", "Load Balancers",
                 "Zone WAF", "Access: Apps and Policies", "Logs", "Config Rules", "Transform Rules", "Single Redirect"}
CF_ESCALATION = {"API Tokens", "Account Settings", "Account Rulesets", "Billing", "Members",
                 "Access: Organizations, Identity Providers, and Groups"}
# What a Workers/Pages deploy plausibly uses. Anything else at Edit is "probably unused".
CF_DEPLOY = {"Workers Scripts", "Workers Routes", "Cloudflare Pages", "DNS", "Workers KV Storage", "Workers R2 Storage",
             "D1", "Queues"}


class CfToken:
    def __init__(self, name: str):
        self.name = name
        self.expires: str | None = None
        self.ip_filter = False
        self.active = True
        self.grants: list[tuple[str, str, str, str]] = []  # (scope kind, scope label, group, level)

    def edits(self, kind: str | None = None) -> list[tuple[str, str, str, str]]:
        return [g for g in self.grants if g[3] == "Edit" and (kind is None or g[0] == kind)]


def parse_cloudflare(text: str) -> list[CfToken]:
    """Cloudflare API ``/user/tokens`` or ``/accounts/:id/tokens`` JSON, one token object, or the
    dashboard's Token Summary text. Token *values* are never part of either."""
    s = text.strip()
    if s.startswith(("{", "[")):
        data = json.loads(s)
        items = data.get("result", data) if isinstance(data, dict) else data
        items = items if isinstance(items, list) else [items]
        return [_cf_from_api(t) for t in items if isinstance(t, dict)]
    return [_cf_from_summary(s)]


def _level(group: str) -> tuple[str, str]:
    g = group.strip()
    for suffix, lvl in ((" Write", "Edit"), (" Edit", "Edit"), (" Read", "Read")):
        if g.endswith(suffix):
            return g[: -len(suffix)], lvl
    return g, "Edit"


def _cf_from_api(t: dict) -> CfToken:
    tok = CfToken(str(t.get("name", "unnamed token")))
    tok.expires = t.get("expires_on") or None
    tok.active = t.get("status", "active") == "active"
    tok.ip_filter = bool(((t.get("condition") or {}).get("request_ip") or {}).get("in"))
    for p in t.get("policies", []):
        if p.get("effect", "allow") != "allow":
            continue
        kind, label = _cf_scope(p.get("resources", {}))
        for g in p.get("permission_groups", []):
            group, lvl = _level(str(g.get("name", "")))
            tok.grants.append((kind, label, group, lvl))
    return tok


def _cf_scope(res: dict) -> tuple[str, str]:
    keys = list(res)
    for k, v in res.items():
        if isinstance(v, dict):
            keys += list(v)
    if any(k.endswith("zone.*") for k in keys):
        return "all_zones", "all zones"
    if any(".zone." in k for k in keys):
        return "zone", ", ".join(k.rsplit(".", 1)[-1] for k in keys if ".zone." in k)
    if any(k.startswith("com.cloudflare.api.user") for k in keys):
        return "user", "user"
    return "account", "account"


def _cf_from_summary(s: str) -> CfToken:
    lines = [l.strip() for l in s.splitlines() if l.strip()]
    def after(label: str) -> str | None:
        return lines[lines.index(label) + 1] if label in lines and lines.index(label) + 1 < len(lines) else None
    tok = CfToken(after("Name") or "unnamed token")
    exp = after("Expiration")
    tok.expires = None if not exp or exp.lower().startswith("no expiration") else exp
    ip = after("IP Address Filtering") or ""
    tok.ip_filter = bool(ip) and not ip.lower().startswith("all ip")
    try:
        body = lines[lines.index("Permission policies") + 1:]
    except ValueError:
        return tok
    kind, label = "account", "account"
    for i, l in enumerate(body):
        if l == "IP Address Filtering":
            break
        m = re.match(r"(.+?):\s*(Edit|Read|Write)$", l)
        if m:
            group, lvl = m.group(1), "Read" if m.group(2) == "Read" else "Edit"
            tok.grants.append((kind, label, group, lvl))
        elif l == "User":
            kind, label = "user", "user"
        elif l.startswith("Entire ") and l.lower().endswith("account"):
            kind, label = "account", l
        elif l.lower().startswith("all zones"):
            kind, label = "all_zones", l
        elif i + 1 < len(body) and body[i + 1].startswith("in "):
            kind, label = "zone", l
    return tok


def posture_findings(source: str, text: str) -> list[Finding]:
    """Findings from a provider export. ``source`` names the file for the report.
    GCP, AWS and Azure JSON exports go to cloud.py (recognised by shape); anything else is read as Cloudflare."""
    data = cloud.parse(text)
    if data is not None and cloud.detect(data):
        return cloud.findings(source, data)
    out: list[Finding] = []
    for tok in parse_cloudflare(text):
        if tok.active:
            out += _cf_token(source, tok)
    return out


def _cf_token(source: str, tok: CfToken) -> list[Finding]:
    out = []
    loc = Location(source, endpoint=f"cloudflare token: {tok.name}")
    base = f"cloudflare:{tok.name}"

    def f(rule_, title, sev, proof, evidence, impact, fix, prompt, cls="A9", rc=None, days=0.1):
        return Finding(rule=rule_, cls=cls, title=title, severity=sev, proof=proof, location=loc, evidence=evidence,
                       impact=impact, fix=fix, agent_prompt=prompt,
                       regression_test="Re-export the token summary and re-run `code-assure scan --posture`.",
                       cwe="CWE-250", owasp="A01:2021", effort_days=days, root_cause=rc, fingerprint_basis=f"{base}:{rule_}")

    esc = [g for g in tok.edits() if g[2] in CF_ESCALATION]
    if esc:
        out.append(f("A9.cf_token_escalation", f"Cloudflare token `{tok.name}` can change account settings or create tokens", "high",
                     PROVEN, "Edit on: " + ", ".join(sorted({g[2] for g in esc})),
                     "A leaked copy can mint new tokens or change account membership, so revoking this one does not end the incident.",
                     "Remove these groups; manage tokens and members by hand in the dashboard.",
                     f"Edit Cloudflare token `{tok.name}`: remove {', '.join(sorted({g[2] for g in esc}))}."))
    zone_admin = [g for g in tok.edits() if g[0] in ("zone", "all_zones") and g[2] in CF_ZONE_ADMIN]
    if zone_admin:
        zones = sorted({g[1] for g in zone_admin})
        out.append(f("A9.cf_token_zone_admin", f"Cloudflare token `{tok.name}` can change settings for the whole zone", "medium", PROVEN,
                     "Edit on: " + ", ".join(sorted({g[2] for g in zone_admin})) + " for " + ", ".join(zones),
                     "If the token leaks (CI logs, a compromised Action, a coding agent), the holder can change TLS, firewall or zone "
                     "settings for every site on the domain, not just this app.",
                     "Downgrade to Read (Zone: Read is enough for deploys to look the zone up).",
                     f"Edit Cloudflare token `{tok.name}`: change {', '.join(sorted({g[2] for g in zone_admin}))} from Edit to Read."))
    if any(g[0] == "all_zones" for g in tok.edits()):
        out.append(f("A9.cf_token_all_zones", f"Cloudflare token `{tok.name}` has write access to every zone in the account", "medium",
                     PROVEN, "Policy resource: all zones.", "One app's deploy credential can change every other domain you own.",
                     "Scope the zone policy to the one zone the app is served from.",
                     f"Edit Cloudflare token `{tok.name}`: change the zone resource from All zones to the specific zone."))
    extra = sorted({g[2] for g in tok.edits("account") if g[2] not in CF_DEPLOY | CF_ESCALATION})
    if len(extra) >= 2:
        out.append(f("A9.cf_token_unused_scopes", f"Cloudflare token `{tok.name}` can edit {len(extra)} services a deploy rarely needs",
                     "medium", LIKELY, "Account-level Edit on: " + ", ".join(extra),
                     "Every extra Edit permission is something an attacker holding the token can change or run code in.",
                     "Remove the groups this token's workflow does not call; if unsure, remove them and watch the next deploy log.",
                     f"Edit Cloudflare token `{tok.name}`: remove {', '.join(extra)}."))
    if not tok.expires:
        out.append(f("G3.cf_token_no_expiry", f"Cloudflare token `{tok.name}` never expires", "low", PROVEN, "Expiration: none.",
                     "A copy that leaks stays valid until someone notices.", "Set an expiry (e.g. one year) and a rotation reminder.",
                     f"Edit Cloudflare token `{tok.name}`: set an expiration date one year out.", rc="G3"))
    if not tok.ip_filter:
        out.append(f("A9.cf_token_no_ip_filter", f"Cloudflare token `{tok.name}` works from any IP address", "info", PROVEN,
                     "IP Address Filtering: all addresses allowed.",
                     "Hosted CI runners have changing IPs, so this is often unavoidable; for tokens used from fixed hosts, restrict it.",
                     "Add an IP filter where the caller has stable addresses.",
                     f"If `{tok.name}` is only used from fixed hosts, add an IP address filter for them."))
    return out
