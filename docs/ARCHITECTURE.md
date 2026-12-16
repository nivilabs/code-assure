# Architecture

```mermaid
flowchart LR
  R[(Git repository<br/>tracked files only)] --> L1
  X[(Owner exports<br/>Cloudflare token summary,<br/>GCP / AWS / Azure CLI JSON)] --> L1
  subgraph ENGINE["scanner/code_assure (Python, stdlib only)"]
    L1["L1 rules<br/>rules.py · hosting.py · cloud.py · pipeline.py · deps.py · gaps.py"] --> V["verifier.py<br/>proof gate + stable IDs"]
    V --> RC["rootcause.py<br/>cluster by cause"]
    RC --> G["grade.py<br/>score · grade · verdict · roadmap · compliance"]
  end
  G --> J[report.json<br/>schema nivi-assure/report@1]
  G --> M[report.md]
  G --> S[report.sarif]
  J --> APP["app/ (Flutter)<br/>report viewer · portfolio dashboard<br/>read in browser memory only"]
  S --> GH[GitHub code scanning]
  J --> AG["skills/ · coding agents<br/>explain · fix as PRs"]
```

* **L1 (here, free):** deterministic rules over git-tracked files and owner-made exports.
  Facts about the code or configuration are PROVEN; claims about how the deployed system behaves are LIKELY or HYPOTHESIS.
* **L2 (planned):** AI reasoning that rebuilds the architecture and *proposes* business-logic findings. It can never set a severity.
* **L3 (not in this repo):** authorised, sandboxed probes against a live system that turn LIKELY into PROVEN (e.g. a cross-tenant canary read). This needs written authorisation and ownership verification, so it's offered as a service, not shipped as a tool.

The verifier always runs last. No layer can bypass it.

## Report schema: `nivi-assure/report@1`

The JSON report is the contract between the scanner, the web app, SARIF and agents. The schema id keeps its original name for compatibility. A field change must land in `scanner/code_assure/model.py`, `app/lib/models/report.dart` and this table together.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | Always `nivi-assure/report@1`; the web app refuses anything else |
| `app` | object | `name`, `target`, `commit`, `stack[]` |
| `assessed_at` | ISO-8601 | UTC |
| `engine` | object | `name`, `version`, `layers[]` (L1/L2/L3), `rules`, `analyzer_errors[]` (a broken analyzer is reported, never silent) |
| `grade`, `score`, `grade_drivers[]` | | see [SCORING.md](SCORING.md) |
| `verdict` | object | `ship`, `headline`, `proven_severe`, `unconfirmed_severe`, `path_to_b{effort_days, finding_ids}`, optional `decisions[]` |
| `counts` | object | per severity |
| `root_causes[]` | object | `id` (A*/G*), `title`, `explanation`, `worst_severity`, `finding_ids[]`, `proven_count`, `related_gaps[]`, `effort_days` |
| `findings[]` | object | `id` (stable across scans: `CA-<class>-<hash>`; reports before v0.3 used `NA-` with the same hash, and re-test treats both as the same finding), `rule`, `class`, `title`, `severity`, `proposed_severity`, `proof`, `location{file,line,endpoint,context}`, `evidence` (secrets redacted), `impact`, `fix`, `agent_prompt`, `regression_test`, `cwe`, `owasp`, `effort_days`, `root_cause`, `category`, `ticket`. Since v0.3: `category` is a reader bucket (`trust`, `access`, `secrets`, `supply_chain`, `pipeline`, `ai_agents`, `business_logic`, `resilience`, `governance`; [TAXONOMY.md](TAXONOMY.md#categories)); `location.context` is `{start, lines[]}`, up to 5 lines either side, every line scrubbed of anything credential-shaped, and null for secret findings; `ticket` is `{repo, number, url}` of the GitHub issue the ticketer filed for it, or null |
| `gaps[]` | object | `id`, `title`, `present`, `evidence`, `why_it_matters` |
| `roadmap` | object | `"30"`, `"60"`, `"90"` → string lists |
| `compliance[]` | object | `framework`, `control`, `status` (`gap` / `no_l1_findings`, never "pass"), `finding_ids[]` |
| `coverage` | object | `files_scanned`, `git_tracked_only`, `layers_run[]`, `not_covered[]` (what was **not** checked, stated explicitly), `posture_sources[]`, `dependencies{total, direct, by_ecosystem, lockfiles[], online, vulnerability_checked, source_scanned[]}` (since v0.2) |
| `strengths[]` | strings | what's working well |
| `subscores[]` | object | focus scores over one area: `id` (e.g. `pipeline`), `title`, `explanation`, `applicable`, `score`/`grade` (null when not applicable), `finding_ids[]`. Same formula as the main score over that area's findings, without gaps; they explain the grade and are not added to it. Since v0.2 |
| `architecture` | object \| null | L2 output: `summary`, `components[]`, `flows[]`, `target_state[]` |
| `retest` | object \| null | `previous_grade`, `fixed[]`, `still_open[]`, `new[]`, `regressed[]` |

## Security of code-assure itself

* The scanner reads target files as text. It never imports, executes or `eval`s them, and treats any instruction-like text inside them as data.
* Discovered secrets are stored only as a prefix plus a hash (`repo.redact()`), in JSON, Markdown and SARIF alike.
* The scanner has no runtime dependencies, so it adds no supply-chain risk to the repos it scans.
* It makes no network calls unless run with `--online`, which sends package names and versions (never code) to OSV.dev and the public registries. Package source for the tier-2 scan is downloaded only from registry.npmjs.org and files.pythonhosted.org, whatever URL a lockfile names, and read in memory: never extracted, imported or run.
* The web app has no backend: reports are read in browser memory and never uploaded.
