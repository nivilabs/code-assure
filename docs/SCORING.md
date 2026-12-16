# How scores work

Every app starts at **100** and loses points for what the assessment finds. The score is a pure function of the findings, so the same code always gets the same score, and every report lists where the points went (`grade_drivers`).

## 1. Each finding costs severity × confidence

| Severity | Proven ×1 | Likely ×0.6 | Hypothesis ×0.25 |
|---|---:|---:|---:|
| Critical | 30 | 18 | 7.5 |
| High | 15 | 9 | 3.75 |
| Medium | 4 | 2.4 | 1 |
| Low | 1 | 0.6 | 0.25 |

## 2. Two limits

* All **Low** findings together cost at most **8** points, so seventy hygiene items never outweigh one real hole.
* Each **missing governance control** costs **2** points: threat model, SBOM, AI provenance, secrets manager, CODEOWNERS review gate, security contact, audit log, security tests.

## 3. Grade from the score

| A | B | C | D | F |
|---|---|---|---|---|
| ≥ 90 | 80–89 | 68–79 | 50–67 | < 50 |

**Caps:** a PROVEN Critical caps the grade at D, and a PROVEN High caps it at C, whatever the score. Only proven findings can cap a grade.

## 4. Worked example

```
100
 − 15.4  five Medium: three proven (4 each), one likely (2.4), one hypothesis (1)
 −  8    seventy-four Low, capped at 8
 −  6    three missing controls (SBOM, CODEOWNERS, security contact) × 2
 = 70.6 → 71 → C
```

A repo with no findings at all can still score 84 (B) if eight governance controls are missing: the score measures process as well as code.

## 5. Focus scores

A report can also carry **focus scores** for one area:

* **Pipeline:** how hard it is to get malicious code to production through CI/CD (script injection, dangerous triggers, token scope, action pinning, long-lived cloud keys, deploy gates, release provenance, signing material).
* **Supply chain:** the code you depend on (known vulnerabilities, look-alike names, install scripts, pinning, licences, updates).
* **Agentic AI:** how safely the product's AI agents are built (controls AG1–AG11 in [TAXONOMY.md](TAXONOMY.md)). Shown only when the repository contains agents. A proven Critical or High agentic finding caps the main grade like any other.
* **Payments:** how safely the product takes money (the S7 pack). Shown only when the code imports a payment SDK.
* **Cloud:** how the cloud account is set up (admin identities, role trust, public storage, open ports, long-lived keys, audit logs). Shown only when you pass GCP, AWS or Azure exports with `--posture` ([CLOUD_POSTURE.md](CLOUD_POSTURE.md)).

A known vulnerability in an installed version is LIKELY, not PROVEN: the version is proven present, but whether your app reaches the vulnerable code isn't, so it is capped at Medium until proven. The formula is the same, applied only to that area's findings and without governance gaps, and the same caps apply. A focus score **explains** part of the grade; it is not added to it, because those findings already count once in the main score. It is "not applicable" when the area doesn't exist (no CI workflows).

The numbers live in `scanner/code_assure/grade.py`. The web app's explainer is tested against that file, so the two can't drift apart. Weights are v0 and will be calibrated with real-world reports.
