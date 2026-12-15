# Security policy

## Reporting a vulnerability in code-assure

Please **don't open a public issue.** Use GitHub's **private vulnerability reporting**: Security tab → "Report a vulnerability". We aim to acknowledge within 3 working days and to agree a fix and disclosure date with you.

In scope: the scanner (e.g. a crafted repo that makes it execute code, leak a secret in clear, or crash so that findings are hidden), the web app (e.g. a crafted report that runs script), the GitHub Action, the skills and plugin, and the published self-audit.

## Findings *about other projects*

code-assure finds vulnerabilities in other people's code. If you find one in a project you don't own:
* Report it privately to that project (their SECURITY.md or private reporting), not in public issues, including ours.
* Never use a discovered secret beyond confirming it's live, and tell the owner to rotate it.
* Never actively test systems you aren't authorised to test.

## Our own posture

Every release publishes code-assure's self-audit in [`reports/`](reports/). A proven Critical or High in our own code is fixed before that release's report is published.
