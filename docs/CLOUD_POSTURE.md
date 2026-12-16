# Cloud posture from your own exports

code-assure can assess how your GCP, AWS or Azure account is set up without ever touching it. You run a few
read-only CLI commands, save the JSON, and pass the files with `--posture`:

```sh
code-assure scan . --posture project-iam.json --posture firewall.json --posture sa-keys.json -o report.json
```

* **Nothing calls your cloud.** code-assure reads the files you give it and nothing else. Each file is recognised
  from its shape, so names and order don't matter.
* **No secrets go in.** These commands return role names, policy documents, firewall rules and key *metadata*
  (ids and dates), never key material. Don't add files that contain keys, passwords or connection strings.
* **Read-only permissions are enough** to run them (e.g. GCP `roles/iam.securityReviewer` + `roles/compute.networkViewer`,
  AWS `SecurityAudit`, Azure `Reader`).
* The results get a **Cloud** focus score and count in the main grade. Only the exports you pass are assessed: the
  report says so under "not covered".
* Exports describe your infrastructure. Keep them out of public repositories, and don't commit them next to the code.

Any one file works on its own; the more you pass, the fuller the picture.

## GCP

| What | Command | Rules |
|---|---|---|
| Project IAM | `gcloud projects get-iam-policy PROJECT --format=json > project-iam.json` | admin service identities, public grants, Data Access audit logs |
| Bucket IAM (per bucket) | `gcloud storage buckets get-iam-policy gs://BUCKET --format=json > bucket-BUCKET.json` | public buckets |
| Firewall rules | `gcloud compute firewall-rules list --format=json > firewall.json` | open admin/database ports |
| Service-account keys (per account) | `gcloud iam service-accounts keys list --iam-account SA_EMAIL --format=json > sa-keys.json` | long-lived JSON keys (use Workload Identity Federation) |

## AWS

| What | Command | Rules |
|---|---|---|
| All IAM (roles, users, groups, policies) | `aws iam get-account-authorization-details --output json > iam.json` | admin identities, roles anyone or any GitHub repo can assume |
| One policy | `aws iam get-policy-version --policy-arn ARN --version-id v1 --output json > policy.json` | wildcard admin policy |
| Bucket policy (per bucket) | `aws s3api get-bucket-policy --bucket BUCKET --output json > BUCKET-policy.json` | public buckets |
| Account Block Public Access | `aws s3control get-public-access-block --account-id ACCOUNT --output json > s3-pab.json` | public access not blocked |
| Security groups | `aws ec2 describe-security-groups --output json > sgs.json` (per region) | open admin/database ports |
| Access keys (per user) | `aws iam list-access-keys --user-name USER --output json > keys-USER.json` | keys older than 90 days |
| CloudTrail | `aws cloudtrail describe-trails --output json > trails.json` | no trail, or not multi-region |

Access key ids are identifiers, not secrets, but code-assure still never repeats them in a report.

## Azure

| What | Command | Rules |
|---|---|---|
| Role assignments | `az role assignment list --all --include-inherited --output json > roles.json` | service principals that own a subscription or management group |
| Network security groups | `az network nsg list --output json > nsgs.json` | open admin/database ports |
| Storage accounts | `az storage account list --output json > storage.json` | public blob access allowed, plain HTTP, old TLS |
| App credentials (per app) | `az ad app credential list --id APP_ID --output json > APP-creds.json` | client secrets valid over a year (use federated credentials) |

## What the rules mean

The rule table is in [TAXONOMY.md](TAXONOMY.md#cloud-posture-from-owner-exports). Configuration facts are
**proven**, but most are Medium or below: an over-privileged identity or an open port is a risk, not a breach.
A public bucket is **likely** High, capped at Medium until someone confirms the data in it is private. The proven
Highs are AWS roles that any AWS account, or any GitHub repository's workflow, can assume: the trust policy
itself is the way in.

Not assessed from exports: effective permissions across overlapping policies, SCPs and permission boundaries,
resources you didn't export, and anything at runtime.
