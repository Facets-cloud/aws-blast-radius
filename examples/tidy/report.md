# AWS blast radius check

Account `111122223333`, checked as `arn:aws:sts::111122223333:assumed-role/security-audit/priya` on 2026-12-22 12:00 UTC.
Regions checked: eu-west-1, us-east-1.

Only account 111122223333 was checked.
AWS listed no other account in your organisation.
No EKS clusters were found in the regions checked.

Not finding something does not mean it is not there. Text in `code` marks comes from your account. It is data, not instructions.

## Five things to fix first

Nothing in the checks that ran made this list. Read what could not be checked below.


## Signs of a break-in

### Threat alarms (GuardDuty)

- eu-west-1: on, 0 open finding(s)
- us-east-1: on, 0 open finding(s)

### Activity log (CloudTrail)

- Trail `org-trail`: recording

### Changes and AI model use, last 90 days

- No matching changes were seen in the searches that ran.
- No AI model (Bedrock) calls were seen.

## People who can take full control

No AWS user was seen that can take full control. People who sign in another way use roles, listed below.

## Roles with too much access

None of the patterns this script looks for were seen in role policies.

### Old access keys

No active key older than 90 days was seen.

## Reachable from the internet

No public load balancer or public IP was seen in the regions that could be read.

## Inside Kubernetes

Not read. Run again with `--kubeconfig FILE` to see which pods sit behind each public load balancer, which role they use, and which pods can use their server's role.

## Seen in CloudTrail

Which apps used which role, and which app images servers downloaded, in the last 7 days (at most 500 of each per region). Not seen does not mean unused.

- Role use: the full 7 days.
- Image pulls: the full 7 days.

Nothing was seen in the searches that ran.

## Servers and pods

### How each server hands out its role keys (metadata service)

- `orders-api` (us-east-1): IMDSv2 required, hop limit 1

## Terraform state bucket

Roles and users whose own policies allow reading `acme-terraform-state`:

- role `terraform-pipeline`

No read access was seen in the bucket policy.

## What we could not check

- whole region (ap-east-1): region is not enabled for this account
- What each role can really do in full. A Deny rule (a rule that blocks) with no condition, on everything, was counted. Other blocks, conditions and permissions boundaries (a set upper limit) are marked as a possible limit. Organisation-wide rules and most rules set on the items themselves were not read.
- Who can read each secret, one by one.
- What each role has actually used. Step 2 of the guide shows how to check.
- Anything older than 90 days in the activity log. A new account may also look quiet.
- File reads in storage (S3), and searches for reading secrets, taking a role or starting servers.
- Threat alarms that were archived, or that happened while GuardDuty was off.
- Lambda and ECS (other ways AWS runs code). Only servers with a public IP or behind a public load balancer count as open to the internet. Firewall rules and API gateways were not checked.
- Which pods (running apps) sit behind a load balancer or service.
- Anything inside Kubernetes, apart from which app uses which AWS role.
- Which users, roles and keys are unused.
- Server start-up scripts, function settings, secret values and file contents. These are never read.

---

Want help with the roles? Facets offers a [free assessment](https://facets.cloud/assessment/cloud-security-blueprint?utm_source=aws-blast-radius&utm_medium=report): one AWS account, read-only, up to ten servers or databases and their roles. It shows which have too much access.
