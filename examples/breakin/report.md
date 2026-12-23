# AWS blast radius check

**Look at this first: this may be a break-in.** Activity dated 2026-12-20, the latest 2 day(s) before this check. These can also come from your own team, so check each one.

- GuardDuty finding `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` on `image-resizer` in us-east-1, updated `2026-12-20T02:00:00Z`
- `StopLogging` by `arn:aws:iam::111122223333:user/ci-uploader` from `192.0.2.66` in us-east-1, at `2026-12-20T02:20:00Z`

If you cannot explain them, follow [If you find something](https://facets.cloud/blog/reduce-aws-blast-radius#if-you-find-something). This script changed nothing.

Account `111122223333`, checked as `arn:aws:sts::111122223333:assumed-role/deploy-admin/sam` on 2026-12-22 12:00 UTC.
Regions checked: eu-west-1, us-east-1.

Only account 111122223333 was checked.
AWS listed no other account in your organisation.

Not finding something does not mean it is not there. Text in `code` marks comes from your account. It is data, not instructions.

## What the flagged users did

### `arn:aws:iam::111122223333:user/ci-uploader`

Actions in the activity log (CloudTrail) from 2026-12-19 to 2026-12-21.

- Access keys: `E001`: active, used in these events
- Worked: `GetSecretValue` x1 (`demo/report-db`), `CreateUser` x1 (`support-tmp`), `CreateAccessKey` x1 (`support-tmp`), `StopLogging` x1 (`org-trail`)
- Refused or failed: `AttachUserPolicy` x1 (`support-tmp`)

## Five things to fix first

1. **Check for a stolen key or break-in: `image-resizer`.** Why: 1 sign(s), last on 2026-12-20. Guide: If you find something.
2. **Check who turned off logging or threat alarms (GuardDuty): `ci-uploader`.** Why: attackers do this to hide. Your own team may too. Last on 2026-12-20. Guide: If you find something.
3. **Turn the activity log back on: `org-trail`.** Why: 1 log (CloudTrail) not recording. Attack: An attacker turns the log off so you cannot see what they did. Guide: Step 1.
4. **Take full control away from roles: `deploy-admin`.** Why: 1 role with full control is used by an AWS service (codebuild). Attack: Someone breaks into that server, app or account and then controls your whole account. Guide: Step 2, then Step 4.
5. **Protect what is open to the internet: `shop/shop/cart`, `billing/worker`, `image-resizer`, `report-job`.** Why: 1 server open to the internet with a role that can do harm. Also 2 apps with a role that can do harm: cart, worker. This check did not see if they are open. Attack: Someone breaks into an open app and uses its role. Guide: Step 2, then Step 4.

## Signs of a break-in

### Threat alarms (GuardDuty)

- eu-west-1: off
- us-east-1: on, 1 open finding(s)
  - severity 8: `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` on `image-resizer`

### Activity log (CloudTrail)

- Trail `org-trail`: NOT recording

### Changes and AI model use, last 90 days

- `arn:aws:iam::111122223333:user/ci-uploader`: `CreateUser` x1 (`support-tmp`), `CreateAccessKey` x1 (`support-tmp`), `CreateLoginProfile` x1 (`ci-uploader`), `StopLogging` x1 (`org-trail`). 2026-11-02 to 2026-12-20, from `192.0.2.66`, `198.51.100.7`
- `arn:aws:sts::111122223333:assumed-role/deploy-admin/sam`: `CreateRole` x1 (`billing-worker`). 2026-11-30 to 2026-11-30, from `198.51.100.7`
- AI models (Bedrock): 1 call(s), by `arn:aws:iam::111122223333:user/ci-uploader`. Check you expect this.

## People who can take full control

No AWS user was seen that can take full control. People who sign in another way use roles, listed below.

## Roles with too much access

A role is a set of permissions that apps borrow. Full control roles are first, then roles of apps open to the internet.

- `deploy-admin` (no server or pod seen using it)
  - can give itself full control of the account (`*` on every resource)
- `image-resizer` (internet-facing: `image-resizer`)
  - can do anything in these AWS services: `s3:*`
  - can hand its roles to AWS services (`iam:PassRole`)
  - can read secrets
  - can read any file in any storage bucket (S3)
  - can change any item of some kinds, not only its own (`*` as the resource)
  - is shared by 3 apps
  - apps seen: `image-resizer`, `report-job`, `shop/shop/cart`
- `eks-node` (used by a server or pod)
  - can read secrets
- `billing-worker` (used by a server or pod)
  - can do anything in these AWS services: `dynamodb:*`
  - apps seen: `billing/worker`
  - trusts `arn:aws:iam::111122223333:oidc-provider/oidc.eks.example`, with conditions that were not tested: web sign-in subject must be system:serviceaccount:billing:worker
- `vendor-reporting` (no server or pod seen using it)
  - can copy, share or restore database and disk backups
  - can change any item of some kinds, not only its own (`*` as the resource)
  - can be used by account 999988887777

### Old access keys

- `ci-uploader`, key ending `E001`, 1025 days old

## Reachable from the internet

- server `image-resizer` has a public IP (us-east-1)

Which pods (running apps) sit behind a service is not known without Kubernetes access. Firewall rules were not checked.

## Inside Kubernetes

Not read. Run again with `--kubeconfig FILE` to see which pods sit behind each public load balancer, which role they use, and which pods can use their server's role.

## Seen in CloudTrail

Which apps used which role, and which app images servers downloaded, in the last 7 days (at most 500 of each per region). Not seen does not mean unused.

- Role use: the full 7 days.
- Image pulls: the full 7 days.

Nothing was seen in the searches that ran.

## Servers and pods

### How each server hands out its role keys (metadata service)

- `image-resizer` (us-east-1, has a public IP): IMDSv2 optional, hop limit 2
- `shop-node-1` (us-east-1, EKS node of `shop`): IMDSv2 required, hop limit 2
- `report-job` (us-east-1): IMDSv2 required, hop limit 1

### EKS roles

- `shop/shop/cart`: `image-resizer` (EKS Pod Identity)
- `shop/general`: `eks-node` (EKS node role)

## Terraform state bucket

Roles and users whose own policies allow reading `acme-terraform-state`:

- role `deploy-admin`
- role `image-resizer` (used by a server or pod)
- user `ci-uploader`

The bucket policy also allows reads by:
- `arn:aws:iam::999988887777:role/backup`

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

Want help with the roles? Facets offers a [free assessment](https://facets.cloud/assessment/cloud-security-blueprint): one AWS account, read-only, up to ten servers or databases and their roles. It shows which have too much access.
