# AWS blast radius check

This checks one AWS account for the risks described in the guide [How to reduce your AWS blast radius without breaking production](https://facets.cloud/blog/reduce-aws-blast-radius). Your "blast radius" is everything an attacker can reach if they get into one of your apps.

It only reads settings and logs. It changes nothing.

You get a dashboard, `report.html`, that opens in your browser with no network access:

![The dashboard for a made-up account: a line about a possible break-in, then the things to fix first, each with its numbers](docs/report.png)

**See a sample:** [`examples/breakin/report.html`](examples/breakin/report.html), written by the script from a made-up account. GitHub shows only the source of an HTML file, so download it and open it in a browser. The same findings as text: [`examples/breakin/report.md`](examples/breakin/report.md).

## What the report covers

People and roles that can take full control of the account come first. That means `*` or `iam:*` on every resource, or a permission that lets them make themselves admin, such as attaching a policy. Where a Deny rule, a condition or a permissions boundary might limit a right, the report says so and counts it separately.

1. Signs that someone is already in: new users and keys, role changes, turned-off logging, Bedrock (AWS AI model) use, and GuardDuty (the AWS threat detection service) in each region.
2. IAM users who can take full control, directly or through a group, and roles with too much access.
3. What can be reached from the internet: public load balancers (classic, application and network), named after the Kubernetes service or ingress where AWS tags show it, and servers with a public IP. The dashboard's "What is reachable" tab has three views: what is open to the internet, apps (service accounts) with their role, what it can do and when the role was last used, and servers. The role's last use comes from IAM (up to 400 days) and is the role's, not one app's. AWS does not show whether an open service reaches an app. From CloudTrail, for the last 7 days only, it also shows which service account took which role and which images each running server pulled.
   Also EC2 and EKS metadata service settings, and pod roles where AWS shows them.
4. Which roles can read your Terraform state bucket, if you name it. Also roles whose trust rules name an EKS server role: pods on those servers may be able to take them, for example with kube2iam. This needs no Kubernetes access.
5. What to fix first. Something is suggested only when this account's own data makes it matter, with what was seen and the attack it assumes. For example, threat alarms are suggested only for regions where servers run or where calls were already refused. `report.md` names up to five; the dashboard lists them all, with the rows behind each and how to fix it.

### Optional: look inside Kubernetes

Without this, the report cannot say which pods (running apps) sit behind a public load balancer. If you give it a kubeconfig file, it also reports:

- public load balancer, then pods, then their service account, then its AWS role (through IAM roles for service accounts or EKS Pod Identity)
- likely paths from the internet to a role that can do harm. Open does not mean breakable
- pods that can use their server's (node's) role, because of host network, the hop limit or the old metadata version
- roles that kube2iam or kiam give to pods through the `iam.amazonaws.com/role` annotation
- public load balancers with no pods behind them, which you can check and remove

A likely path is the first thing on the dashboard, with the app and the role named.

An account can have many clusters. Repeat `--kubeconfig` for more files, and one file may hold many contexts. Each context is matched to its cluster by the API address. The start screen lists every EKS cluster: will be read, refused, not reached or no kubeconfig. The report names the clusters that were not read, and never says no path was found for them.

Make a separate file for this. Your own `~/.kube/config` is refused and nothing is written to it:

```bash
aws eks update-kubeconfig --name CLUSTER --region REGION --profile NAME --kubeconfig ./scan-kubeconfig
python3 skills/aws-blast-radius/scripts/scan.py --profile NAME --kubeconfig ./scan-kubeconfig
```

It needs `kubectl`, and an identity the cluster lets list these four things. Before the scan, the start screen shows whether access works for each cluster, and a warning if the kubeconfig can also change things (asked with `kubectl auth can-i`). The only reads are `kubectl get` of `services`, `ingresses`, `pods` and `serviceaccounts`, in all namespaces. It never reads secrets or config maps. The answers can contain environment values and annotations; the script keeps only names, pod labels, service selectors, load balancer addresses, node names, the host network setting, the roles named on pods and service accounts, and three kube2iam or kiam settings, and saves no environment values. It only reads a cluster whose API address matches an EKS cluster of the scanned account. It grants no access and changes nothing.

Joins are exact: a load balancer is matched by the address Kubernetes reports on a service or ingress, a server by the pod's node name. Nothing is matched by look-alike names.

It checks one account. At the top it says if no EC2 servers or EKS clusters were found, and names the other accounts in your AWS organisation that were not checked, if your identity may list them.

The report says "this may be a break-in" at the top for a high severity GuardDuty finding, for logging or GuardDuty being turned off, or for one identity being refused AI model calls in three or more regions. Each can have an innocent reason, and a break-in can happen without any of them. The dashboard shows this in red, with the date it counts changes from. That date is 7 days before the earliest sign, worked out on every run. Anything created or changed from then on counts, and so does anything a flagged identity or a flagged address created or changed at any time in the 90 days searched. Older changes by others are only listed in Activity. It shows one quiet line only when every access key behind the signs is inactive or deleted, nothing counted was found, and the search finished. An attacker may have been in earlier than the first sign, so check the older changes too.

The search covers new or changed users, keys, sign-in passwords, roles and policies by anyone. Other things a flagged identity created or changed are seen only from a day before its first sign to a day after its last.

For each identity behind such a sign, it also lists what else that identity did around the same time (what worked, then what was refused) and whether its access keys are still active.

Large accounts are read page by page. A page that fails does not stop the check: the report lists exactly what was not read. It reads up to 500 CloudTrail results for each event type in each region.

It also lists what it could not check. A short report does not mean the account is safe.

## Who sees your data

- The script runs on your machine and writes `report.html`, `report.md` and `report.json` there, readable only by you. Nothing is sent to Facets and there is no telemetry.
- The report links to our guide and our free assessment. If you click one, the address tells our website that you came from a report. It is the same for everyone and holds nothing about you or your account.
- **If an AI tool runs it for you, that tool reads your role names and findings.** They go to the company that runs the model. If you do not want that, run the script yourself (below).
- The report lists weak spots. Keep it private.

It never reads secret values, parameter values, S3 files, EC2 user data or Lambda environment variables.

## You need

- Python 3.9 or later (no extra packages)
- The AWS CLI version 2, signed in to the account

## Run it without an AI tool

```bash
git clone https://github.com/Facets-cloud/aws-blast-radius.git
cd aws-blast-radius
python3 skills/aws-blast-radius/scripts/scan.py --profile NAME --state-bucket BUCKET
```

It shows the account ID, identity and regions and the EKS clusters, then asks you to type the account ID before it scans. Leave out `--state-bucket` if you do not have one.

## Run it with Claude Code or Codex

Both install it from the [Facets marketplace](https://github.com/Facets-cloud/facets-marketplace).

In Claude Code:

```text
/plugin marketplace add Facets-cloud/facets-marketplace
/plugin install aws-blast-radius@facets
```

In Codex:

```sh
codex plugin marketplace add Facets-cloud/facets-marketplace
codex plugin add aws-blast-radius@facets
```

Then ask in your own words. Three examples:

- "Check my AWS account for blast radius risks. Use the profile `staging-readonly`."
- "Has someone broken into this AWS account? Check the last 90 days, only in us-east-1."
- "Which roles can read our Terraform state bucket `example-state`, and what should we fix first?"

Each one runs the same check. The AI tool shows you the account ID and waits for your yes before it scans.

## Use a read-only role

[`iam-policy.json`](skills/aws-blast-radius/references/iam-policy.json) is read-only, and it lists exactly the calls the script makes. The one other call, `sts get-caller-identity`, needs no permission. The script refuses to make any call that is not on its own list. `eks:DescribeCluster` is used only with `--kubeconfig`. Replace `YOUR-STATE-BUCKET`, or remove that statement if you have no state bucket. Then create a role with it. `trust.json` says who may use the role; write it for your own sign-in setup.

```bash
aws iam create-role --role-name blast-radius-check --assume-role-policy-document file://trust.json
aws iam put-role-policy --role-name blast-radius-check --policy-name blast-radius-check \
  --policy-document file://skills/aws-blast-radius/references/iam-policy.json
```

## Limits

- The read-only policy and the Terraform state bucket check have been tested on made-up data and on a real account.
- It does not work out full effective access. A Deny rule with no condition on every resource removes a right. Other Deny rules, conditions and permissions boundaries are only marked as a possible limit. Service control policies are not read, and AWS's policy simulator is not used.
- It does not say who can read each secret, does not read Lambda or ECS, and does not look for unused users, roles or keys.
- CloudTrail Event history covers 90 days and does not include data events such as S3 file reads.
- It does not check who can reach a server through firewall rules. It looks inside Kubernetes only with `--kubeconfig`, and then not at network policies, service mesh rules or other gateway objects (for example Gateway API or Istio).
- It works in the standard AWS partition. China and GovCloud were not tried.
- A missing permission, a result limit or a disabled region is listed as not checked.

## Examples

[`examples/`](examples) holds reports from three made-up accounts: tidy, risky, and one with signs of a break-in. The script writes them; do not edit them by hand. After changing the script, rebuild them with one command (a test fails if they are stale):

```bash
python3 examples/build.py
```

## Tests

```bash
python3 -m pytest
```

The tests use a fake AWS CLI and made-up data. They never call AWS.

## Help

Ask a question or report a problem in [GitHub issues](https://github.com/Facets-cloud/aws-blast-radius/issues). Do not paste anything from a real account.

- **"Unable to locate credentials" or an expired session:** sign in again with the AWS CLI, then run the check again.
- **Many "not checked" lines:** the role is missing some read permissions. Use [`iam-policy.json`](skills/aws-blast-radius/references/iam-policy.json).
- **It takes long:** limit the regions, for example `--regions us-east-1,eu-west-1`.

## Security

To report a security problem, see [SECURITY.md](SECURITY.md).

## Licence

Apache 2.0, Copyright 2026 Facets Cloud. See [LICENSE](LICENSE).
