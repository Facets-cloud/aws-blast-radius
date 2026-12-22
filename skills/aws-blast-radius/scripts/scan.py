#!/usr/bin/env python3
"""Read-only check of one AWS account for blast radius risks.

Needs Python 3.9 or later and the AWS CLI. Every AWS call goes through Aws.call,
which refuses anything that is not listed in ALLOWED.
"""
import argparse
import datetime
import fnmatch
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse

# (AWS CLI service, operation) -> IAM action it needs. All of these only read
# settings and logs. None returns a secret value or a file's contents.
ALLOWED = {
    ("sts", "get-caller-identity"): None,  # AWS needs no permission for this one
    ("ec2", "describe-regions"): "ec2:DescribeRegions",
    ("ec2", "describe-instances"): "ec2:DescribeInstances",
    ("elbv2", "describe-load-balancers"): "elasticloadbalancing:DescribeLoadBalancers",
    ("elbv2", "describe-target-groups"): "elasticloadbalancing:DescribeTargetGroups",
    ("elbv2", "describe-target-health"): "elasticloadbalancing:DescribeTargetHealth",
    ("iam", "get-account-authorization-details"): "iam:GetAccountAuthorizationDetails",
    ("iam", "get-policy"): "iam:GetPolicy",
    ("iam", "get-policy-version"): "iam:GetPolicyVersion",
    ("iam", "list-access-keys"): "iam:ListAccessKeys",
    ("iam", "get-login-profile"): "iam:GetLoginProfile",
    ("cloudtrail", "lookup-events"): "cloudtrail:LookupEvents",
    ("cloudtrail", "describe-trails"): "cloudtrail:DescribeTrails",
    ("cloudtrail", "get-trail-status"): "cloudtrail:GetTrailStatus",
    ("guardduty", "list-detectors"): "guardduty:ListDetectors",
    ("guardduty", "get-detector"): "guardduty:GetDetector",
    ("guardduty", "list-findings"): "guardduty:ListFindings",
    ("guardduty", "get-findings"): "guardduty:GetFindings",
    ("eks", "list-clusters"): "eks:ListClusters",
    ("eks", "list-nodegroups"): "eks:ListNodegroups",
    ("eks", "describe-nodegroup"): "eks:DescribeNodegroup",
    ("eks", "list-pod-identity-associations"): "eks:ListPodIdentityAssociations",
    ("eks", "describe-pod-identity-association"): "eks:DescribePodIdentityAssociation",
    ("s3api", "get-bucket-policy"): "s3:GetBucketPolicy",
}

GUIDE = "https://facets.cloud/blog/reduce-aws-blast-radius"
ASSESSMENT = "https://facets.cloud/assessment/cloud-security-blueprint"
OLD_KEY_DAYS = 90
LOOKBACK_DAYS = 90
EVENT_PAGE = 50    # CloudTrail returns at most 50 events a page
EVENT_CAP = 500    # per event name and region, and per flagged identity
IAM_PAGE = 100
FINDING_LIMIT = 50
# Whole-service permissions are listed in this order, then the rest by name.
RISKY_SERVICES = ["iam", "sts", "organizations", "secretsmanager", "ssm", "kms", "s3", "lambda", "ec2",
                  "rds", "dynamodb", "eks", "cloudtrail", "guardduty"]
CHANGERS_SHOWN = 15
LIST_LIMIT = 2000
FLAGGED_LIMIT = 5

# CloudTrail writes IAM events in us-east-1 only.
IAM_EVENTS = ["CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile",
              "CreateRole", "UpdateAssumeRolePolicy", "AttachRolePolicy", "PutRolePolicy",
              "AttachUserPolicy", "PutUserPolicy"]
LOGGING_EVENTS = ["StopLogging", "DeleteTrail", "DeleteDetector"]
REGION_EVENTS = LOGGING_EVENTS + ["UpdateTrail", "PutEventSelectors", "UpdateDetector",
                                  "InvokeModel", "InvokeModelWithResponseStream",
                                  "Converse", "ConverseStream"]
# Shown first when listing what a flagged identity did.
NOTABLE_EVENTS = ["GetSecretValue", "BatchGetSecretValue", "GetDownloadUrlForLayer", "BatchGetImage",
                  "AssumeRole", "GetSessionToken", "RunInstances"] + IAM_EVENTS + LOGGING_EVENTS
BEDROCK_EVENTS = {"InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream"}


class NotAllowed(Exception):
    pass


def plain_reason(error_code, error_text, exit_code):
    """Why a call failed, in words. The error message itself is never copied."""
    if error_code:
        if error_code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return f"missing permission ({error_code})"
        if "Throttl" in error_code:
            return f"AWS rate limit, run again later ({error_code})"
        if "Expired" in error_code:
            return f"your AWS sign-in has expired ({error_code})"
        return f"AWS returned the error {error_code}"
    if "Could not connect" in error_text or "Connect timeout" in error_text:
        return "could not connect to AWS, check your network and the region"
    if "credentials" in error_text:
        return "no working AWS sign-in was found"
    return f"the AWS CLI stopped with exit code {exit_code} and did not say why"


def run_cli(argv):
    """The only place a process is started. Returns (exit code, stdout, stderr)."""
    env = dict(os.environ, AWS_PAGER="", AWS_RETRY_MODE="standard", AWS_MAX_ATTEMPTS="8")
    done = subprocess.run(["aws", *argv], env=env, capture_output=True, text=True, timeout=600)
    return done.returncode, done.stdout, done.stderr


class Aws:
    def __init__(self, profile=None):
        self.profile = profile
        self.not_checked = []

    def attempt(self, service, op, region, limit=None, **params):
        """Run one allowed read. Returns (answer, "", "") or (None, plain reason, error code)."""
        if (service, op) not in ALLOWED:
            raise NotAllowed(f"{service} {op} is not on the read-only list")
        argv = [service, op, "--output=json", f"--region={region}"]
        if self.profile:
            argv.append(f"--profile={self.profile}")
        for name, value in params.items():
            # The AWS CLI reads local files or URLs for values with these prefixes.
            if re.match(r"(?i)(fileb?|https?)://", str(value)):
                raise NotAllowed(f"refusing parameter value for {service} {op}")
            flag = f"--{name.replace('_', '-')}"
            argv.append(flag if value is True else f"{flag}={value}")
        if limit:
            argv.append(f"--max-items={limit}")
        for wait in (2, 4, 8, None):
            try:
                code, out, err = run_cli(argv)
            except FileNotFoundError:
                raise SystemExit("The AWS CLI (the `aws` command) is not installed.")
            except subprocess.TimeoutExpired:
                return None, "timed out", ""
            if code == 0:
                try:
                    return json.loads(out or "{}"), "", ""
                except ValueError:
                    return None, "the answer was cut off or could not be read", ""
            found = re.search(r"An error occurred \((\w[\w.]*)\)", err)
            error_code = found.group(1) if found else ""
            # The AWS CLI already retries. This waits longer if AWS is still throttling.
            if "Throttl" not in error_code or wait is None:
                return None, plain_reason(error_code, err, code), error_code
            time.sleep(wait)

    def call(self, service, op, region, limit=None, quiet=(), about="", **params):
        """Like attempt, but a failure or a cut-off list is recorded as not checked.

        quiet lists error codes that are a normal answer (for example "no such
        policy"); those return an empty dict.
        """
        label = f"{service} {op} {about}".strip()
        answer, reason, error_code = self.attempt(service, op, region, limit, **params)
        if answer is None:
            if error_code in quiet:
                return {}
            self.miss(label, region, reason)
        elif answer.get("NextToken"):
            self.miss(label, region, f"stopped at the limit of {limit} results, the rest were not read")
        return answer

    def miss(self, what, region, why):
        item = {"what": what, "region": region, "why": why}
        if item not in self.not_checked:
            self.not_checked.append(item)


def clean(value, length=120):
    """Make account text harmless: one line, no control characters, no backticks."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    return " ".join(text.replace("`", "'").split())[:length]


def code(value):
    """Text from the account, shown as inline code so Markdown and HTML stay inert."""
    return f"`{clean(value) or '-'}`"


def as_list(value):
    return value if isinstance(value, list) else [] if value is None else [value]


def document(value):
    if isinstance(value, str):
        value = json.loads(urllib.parse.unquote(value))
    return value or {}


def statements(doc):
    return as_list(document(doc).get("Statement"))


def role_name(arn):
    return arn.rsplit("/", 1)[-1] if arn else ""


def matches(pattern, action):
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


# ---------------------------------------------------------------- identity

def identity_statements(entry, policies, inline_key, groups=None):
    """All identity-policy statements of a role or user from the authorization details."""
    docs = [p["PolicyDocument"] for p in entry.get(inline_key, [])]
    attached = list(entry.get("AttachedManagedPolicies", []))
    for name in entry.get("GroupList", []):
        group = (groups or {}).get(name, {})
        docs += [p["PolicyDocument"] for p in group.get("GroupPolicyList", [])]
        attached += group.get("AttachedManagedPolicies", [])
    docs += [policies[a["PolicyArn"]] for a in attached if a["PolicyArn"] in policies]
    return [s for d in docs for s in statements(d)]


def progress(message):
    print(message, file=sys.stderr, flush=True)


def iam_pages(aws, kind, part):
    """One kind of IAM entry, page by page. A page that fails is asked for again in smaller parts."""
    items, marker, size = [], None, IAM_PAGE
    while True:
        asked = {"Filter": [kind], "MaxItems": size, **({"Marker": marker} if marker else {})}
        answer, reason, error_code = aws.attempt("iam", "get-account-authorization-details", "us-east-1",
                                                 no_paginate=True, cli_input_json=json.dumps(asked))
        if answer is None:
            if size > 1 and "AccessDenied" not in error_code:
                size = max(1, size // 4)
                continue
            return items, reason
        items += answer.get(part, [])
        progress(f"Reading IAM: {kind} list, {len(items)} so far")
        if not answer.get("IsTruncated"):
            return items, ""
        marker = answer["Marker"]


def read_policy(aws, arn):
    """One managed policy document. Returns (document, "") or (None, reason)."""
    policy, reason, _ = aws.attempt("iam", "get-policy", "us-east-1", policy_arn=arn)
    if policy is None:
        return None, reason
    version, reason, _ = aws.attempt("iam", "get-policy-version", "us-east-1", policy_arn=arn,
                                     version_id=policy.get("Policy", {}).get("DefaultVersionId", "v1"))
    if version is None:
        return None, reason
    return version.get("PolicyVersion", {}).get("Document", {}), ""


def read_iam(aws):
    """Returns None if nothing could be read."""
    lists, failed = {}, {}
    for kind, part in (("User", "UserDetailList"), ("Group", "GroupDetailList"), ("Role", "RoleDetailList"),
                       ("LocalManagedPolicy", "Policies"), ("AWSManagedPolicy", "Policies")):
        items, reason = iam_pages(aws, kind, part)
        lists.setdefault(part, []).extend(items)
        if reason:
            failed[kind] = reason
            # Policies that a failed list left out are read one by one below.
            if part != "Policies":
                after = f"stopped after {len(items)}: " if items else ""
                aws.miss(f"iam get-account-authorization-details ({kind} list)", "us-east-1", after + reason)
    if not any(lists.values()) and failed:
        return None
    details = lists
    policies = {}
    for policy in details.get("Policies", []):
        for version in policy.get("PolicyVersionList", []):
            if version.get("IsDefaultVersion"):
                policies[policy["Arn"]] = version["Document"]

    holders = [r for r in details["RoleDetailList"] if not r.get("Path", "").startswith("/aws-service-role/")]
    holders += details["UserDetailList"] + details["GroupDetailList"]
    wanted = sorted({a["PolicyArn"] for h in holders for a in h.get("AttachedManagedPolicies", [])}
                    - set(policies))
    unread = {}
    for number, arn in enumerate(wanted, 1):
        progress(f"Reading IAM: attached policy {number} of {len(wanted)}")
        found, reason = read_policy(aws, arn)
        if found is None:
            unread.setdefault(reason, []).append(arn)
        else:
            policies[arn] = found
    for reason, arns in unread.items():
        aws.miss(f"{len(arns)} attached policies: {names([role_name(a) for a in arns], 30)}", "us-east-1", reason)
    missing = {a for arns in unread.values() for a in arns}
    groups = {g["GroupName"]: g for g in details.get("GroupDetailList", [])}
    roles = {}
    for r in details.get("RoleDetailList", []):
        roles[r["RoleName"]] = {
            "arn": r["Arn"],
            "service_linked": r.get("Path", "").startswith("/aws-service-role/"),
            "statements": identity_statements(r, policies, "RolePolicyList"),
            "trust": statements(r.get("AssumeRolePolicyDocument")),
            "boundary": bool(r.get("PermissionsBoundary")),
            "instance_profiles": [p["InstanceProfileName"] for p in r.get("InstanceProfileList", [])],
            "unread": [a["PolicyName"] for a in r.get("AttachedManagedPolicies", []) if a["PolicyArn"] in missing],
        }
    users = {}
    for u in details.get("UserDetailList", []):
        users[u["UserName"]] = {
            "arn": u["Arn"], "created": u.get("CreateDate", ""),
            "statements": identity_statements(u, policies, "UserPolicyList", groups),
            "unread": [a["PolicyName"] for a in u.get("AttachedManagedPolicies", []) if a["PolicyArn"] in missing],
        }
    return {"roles": roles, "users": users,
            "roles_read": "none" if "Role" in failed and not roles else "partly" if "Role" in failed or missing
            else "all",
            "users_read": not ("User" in failed and not users)}


# Actions whose name starts with one of these change something.
WRITE_VERBS = ("add", "allocate", "apply", "associate", "attach", "authorize", "cancel", "change", "copy",
               "create", "delete", "deregister", "detach", "disable", "disassociate", "enable", "execute",
               "import", "invoke", "modify", "pass", "publish", "purge", "put", "reboot", "register",
               "release", "remove", "replace", "reset", "restore", "revoke", "rotate", "run", "send", "set",
               "start", "stop", "tag", "terminate", "untag", "update", "upload", "write")


def write_actions(statement_list):
    """Allowed actions that change something."""
    found = []
    for s in statement_list:
        if s.get("Effect") != "Allow":
            continue
        if "NotAction" in s:
            found.append("everything except a list (NotAction)")
        for action in as_list(s.get("Action")):
            verb = action.split(":")[-1].lower()
            if verb == "*" or verb.startswith(WRITE_VERBS):
                found.append(clean(action))
    return list(dict.fromkeys(found))


def write_ability(caller_arn, iam):
    """Write actions the caller has; [] if none were found; None if unknown.

    Deny rules, boundaries and SCPs are not applied.
    """
    if caller_arn.endswith(":root"):
        return ["everything (root user)"]
    if iam is None:
        return None
    found = re.search(r":assumed-role/([^/]+)/", caller_arn)
    if found:
        entry = iam["roles"].get(found.group(1))
    else:
        entry = iam["users"].get(role_name(caller_arn)) if ":user/" in caller_arn else None
    if entry is None:
        return None
    writes = write_actions(entry["statements"])
    return writes or (None if entry.get("unread") else [])


def preflight(aws, wanted):
    who = aws.call("sts", "get-caller-identity", "us-east-1")
    if who is None:
        raise SystemExit("Could not sign in to AWS. Check your profile or credentials.")
    listed = (aws.call("ec2", "describe-regions", "us-east-1", all_regions=True) or {}).get("Regions", [])
    enabled = sorted(r["RegionName"] for r in listed if r.get("OptInStatus") != "not-opted-in")
    disabled = sorted(r["RegionName"] for r in listed if r.get("OptInStatus") == "not-opted-in")
    if wanted:
        regions = wanted
        for r in enabled:
            if r not in wanted:
                aws.miss("whole region", r, "not in --regions")
    else:
        regions = enabled
    if not regions:
        raise SystemExit("Could not list regions. Give them with --regions us-east-1,eu-west-1")
    for r in disabled:
        aws.miss("whole region", r, "region is not enabled for this account")
    iam = read_iam(aws)
    return who, regions, iam, write_ability(who["Arn"], iam)


def show_preflight(who, regions, writes):
    print(f"Account:  {clean(who['Account'])}")
    print(f"Identity: {clean(who['Arn'], 300)}")
    print(f"Regions:  {', '.join(map(clean, regions))}")
    if writes:
        more = f" and {len(writes) - 3} more" if len(writes) > 3 else ""
        print(f"Warning:  this identity may be able to change things. It allows {', '.join(writes[:3])}{more}.\n"
              "          This script only reads, but a read-only role with the policy in "
              "references/iam-policy.json is better.")
    elif writes is None:
        print("Note:     could not tell whether this identity can change things. A read-only role with\n"
              "          the policy in references/iam-policy.json is the safest choice.")


# ---------------------------------------------------------------- collectors

def read_compute(aws, regions):
    instances, public_ids, pod_roles = [], set(), []
    for region in regions:
        answer = aws.call("ec2", "describe-instances", region, limit=LIST_LIMIT) or {}
        for reservation in answer.get("Reservations", []):
            for i in reservation.get("Instances", []):
                if i.get("State", {}).get("Name") in ("terminated", "shutting-down"):
                    continue
                # Only these fields are kept. User data is never requested.
                tags = {t["Key"]: t["Value"] for t in i.get("Tags", [])}
                cluster = tags.get("eks:cluster-name") or next(
                    (k.split("/", 1)[1] for k in tags if k.startswith("kubernetes.io/cluster/")), "")
                options = i.get("MetadataOptions", {})
                instances.append({
                    "id": clean(i["InstanceId"]), "region": region,
                    "name": clean(tags.get("Name", "")), "cluster": clean(cluster),
                    "group": clean(tags.get("aws:autoscaling:groupName")
                                   or tags.get("Name") or i["InstanceId"]),
                    "profile": role_name(i.get("IamInstanceProfile", {}).get("Arn", "")),
                    "public": bool(i.get("PublicIpAddress")),
                    "metadata_on": options.get("HttpEndpoint") != "disabled",
                    "tokens": clean(options.get("HttpTokens", "unknown")),
                    "hops": options.get("HttpPutResponseHopLimit"),
                })

        balancers = aws.call("elbv2", "describe-load-balancers", region, limit=LIST_LIMIT) or {}
        internet = {b["LoadBalancerArn"] for b in balancers.get("LoadBalancers", [])
                    if b.get("Scheme") == "internet-facing"}
        if internet:
            groups = aws.call("elbv2", "describe-target-groups", region, limit=LIST_LIMIT) or {}
            for group in groups.get("TargetGroups", []):
                if not internet & set(group.get("LoadBalancerArns", [])):
                    continue
                if group.get("TargetType") != "instance":
                    aws.miss("internet exposure", region,
                             "some internet-facing targets are pods, addresses or functions, "
                             "so their roles could not be identified")
                    continue
                health = aws.call("elbv2", "describe-target-health", region,
                                  target_group_arn=group["TargetGroupArn"]) or {}
                public_ids.update(d["Target"]["Id"] for d in health.get("TargetHealthDescriptions", []))

        clusters = aws.call("eks", "list-clusters", region, limit=LIST_LIMIT) or {}
        for cluster in clusters.get("clusters", []):
            found = aws.call("eks", "list-pod-identity-associations", region,
                             limit=LIST_LIMIT, cluster_name=cluster) or {}
            for item in found.get("associations", []):
                detail = aws.call("eks", "describe-pod-identity-association", region,
                                  cluster_name=cluster, association_id=item["associationId"])
                if detail:
                    a = detail["association"]
                    pod_roles.append({"role": role_name(a.get("roleArn")), "how": "EKS Pod Identity",
                                      "app": clean(f"{cluster}/{a.get('namespace')}/{a.get('serviceAccount')}")})
            nodegroups = aws.call("eks", "list-nodegroups", region,
                                  limit=LIST_LIMIT, cluster_name=cluster) or {}
            for name in nodegroups.get("nodegroups", []):
                detail = aws.call("eks", "describe-nodegroup", region,
                                  cluster_name=cluster, nodegroup_name=name)
                if detail:
                    pod_roles.append({"role": role_name(detail["nodegroup"].get("nodeRole")),
                                      "how": "EKS node role", "app": clean(f"{cluster}/{name}")})
    for i in instances:
        i["public"] = i["public"] or i["id"] in public_ids
    return instances, pod_roles


def long_term_key(key_id):
    """Last four characters of an access key. Temporary session keys are left out."""
    return clean(key_id[-4:]) if key_id.startswith("AKIA") else ""


def event_summary(event, region):
    """Keep a short fixed set of fields. The rest of a CloudTrail record is dropped."""
    record = json.loads(event.get("CloudTrailEvent") or "{}")
    params = record.get("requestParameters") or {}
    target = [clean(params[k]) for k in ("userName", "roleName", "policyArn", "policyName",
                                         "name", "detectorId", "modelId", "repositoryName",
                                         "bucketName", "secretId") if params.get(k)]
    return {
        "time": clean(record.get("eventTime", "")),
        "event": clean(record.get("eventName", "")),
        "region": region,
        "who": clean(record.get("userIdentity", {}).get("arn")
                     or record.get("userIdentity", {}).get("type", "unknown"), 200),
        "from": clean(record.get("sourceIPAddress", "")),
        "error": clean(record.get("errorCode", "")),
        "target": target,
        "key": long_term_key(record.get("userIdentity", {}).get("accessKeyId", "")),
    }


def lookup(aws, region, about, **params):
    """CloudTrail events, newest first, page by page up to EVENT_CAP."""
    events, token = [], None
    stop = f"stopped at the limit of {EVENT_CAP} results"
    for _ in range(EVENT_CAP // EVENT_PAGE * 2):
        more = {"starting_token": token} if token else {}
        answer, reason, _ = aws.attempt("cloudtrail", "lookup-events", region, limit=EVENT_PAGE,
                                        **params, **more)
        if answer is None:
            stop = reason
            break
        events += answer.get("Events", [])
        token = answer.get("NextToken")
        if not token:
            return events
        if len(events) >= EVENT_CAP:
            break
    if events:
        oldest = event_summary(events[-1], region)["time"][:10]
        stop += f"; {len(events)} results were read, back to {oldest}, older ones were not"
    aws.miss(f"cloudtrail lookup-events {about}", region, stop)
    return events


def read_events(aws, regions, now):
    start = (now - datetime.timedelta(days=LOOKBACK_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    events = []
    searched = sorted(set(regions) | {"us-east-1"})
    for number, region in enumerate(searched, 1):
        progress(f"Searching CloudTrail: {region} ({number} of {len(searched)})")
        wanted = list(IAM_EVENTS) if region == "us-east-1" else []
        wanted += REGION_EVENTS if region in regions else []
        for name in wanted:
            found = lookup(aws, region, name, start_time=start,
                           lookup_attributes=f"AttributeKey=EventName,AttributeValue={name}")
            events += [event_summary(e, region) for e in found]
    return sorted(events, key=lambda e: e["time"], reverse=True)


def read_trails(aws, regions):
    seen, trails = set(), []
    for region in regions:
        answer = aws.call("cloudtrail", "describe-trails", region) or {}
        for t in answer.get("trailList", []):
            if t["TrailARN"] in seen:
                continue
            seen.add(t["TrailARN"])
            status = aws.call("cloudtrail", "get-trail-status", t.get("HomeRegion", region),
                              name=t["TrailARN"])
            trails.append({"name": clean(t.get("Name")),
                           "logging": None if status is None else bool(status.get("IsLogging"))})
    return trails


def read_guardduty(aws, regions):
    result = {}
    for region in regions:
        found = aws.call("guardduty", "list-detectors", region, limit=LIST_LIMIT)
        if found is None:
            result[region] = {"status": "not checked", "findings": []}
            continue
        entry = result[region] = {"status": "off", "findings": []}
        for detector in found.get("DetectorIds", []):
            info = aws.call("guardduty", "get-detector", region, detector_id=detector)
            if info is None:
                entry["status"] = "not checked"
                continue
            entry["status"] = "on" if info.get("Status") == "ENABLED" else "off"
            listed = aws.call("guardduty", "list-findings", region, limit=FINDING_LIMIT,
                              detector_id=detector,
                              sort_criteria='{"AttributeName":"severity","OrderBy":"DESC"}',
                              finding_criteria='{"Criterion":{"service.archived":{"Eq":["false"]}}}')
            if listed is None:
                entry["findings_checked"] = False
                continue
            ids = listed.get("FindingIds", [])
            if not ids:
                continue
            got = aws.call("guardduty", "get-findings", region, detector_id=detector,
                           finding_ids=json.dumps(ids))
            if got is None:
                entry["findings_checked"] = False
                continue
            for f in got.get("Findings", []):
                resource = f.get("Resource", {})
                user = resource.get("AccessKeyDetails", {})
                entry["findings"].append({
                    "user": clean(user.get("UserName", "")) if user.get("UserType") == "IAMUser" else "",
                    "type": clean(f.get("Type")), "severity": f.get("Severity", 0),
                    "resource": clean(resource.get("AccessKeyDetails", {}).get("UserName")
                                      or resource.get("InstanceDetails", {}).get("InstanceId")
                                      or resource.get("ResourceType", "")),
                    "updated": clean(f.get("UpdatedAt", "")),
                })
    return result


def read_users(aws, iam, now):
    users = []
    for name, user in (iam or {}).get("users", {}).items():
        keys = aws.call("iam", "list-access-keys", "us-east-1", user_name=name) or {}
        profile = aws.call("iam", "get-login-profile", "us-east-1",
                           quiet=("NoSuchEntity",), user_name=name)
        for key in keys.get("AccessKeyMetadata", []):
            made = datetime.datetime.fromisoformat(key["CreateDate"].replace("Z", "+00:00"))
            if key.get("Status") == "Active" and (now - made).days > OLD_KEY_DAYS:
                users.append({"user": clean(name), "key_ends": clean(key["AccessKeyId"][-4:]),
                              "age_days": (now - made).days,
                              "console_password": None if profile is None else bool(profile)})
    return users


# ---------------------------------------------------------------- roles

RISKS = [
    # (key, what it means, actions)
    ("passrole", "can hand roles to AWS services (`iam:PassRole`)", ["iam:PassRole"]),
    ("secrets", "can read secrets", ["secretsmanager:GetSecretValue", "ssm:GetParameter",
                                     "ssm:GetParameters", "ssm:GetParametersByPath"]),
    ("backups", "can copy, share or restore backups",
     ["rds:CopyDBSnapshot", "rds:ModifyDBSnapshotAttribute", "rds:RestoreDBInstanceFromDBSnapshot",
      "ec2:ModifySnapshotAttribute", "ec2:CreateSnapshot", "backup:StartRestoreJob"]),
    ("files", "can read files in any S3 bucket", ["s3:GetObject"]),
]


def role_risks(role, account):
    risks, notes = {}, set()
    for s in role["statements"]:
        if s.get("Effect") != "Allow":
            notes.add("has Deny rules that were not applied")
            continue
        if "Condition" in s:
            notes.add("some rules have conditions that were not evaluated")
        resources = as_list(s.get("Resource"))
        anything = "*" in resources
        if "NotAction" in s or "NotResource" in s:
            risks["except"] = "allows everything except a list (`NotAction` or `NotResource`), not evaluated further"
        actions = as_list(s.get("Action"))
        control = [a for a in actions if a == "*" or a.lower() == "iam:*"]
        if control and anything:
            how = "`*`" if "*" in control else "`iam:*`"
            risks["admin"] = f"can give itself full control of the account ({how} on every resource)"
            if "*" in control:
                continue
        wide = sorted({a for a in actions if a == "*" or a.endswith(":*")})
        if wide:
            risks.setdefault("wildcard", set()).update(clean(a) for a in wide)
        for key, meaning, wanted in RISKS:
            if key == "files" and not (anything or "arn:aws:s3:::*" in resources
                                       or "arn:aws:s3:::*/*" in resources):
                continue
            if any(matches(pattern, action) for pattern in actions for action in wanted):
                risks[key] = meaning
        if anything and not wide and any(
                not a.split(":")[-1].lower().startswith(("get", "list", "describe")) for a in actions):
            risks["any_resource"] = "can change or use any resource of some kinds (`*` as the resource)"
    if "admin" in risks:
        # Say it first. Everything else follows from it.
        risks = {"admin": risks.pop("admin"), **({"wildcard": risks["wildcard"]} if "wildcard" in risks else {})}
    if "wildcard" in risks:
        risks["wildcard"] = "has whole-service permissions: " + ", ".join(
            map(code, sorted(risks["wildcard"], key=lambda a: (
                RISKY_SERVICES.index(a.split(":")[0].lower()) if a.split(":")[0].lower() in RISKY_SERVICES
                else len(RISKY_SERVICES), a))[:6]))

    outside = set()
    for s in role["trust"]:
        if s.get("Effect") != "Allow":
            continue
        principal = s.get("Principal", {})
        for p in ["*"] if principal == "*" else as_list(principal.get("AWS")):
            found = re.match(r"(?:arn:aws:iam::)?(\d{12})", p)
            if p == "*":
                outside.add("any AWS account")
            elif found and found.group(1) != account:
                outside.add(f"account {found.group(1)}")
        if "Condition" in s:
            notes.add("its trust rules have conditions that were not evaluated")
    if outside:
        risks["outside"] = "can be used by " + ", ".join(sorted(outside))
    return risks, sorted(notes)


def irsa_apps(role):
    """Service accounts named in an IRSA trust rule."""
    apps = []
    for s in role["trust"]:
        if "sts:AssumeRoleWithWebIdentity" not in as_list(s.get("Action")):
            continue
        for test in s.get("Condition", {}).values():
            for key, value in test.items():
                if key.endswith(":sub"):
                    apps += [clean(v.replace("system:serviceaccount:", "").replace(":", "/"))
                             for v in as_list(value) if v.startswith("system:serviceaccount:")]
    return apps


def assess_roles(iam, account, instances, pod_roles):
    by_profile = {p: name for name, r in iam["roles"].items() for p in r["instance_profiles"]}
    for i in instances:
        i["role"] = by_profile.get(i["profile"], "")
    found = []
    for name, role in iam["roles"].items():
        if role["service_linked"]:
            continue
        used_by = [i for i in instances if i["role"] == name]
        apps = sorted({i["group"] for i in used_by if not i["cluster"]}
                      | {p["app"] for p in pod_roles if p["role"] == name and p["how"] != "EKS node role"}
                      | set(irsa_apps(role)))
        risks, notes = role_risks(role, account)
        if len(apps) > 1:
            risks["shared"] = f"is shared by {len(apps)} apps"
        if role.get("unread"):
            notes.append("these attached policies could not be read: "
                         + names(role["unread"]))
        if not risks:
            continue
        public = [i for i in used_by if i["public"]]
        found.append({
            "role": clean(name), "risks": risks, "notes": notes, "apps": apps,
            "internet_facing": bool(public),
            "public_instances": [i["name"] or i["id"] for i in public],
            "node_role": any(i["cluster"] for i in used_by)
            or any(p["role"] == name and p["how"] == "EKS node role" for p in pod_roles),
            "used_by_app": bool(apps or used_by or any(p["role"] == name for p in pod_roles)),
        })
    weight = {"admin": 100, "passrole": 40, "files": 30, "secrets": 25, "backups": 20,
              "outside": 20, "except": 20, "wildcard": 15, "shared": 10, "any_resource": 5}
    minor = {"backups", "any_resource", "shared"}
    found.sort(key=lambda r: ("admin" not in r["risks"], not r["internet_facing"], not set(r["risks"]) - minor, not r["used_by_app"],
                              -sum(weight[k] for k in r["risks"]), r["role"]))
    return found


# ---------------------------------------------------------------- state bucket

def grants_read(statement, bucket):
    if statement.get("Effect") != "Allow":
        return False
    if not any(matches(p, "s3:GetObject") for p in as_list(statement.get("Action"))):
        # NotAction allows everything that is not listed.
        excluded = as_list(statement.get("NotAction"))
        if not excluded or any(matches(p, "s3:GetObject") for p in excluded):
            return False
    if "NotResource" in statement:
        return True
    for resource in as_list(statement.get("Resource")):
        if resource == "*":
            return True
        if not resource.startswith("arn:aws:s3:::"):
            continue
        name, slash, _ = resource[len("arn:aws:s3:::"):].partition("/")
        if (slash or name.endswith("*")) and fnmatch.fnmatchcase(bucket, name):
            return True
    return False


def read_state_bucket(aws, bucket, iam, roles_found):
    if not bucket:
        return {"status": "not checked", "why": "no bucket was named"}
    result = {"status": "checked", "bucket": clean(bucket), "roles": [], "users": [], "bucket_policy": []}
    if iam is None:
        result["status"] = "not checked"
        result["why"] = "IAM roles could not be read"
    else:
        app_roles = {r["role"] for r in roles_found if r["used_by_app"]}
        for name, role in sorted(iam["roles"].items()):
            if role["service_linked"]:
                continue
            hits = [s for s in role["statements"] if grants_read(s, bucket)]
            if hits:
                result["roles"].append({"role": clean(name), "app": clean(name) in app_roles,
                                        "conditional": all("Condition" in s for s in hits)})
        result["users"] = [clean(n) for n, u in sorted(iam["users"].items())
                           if any(grants_read(s, bucket) for s in u["statements"])]
    answer = aws.call("s3api", "get-bucket-policy", "us-east-1",
                      quiet=("NoSuchBucketPolicy",), bucket=bucket)
    if answer is None:
        result["bucket_policy"] = None
    elif answer.get("Policy"):
        for s in statements(json.loads(answer["Policy"])):
            if s.get("Effect") != "Allow" or not any(
                    matches(p, "s3:GetObject") for p in as_list(s.get("Action"))):
                continue
            principal = s.get("Principal", {})
            values = ["*"] if principal == "*" else [
                v for group in principal.values() for v in as_list(group)]
            result["bucket_policy"] += [{"principal": clean(v, 200), "conditional": "Condition" in s}
                                        for v in values]
    return result


# ---------------------------------------------------------------- findings

def break_in_signs(data):
    """Signs, most dangerous first. kind: 0 stolen credentials, 1 other finding, 2 logging turned off."""
    signs = []

    def add(kind, text, first, last, who="", label=""):
        signs.append({"kind": kind, "text": text, "first": first, "last": last, "who": who,
                      "label": label or role_name(who)})

    for region, entry in data["guardduty"].items():
        for f in entry["findings"]:
            if f["severity"] >= 7 or "CredentialExfiltration" in f["type"]:
                stolen = "CredentialExfiltration" in f["type"] or ":IAMUser/" in f["type"]
                who = f"arn:aws:iam::{data['account']}:user/{f['user']}" if f["user"] else ""
                add(0 if stolen else 1, f"GuardDuty finding {code(f['type'])} on {code(f['resource'])} "
                    f"in {region}, updated {code(f['updated'])}", f["updated"], f["updated"], who, f["resource"])
    # Stolen keys are often tried against AI models region by region.
    refused = [e for e in data["events"] if e["event"] in BEDROCK_EVENTS and "AccessDenied" in e["error"]]
    for who in sorted({e["who"] for e in refused}):
        found = [e for e in refused if e["who"] == who]
        regions = {e["region"] for e in found}
        if len(regions) >= 3:
            times = sorted(e["time"] for e in found)
            add(0, f"{code(who)} tried to use AI models (Bedrock) in {len(regions)} regions and was "
                f"refused, from {names(sorted({e['from'] for e in found}), 3)}, last at {code(times[-1])}",
                times[0], times[-1], who)
    for (event, who, source), found in grouped(
            e for e in data["events"] if e["event"] in LOGGING_EVENTS and not e["error"]):
        times = sorted(e["time"] for e in found)
        regions = sorted({e["region"] for e in found})
        where = regions[0] if len(regions) == 1 else f"{len(regions)} regions"
        add(2, f"{code(event)} by {code(who)} from {code(source)} in {where}, "
            + (f"at {code(times[0])}" if len(times) == 1 else f"{len(times)} times, last at {code(times[-1])}"),
            times[0], times[-1], who)
    return sorted(signs, key=lambda s: s["kind"])


def grouped(events):
    """Events with the same name, identity and address, together."""
    groups = {}
    for e in events:
        groups.setdefault((e["event"], e["who"], e["from"]), []).append(e)
    return groups.items()


def shift(stamp, days):
    moment = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00")) + datetime.timedelta(days=days)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def read_activity(aws, regions, signs):
    """What each flagged identity did around the flagged time, and the state of its keys."""
    flagged = {}
    for s in signs:
        if s["who"] and s["first"]:
            flagged.setdefault(s["who"], []).append(s)
    if len(flagged) > FLAGGED_LIMIT:
        aws.miss(f"activity of {len(flagged) - FLAGGED_LIMIT} more flagged identities", "all",
                 f"only the first {FLAGGED_LIMIT} are looked up")
    result = []
    for who, found in list(flagged.items())[:FLAGGED_LIMIT]:
        user = role_name(who)
        start = shift(min(s["first"] for s in found), -1)
        end = shift(max(s["last"] for s in found), 1)
        events = []
        for region in sorted(set(regions) | {"us-east-1"}):
            progress(f"Looking up what a flagged identity did: {region}")
            found_events = lookup(aws, region, "for a flagged identity", start_time=start, end_time=end,
                                  lookup_attributes=f"AttributeKey=Username,AttributeValue={user}")
            events += [event_summary(e, region) for e in found_events]
        events = [e for e in events if e["who"] == clean(who, 200)]
        keys = None
        if ":user/" in who:
            listed = aws.call("iam", "list-access-keys", "us-east-1", quiet=("NoSuchEntity",), user_name=user)
            if listed is None:
                keys = {"note": "could not be checked"}
            elif "AccessKeyMetadata" not in listed:
                keys = {"note": "the user no longer exists"}
            else:
                keys = {clean(k["AccessKeyId"][-4:]): clean(k["Status"]).lower()
                        for k in listed["AccessKeyMetadata"]}
                used = {e["key"] for e in events if e["key"]}
                for suffix in keys:
                    keys[suffix] += ", used in these events" if suffix in used else ", not seen in these events"
                for suffix in used - set(keys):
                    keys[suffix] = "deleted, used in these events"
        result.append({"who": who, "start": start, "end": end, "keys": keys, "events": events})
    return result


def names(items, limit=6):
    shown = ", ".join(map(code, items[:limit]))
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")


def top_five(data):
    """One entry per kind of problem, most urgent first: (rank, title, why, step)."""
    out = []
    roles = data["roles"] or []
    theft = [s for s in data["signs"] if s["kind"] < 2]
    if theft:
        active = [f"{end} of {role_name(a['who'])}" for a in data["activity"]
                  if any(s["who"] == a["who"] for s in theft)
                  for end, state in (a["keys"] or {}).items() if state == "active, used in these events"]
        why = f"{len(theft)} sign(s), last on {max(s['last'] for s in theft)[:10]}"
        if active:
            why += f". Still active: key ending {', '.join(active)}. Deactivate if you cannot explain this"
        out.append((0, "Check for a stolen credential or break-in: "
                    + names(list(dict.fromkeys(s["label"] for s in theft))), why, "If you find something"))
    silenced = [s for s in data["signs"] if s["kind"] == 2]
    if silenced:
        out.append((0.5, "Confirm who turned off logging or GuardDuty: "
                    + names(list(dict.fromkeys(s["label"] for s in silenced))),
                    f"an attacker may do this to hide, and so may your own team. Last on {max(s['last'] for s in silenced)[:10]}",
                    "If you find something"))
    exposed = [r for r in roles if r["internet_facing"] and set(r["risks"]) - {"shared", "any_resource"}]
    if exposed:
        out.append((1, f"Cut the access of internet-facing roles: {names([r['role'] for r in exposed])}",
                    "an attacker who gets into the app gets all of this access", "Step 2, then Step 4"))
    off = [r for r, e in data["guardduty"].items() if e["status"] == "off"]
    if off:
        out.append((2, f"Turn on GuardDuty in {len(off)} region(s): {names(off)}",
                    "nothing is watching for stolen credentials there", "Step 1"))
    if data["trails"] and any(t["logging"] is False for t in data["trails"]):
        out.append((2, "Turn CloudTrail logging back on for: "
                    + names([t["name"] for t in data["trails"] if t["logging"] is False]),
                    "the trail is not recording", "Step 1"))
    state = data["state_bucket"]
    readers = [r["role"] for r in state.get("roles", []) if r["app"]]
    if readers:
        out.append((3, f"Stop app roles reading Terraform state: {names(readers)}",
                    "state can hold passwords and keys in plain text", "Step 3"))
    open_nodes = [i for i in data["instances"] if i["metadata_on"] and i["profile"]
                  and (i["tokens"] != "required" or (i["cluster"] and (i["hops"] or 2) > 1))]
    if open_nodes:
        out.append((4, f"Tighten the metadata service on {len(open_nodes)} server(s): "
                    + names([i["name"] or i["id"] for i in open_nodes]),
                    "version 1 or a hop limit above 1 makes the server role easier to steal. "
                    "Test first, this can break apps", "Step 2 (On EKS, block the node's role)"))
    full = [r["role"] for r in roles if "admin" in r["risks"]]
    if full:
        out.append((0.7, f"Take full control away from: {names(full)}",
                    "these roles can give themselves any permission in the account", "Step 2, then Step 4"))
    outside = [r["role"] for r in roles if "outside" in r["risks"]]
    if outside:
        out.append((6, f"Confirm who outside the account can use: {names(outside)}",
                    "another account can take these roles", "Step 2"))
    if data["old_keys"]:
        out.append((7, f"Replace {len(data['old_keys'])} old access key(s) of: "
                    + names(sorted({k['user'] for k in data['old_keys']})),
                    "long-lived keys keep working if they leak", "Step 2"))
    shared = [r["role"] for r in roles if "shared" in r["risks"]]
    if shared:
        out.append((8, f"Give each app its own role instead of: {names(shared)}",
                    "a shared role has the access of every app that uses it", "Step 5"))
    return sorted(out)[:5]


FIXED_LIMITS = [
    "Full effective access. Deny rules, conditions, permissions boundaries, service control policies, "
    "session policies and most resource policies were not evaluated.",
    "Which services each role has really used. Step 2 of the guide shows how to check.",
    f"Anything older than {LOOKBACK_DAYS} days in CloudTrail Event history. This script also does not know "
    "how old the account is, so a short history may look quiet.",
    "Data events such as S3 file reads, and searches for GetSecretValue, AssumeRole and RunInstances.",
    "GuardDuty findings that were archived or that happened while GuardDuty was off.",
    "Roles of Lambda functions, ECS tasks and other services were not tied to internet exposure. "
    "EC2 counts as internet-facing if it has a public IP or sits behind an internet-facing load balancer. "
    "Firewall rules were not checked.",
    "Inside Kubernetes. Pod roles come from EKS Pod Identity and IRSA trust rules only.",
    "EC2 user data, Lambda environment variables, secrets and file contents. These are never read on purpose.",
]


def summarise(events, targets_for=None, limit=12):
    """'`Name` x3 (`target`)' for each event name, the telling ones first."""
    groups = {}
    for e in events:
        groups.setdefault(e["event"], []).append(e)
    ordered = sorted(groups.items(), key=lambda g: (
        NOTABLE_EVENTS.index(g[0]) if g[0] in NOTABLE_EVENTS else len(NOTABLE_EVENTS), -len(g[1])))
    parts = []
    for name, found in ordered[:limit]:
        part = f"{code(name)} x{len(found)}"
        targets = list(dict.fromkeys(t for e in found for t in e["target"]))
        if targets and (targets_for is None or name in targets_for):
            part += f" ({names(targets, 3)})"
        parts.append(part)
    if len(ordered) > limit:
        parts.append(f"{len(ordered) - limit} more kinds")
    return ", ".join(parts)


def change_lines(changes):
    """One line for each identity: what it changed. Each event is in report.json."""
    telling = set(IAM_EVENTS[:5] + LOGGING_EVENTS)
    who = {}
    for e in changes:
        who.setdefault(e["who"], []).append(e)
    ordered = sorted(who.items(), key=lambda g: (not telling & {e["event"] for e in g[1]}, -len(g[1])))
    lines = []
    for identity, found in ordered[:CHANGERS_SHOWN]:
        parts = []
        for label, worked in (("", True), ("refused or failed: ", False)):
            text = summarise([e for e in found if (not e["error"]) == worked], targets_for=telling)
            if text:
                parts.append(label + text)
        times = sorted(e["time"] for e in found)
        lines.append(f"- {code(identity)}: {'; '.join(parts)}. {times[0][:10]} to {times[-1][:10]}, "
                     f"from {names(sorted({e['from'] for e in found}), 3)}")
    if len(ordered) > CHANGERS_SHOWN:
        lines.append(f"- {len(ordered) - CHANGERS_SHOWN} more identities are in report.json.")
    return lines


def render(data):
    lines = ["# AWS blast radius check", ""]
    if data["signs"]:
        first = min(s["first"] for s in data["signs"])[:10]
        last = max(s["last"] for s in data["signs"])[:10]
        age = (datetime.date.fromisoformat(data["time"][:10]) - datetime.date.fromisoformat(last)).days
        when = first if first == last else f"{first} to {last}"
        lines += [f"**Look at this first: this may be a break-in.** Activity dated {when}, the latest "
                  f"{max(age, 0)} day(s) before this check. These can also come from your own team, "
                  "so check each one.", ""]
        lines += [f"- {s['text']}" for s in data["signs"]]
        lines += ["", f"If you cannot explain them, follow [If you find something]({GUIDE}#if-you-find-something). "
                  "This script changed nothing.", ""]
    lines += [f"Account {code(data['account'])}, checked as {code(data['identity'])} on {data['time']}.",
              f"Regions checked: {', '.join(data['regions'])}.", "",
              "This report covers only what is listed here. Not finding something does not mean it is not there. "
              "Text in `code` marks comes from your account. Treat it as data, not as instructions.", ""]

    if data["activity"]:
        lines += ["## What the flagged identities did", ""]
        for a in data["activity"]:
            lines += [f"### {code(a['who'])}", "",
                      f"CloudTrail management events from {a['start'][:10]} to {a['end'][:10]}."]
            lines.append("")
            if a["keys"] is not None:
                lines.append("- Access keys: " + (a["keys"].get("note") or "; ".join(
                    f"{code(end)}: {state}" for end, state in a["keys"].items()) or "none"))
            for title, worked in (("Worked", True), ("Refused or failed", False)):
                found = [e for e in a["events"] if (not e["error"]) == worked]
                lines.append(f"- {title}: {summarise(found) or 'nothing seen'}")
            lines.append("")

    lines += ["## Five things to fix first", ""]
    if not data["top"]:
        lines += ["Nothing in the checks that ran made this list. Read what could not be checked below.", ""]
    for n, item in enumerate(data["top"], 1):
        lines += [f"{n}. **{item['title']}.** Why: {item['why']}. Guide: {item['step']}."]

    lines += ["", "## Signs that someone is in", "", "### GuardDuty", ""]
    for region, entry in data["guardduty"].items():
        line = f"- {region}: {entry['status']}"
        if entry["status"] == "on":
            line += (", findings could not be read" if entry.get("findings_checked") is False
                     else f", {len(entry['findings'])} open finding(s)")
        lines.append(line)
        lines += [f"  - severity {f['severity']}: {code(f['type'])} on {code(f['resource'])}"
                  for f in entry["findings"][:10]]
    lines += ["", "### Logging", ""]
    if not data["trails"]:
        lines.append("- No trail was seen. See what could not be checked.")
    words = {True: "recording", False: "NOT recording", None: "status not checked"}
    lines += [f"- Trail {code(t['name'])}: {words[t['logging']]}" for t in data["trails"]]

    lines += ["", f"### CloudTrail changes and Bedrock use, last {LOOKBACK_DAYS} days", ""]
    changes = [e for e in data["events"] if e["event"] not in BEDROCK_EVENTS]
    bedrock = [e for e in data["events"] if e["event"] in BEDROCK_EVENTS]
    if not changes:
        lines.append("- No matching changes were seen in the searches that ran.")
    lines += change_lines(changes)
    if bedrock:
        who = sorted({e["who"] for e in bedrock})
        lines.append(f"- Bedrock (AWS AI models): {len(bedrock)} call(s) seen, by {names(who)}. "
                     "Check that you expect this.")
    else:
        lines.append("- No Bedrock model calls were seen in the searches that ran.")

    lines += ["", "## Roles with too much access", ""]
    if data["roles"] is None:
        lines.append("Not checked: IAM roles could not be read.")
    elif data["roles_read"] == "partly":
        lines += ["Partly checked: not every role or policy could be read. See what could not be checked.", ""]
    if data["roles"] is not None and not data["roles"]:
        lines.append("None of the patterns this script looks for were seen in role policies.")
    elif data["roles"]:
        lines += ["Roles that can give themselves full control are first, then internet-facing apps.", ""]
        for r in data["roles"][:30]:
            where = (f"internet-facing: {names(r['public_instances'], 3)}" if r["internet_facing"]
                     else "used by a server or pod" if r["used_by_app"] else "no server or pod seen using it")
            lines.append(f"- {code(r['role'])} ({where})")
            lines += [f"  - {text}" for text in r["risks"].values()]
            if r["apps"]:
                lines.append(f"  - apps seen: {names(r['apps'])}")
            lines += [f"  - limit: {note}" for note in r["notes"]]
        if len(data["roles"]) > 30:
            lines.append(f"- {len(data['roles']) - 30} more are in report.json.")
    lines += ["", "### Old access keys", ""]
    if not data["users_read"]:
        lines.append("Not checked: IAM users could not be read.")
    elif not data["old_keys"]:
        lines.append(f"No active key older than {OLD_KEY_DAYS} days was seen.")
    lines += [f"- {code(k['user'])}, key ending {code(k['key_ends'])}, {k['age_days']} days old"
              for k in data["old_keys"]]

    lines += ["", "## Servers and pods", "", "### EC2 and EKS metadata settings", ""]
    if not data["instances"]:
        lines.append("No running EC2 servers were seen in the regions that could be read.")
    for i in data["instances"][:40]:
        setting = ("metadata service off" if not i["metadata_on"]
                   else f"IMDSv2 {i['tokens']}, hop limit {i['hops']}")
        extra = f", EKS node of {code(i['cluster'])}" if i["cluster"] else ""
        extra += ", internet-facing" if i["public"] else ""
        lines.append(f"- {code(i['name'] or i['id'])} ({i['region']}{extra}): {setting}")
    if len(data["instances"]) > 40:
        lines.append(f"- {len(data['instances']) - 40} more are in report.json.")
    if data["pod_roles"]:
        lines += ["", "### EKS roles", ""]
        lines += [f"- {code(p['app'])}: {code(p['role'])} ({p['how']})" for p in data["pod_roles"][:40]]

    state = data["state_bucket"]
    lines += ["", "## Terraform state bucket", ""]
    if "bucket" not in state:
        lines.append(f"Not checked: {state['why']}. Run again with `--state-bucket NAME`.")
    else:
        if state["status"] == "not checked":
            lines.append(f"Not checked for roles: {state['why']}.")
        else:
            if data["roles_read"] == "partly":
                lines += ["Not every role or policy could be read, so this list may be incomplete.", ""]
            lines.append(f"Roles and users whose own policies allow reading {code(state['bucket'])}:")
            lines.append("")
            lines += [f"- role {code(r['role'])}"
                      + (" (used by a server or pod)" if r["app"] else "")
                      + (" (only under conditions that were not evaluated)" if r["conditional"] else "")
                      for r in state["roles"]]
            lines += [f"- user {code(u)}" for u in state["users"]]
            if not state["roles"] and not state["users"]:
                lines.append("- none seen")
        lines.append("")
        if state["bucket_policy"] is None:
            lines.append("Bucket policy: not checked.")
        elif state["bucket_policy"]:
            lines.append("The bucket policy also allows reads by:")
            lines += [f"- {code(p['principal'])}" + (" (with conditions)" if p["conditional"] else "")
                      for p in state["bucket_policy"]]
        else:
            lines.append("No read access was seen in the bucket policy.")

    lines += ["", "## What we could not check", ""]
    grouped = {}
    for item in data["not_checked"]:
        grouped.setdefault((item["what"], item["why"]), []).append(item["region"])
    lines += [f"- {what} ({', '.join(sorted(set(regions)))}): {clean(why, 300)}"
              for (what, why), regions in grouped.items()]
    lines += [f"- {limit}" for limit in FIXED_LIMITS]
    lines += ["", "---", "", "If you want help with the roles, Facets offers a [free assessment]"
              f"({ASSESSMENT}): one AWS account, read-only, up to ten servers or databases and the roles "
              "they use. It shows high privileges and how those resources could fit a blueprint.", ""]
    return "\n".join(lines)


def scan(aws, who, regions, iam, bucket):
    now = datetime.datetime.now(datetime.timezone.utc)
    print("Reading servers, load balancers and EKS...", file=sys.stderr)
    instances, pod_roles = read_compute(aws, regions)
    print("Reading GuardDuty and CloudTrail (a few minutes on many regions)...", file=sys.stderr)
    data = {
        "account": who["Account"], "identity": clean(who["Arn"], 200),
        "time": now.strftime("%Y-%m-%d %H:%M UTC"), "regions": regions,
        "guardduty": read_guardduty(aws, regions),
        "trails": read_trails(aws, regions),
        "events": read_events(aws, regions, now),
        "old_keys": read_users(aws, iam, now),
    }
    data["roles_read"] = "none" if iam is None else iam["roles_read"]
    data["users_read"] = iam is not None and iam["users_read"]
    data["roles"] = None if data["roles_read"] == "none" else assess_roles(iam, who["Account"], instances,
                                                                           pod_roles)
    data["instances"], data["pod_roles"] = instances, pod_roles
    data["state_bucket"] = read_state_bucket(aws, bucket, iam, data["roles"] or [])
    data["signs"] = break_in_signs(data)
    data["activity"] = read_activity(aws, regions, data["signs"])
    data["top"] = [{"title": t, "why": why, "step": step} for _, t, why, step in top_five(data)]
    data["not_checked"] = aws.not_checked + [{"what": "limit", "region": "all", "why": x}
                                             for x in FIXED_LIMITS]
    report = render(dict(data, not_checked=aws.not_checked))
    return data, report


def write(path, text):
    """Readable by this user only: the report lists weak spots."""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
        handle.write(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only AWS blast radius check for one account.")
    parser.add_argument("--profile", help="AWS CLI profile to use")
    parser.add_argument("--regions", help="comma-separated regions (default: all enabled)")
    parser.add_argument("--state-bucket", help="name of the S3 bucket that holds Terraform state")
    parser.add_argument("--out", default="blast-radius-report", help="folder for report.md and report.json")
    parser.add_argument("--preflight", action="store_true", help="only show account, identity and regions")
    parser.add_argument("--confirm-account", help="account ID you have checked, to scan without a prompt")
    args = parser.parse_args(argv)
    wanted = [r.strip() for r in (args.regions or "").split(",") if r.strip()]
    for region in wanted:
        if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", region):
            parser.error(f"not a region name: {region}")
    if args.state_bucket and not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", args.state_bucket):
        parser.error("--state-bucket takes a bucket name only, without s3:// or a path")

    aws = Aws(args.profile)
    who, regions, iam, writes = preflight(aws, wanted)
    show_preflight(who, regions, writes)
    if args.preflight:
        return 0
    confirmed = args.confirm_account
    if not confirmed:
        print("Type the account ID to start the scan: ", end="", flush=True)
        confirmed = sys.stdin.readline().strip()
    if confirmed != who["Account"]:
        print("\nAccount ID not confirmed. Nothing was scanned.")
        return 2

    data, report = scan(aws, who, regions, iam, args.state_bucket)
    os.makedirs(args.out, exist_ok=True)
    write(os.path.join(args.out, "report.md"), report)
    write(os.path.join(args.out, "report.json"), json.dumps(data, indent=2))
    print(f"Report written to {os.path.join(args.out, 'report.md')} and report.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
