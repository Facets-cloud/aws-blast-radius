"""What IAM statements allow, and what may limit it. No AWS calls.

A right is confirmed when nothing seen here could limit it. Otherwise the reasons
are returned, and the report must not state the right as a fact. A Deny with no
condition on every resource removes the right.
"""
import fnmatch
import functools
import re

BOUNDARY = "a permissions boundary (a set upper limit)"
# Any one of these, on every resource, lets the holder make itself admin.
ESCALATION = [
    "iam:AttachUserPolicy", "iam:AttachGroupPolicy", "iam:AttachRolePolicy",
    "iam:PutUserPolicy", "iam:PutGroupPolicy", "iam:PutRolePolicy",
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:UpdateAssumeRolePolicy",
    "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
]


def as_list(value):
    return value if isinstance(value, list) else [] if value is None else [value]


def matches(pattern, action):
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


@functools.lru_cache(maxsize=None)
def _compiled(patterns):
    """(exact names, one expression for the wildcards). Real policies list thousands of actions."""
    lowered = [p.lower() for p in patterns]
    exact = frozenset(p for p in lowered if not set("*?[") & set(p))
    wild = "|".join(fnmatch.translate(p) for p in lowered if p not in exact)
    return exact, re.compile(wild) if wild else None


def listed(patterns, action):
    exact, wild = _compiled(tuple(as_list(patterns)))
    action = action.lower()
    return action in exact or bool(wild and wild.match(action))


def names_action(statement, action):
    if "NotAction" in statement:
        return not listed(statement["NotAction"], action)
    return listed(statement.get("Action"), action)


def on_everything(statement):
    return "NotResource" in statement or "*" in as_list(statement.get("Resource"))


def denies(statements, action):
    """(True if a plain Deny removes the action, reasons other Deny rules may limit it)."""
    reasons = set()
    for s in statements:
        if s.get("Effect") != "Deny":
            continue
        if not names_action(s, action):
            # A Deny on part of a wildcard such as `s3:*` or `*`.
            if "*" in action and any(matches(action, p) for p in as_list(s.get("Action"))):
                reasons.add("a Deny rule on some actions")
            continue
        if "Condition" in s:
            reasons.add("a Deny rule with a condition")
        elif "NotAction" in s:
            reasons.add("a Deny rule with NotAction")
        elif "NotResource" in s:
            reasons.add("a Deny rule with NotResource")
        elif "*" not in as_list(s.get("Resource")):
            reasons.add("a Deny rule on some resources")
        else:
            return True, set()
    return False, reasons


def allow_doubts(statement):
    found = set()
    if "NotAction" in statement:
        found.add("a rule written with NotAction")
    if "NotResource" in statement:
        found.add("a rule written with NotResource")
    if "Condition" in statement:
        found.add("a condition on the rule that allows it")
    return found


def right(statements, action, where=None, boundary=False):
    """None if not allowed. Otherwise (reasons it may be limited, the statements that allow it)."""
    removed, reasons = denies(statements, action)
    if removed:
        return None
    granting = [s for s in statements if s.get("Effect") == "Allow" and names_action(s, action)
                and (where is None or where(s))]
    if not granting:
        return None
    if all(allow_doubts(s) for s in granting):
        reasons = reasons.union(*map(allow_doubts, granting))
    if boundary:
        reasons = reasons | {BOUNDARY}
    return reasons, granting


def best_right(statements, actions, where=None, boundary=False):
    """One answer for several actions, confirmed ones first.

    None, or (actions, reasons, granting statements). No reasons means confirmed.
    """
    found = [(a, right(statements, a, where, boundary)) for a in actions]
    found = [(a, r) for a, r in found if r]
    if not found:
        return None
    sure = [(a, r) for a, r in found if not r[0]]
    used = sure or found
    reasons = set() if sure else set().union(*(r[0] for _, r in used))
    granting = {id(s): s for _, (_, statements_used) in used for s in statements_used}
    return [a for a, _ in used], reasons, list(granting.values())


def full_control(statements, boundary=False):
    """Can this holder make itself admin? None, or (how, reasons, granting statements)."""
    found = best_right(statements, ESCALATION, on_everything, boundary)
    if not found:
        return None
    actions, reasons, granting = found
    # Name what the policy itself says, the widest first.
    written = {a.lower() for s in granting for a in as_list(s.get("Action"))}
    how = next(([a] for a in ("*", "iam:*") if a in written), None)
    return how or actions, reasons, granting


def limited_text(meaning, reasons):
    return f"{meaning}: its policies allow this, but {' and '.join(sorted(reasons))} may limit it"


# ---------------------------------------------------------------- one bucket

def _object_pattern(resource, bucket):
    """(touches objects in the bucket, covers every object in it) for one resource pattern."""
    if resource == "*":
        return True, True
    if not resource.startswith("arn:aws:s3:::"):
        return False, False
    name, slash, key = resource[len("arn:aws:s3:::"):].partition("/")
    if not (slash or name.endswith("*")) or not fnmatch.fnmatchcase(bucket, name):
        return False, False
    return True, key == "*" or (not slash and name.endswith("*"))


def _touches(resources, bucket):
    return any(_object_pattern(r, bucket)[0] for r in as_list(resources))


def _covers(resources, bucket):
    return any(_object_pattern(r, bucket)[1] for r in as_list(resources))


def bucket_read(statements, bucket, boundary=False):
    """Can these statements read the bucket's files? None, or the reasons it may be limited."""
    action = "s3:GetObject"
    reasons, granting = set(), []
    for s in statements:
        if not names_action(s, action):
            continue
        excluded = "NotResource" in s
        listed = s.get("NotResource" if excluded else "Resource")
        if excluded:
            applies, everywhere = not _covers(listed, bucket), not _touches(listed, bucket)
        else:
            applies, everywhere = _touches(listed, bucket), _covers(listed, bucket)
        if not applies:
            continue
        if s.get("Effect") == "Allow":
            doubts = allow_doubts(s) - {"a rule written with NotResource"}
            if excluded and not everywhere:
                doubts.add("a rule written with NotResource")
            granting.append(doubts)
        elif everywhere and "Condition" not in s and "NotAction" not in s:
            return None
        else:
            reasons.add("a Deny rule with a condition" if "Condition" in s else
                        "a Deny rule with NotAction" if "NotAction" in s else "a Deny rule on some files")
    if not granting:
        return None
    if all(granting):
        reasons = reasons.union(*granting)
    if boundary:
        reasons.add(BOUNDARY)
    return reasons


# ---------------------------------------------------------------- conditions in plain words

def shown(values):
    items = [str(v) for v in as_list(values)]
    return " or ".join(items[:3]) + (f" or {len(items) - 3} more" if len(items) > 3 else "")


def condition_line(operator, key, values):
    """One condition in plain words. An external ID's value is never returned."""
    name, how = key.lower(), operator.lower()
    skipped_if_absent = how.endswith("ifexists") or how.startswith("forallvalues:")
    base = how.split(":")[-1].removesuffix("ifexists")
    line = ""
    # Only plain "it must be" tests are put into words. Negated and unusual ones are not.
    if base in ("bool", "stringequals", "stringlike", "arnequals", "arnlike", "stringequalsignorecase"):
        must = "must match" if base.endswith("like") else "must be"
        if name == "sts:externalid":
            line = "an external ID is required"
        elif name == "aws:multifactorauthpresent" and shown(values).lower() == "true":
            line = "MFA (a second sign-in factor) is required"
        elif name in ("aws:sourceaccount", "aws:sourceowner", "aws:principalaccount"):
            line = f"source account {must} {shown(values)}"
        elif name == "aws:sourcearn":
            line = f"source ARN {must} {shown(values)}"
        elif name == "aws:principalarn":
            line = f"caller ARN {must} {shown(values)}"
        elif name in ("aws:principalorgid", "aws:sourceorgid"):
            line = f"organisation ID {must} {shown(values)}"
        elif ":" in name and name.endswith(":sub"):
            line = f"web sign-in subject {must} {shown(values)}"
        elif ":" in name and name.endswith(":aud"):
            line = f"web sign-in audience {must} {shown(values)}"
    if not line:
        return f"{operator} on {key}: not evaluated"
    return line + (" (not checked when a request does not carry it)" if skipped_if_absent else "")


def condition_lines(statement):
    # A Deny's condition says when it blocks, so "must be" words would read backwards.
    if statement.get("Effect") == "Deny":
        return [f"{operator} on {key}: not evaluated"
                for operator, tests in (statement.get("Condition") or {}).items() for key in tests]
    return [condition_line(operator, key, values)
            for operator, tests in (statement.get("Condition") or {}).items()
            for key, values in tests.items()]


def statement_actions(statement):
    """'Allow iam:PassRole' or 'Deny everything except iam:*', shortened."""
    excluded = "NotAction" in statement
    actions = as_list(statement.get("NotAction" if excluded else "Action"))
    text = ", ".join(map(str, actions[:4])) + (f" and {len(actions) - 4} more" if len(actions) > 4 else "")
    return f"{statement.get('Effect')} {'everything except ' if excluded else ''}{text}"


# ---------------------------------------------------------------- which secrets

def secret_scope(statements, actions):
    """Which secrets these statements reach: "all", a list of names, or [] for none."""
    names = []
    for s in statements:
        for action in actions:
            if not names_action(s, action):
                continue
            if "NotResource" in s:
                return "all"
            service = action.split(":")[0]
            prefix = "secret:" if service == "secretsmanager" else "parameter/"
            for resource in as_list(s.get("Resource")):
                if resource == "*":
                    return "all"
                parts = resource.split(":", 5)
                if len(parts) < 6:
                    if resource.endswith("*") and f"arn:aws:{service}:".startswith(resource[:-1]):
                        return "all"
                    continue
                if not fnmatch.fnmatchcase(service, parts[2]):
                    continue
                rest = parts[5]
                if rest.endswith("*") and prefix.startswith(rest[:-1]) or rest == prefix + "*":
                    return "all"
                if rest.startswith(prefix):
                    names.append(rest[len(prefix):].removesuffix("-??????"))
    return list(dict.fromkeys(names))


# ---------------------------------------------------------------- other ways to become admin

ROLE_WRITES = ["iam:AttachRolePolicy", "iam:PutRolePolicy"]
USER_WRITES = ["iam:AttachUserPolicy", "iam:PutUserPolicy"]
GROUP_WRITES = ["iam:AttachGroupPolicy", "iam:PutGroupPolicy"]
VERSION_WRITES = ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"]
# (service, principal a role must trust, actions needed: one from each group)
STARTERS = [
    ("Lambda", "lambda.amazonaws.com",
     [["lambda:CreateFunction"], ["lambda:InvokeFunction", "lambda:CreateEventSourceMapping"]]),
    ("EC2", "ec2.amazonaws.com", [["ec2:RunInstances"]]),
    ("ECS", "ecs-tasks.amazonaws.com",
     [["ecs:RegisterTaskDefinition"], ["ecs:RunTask", "ecs:CreateService", "ecs:StartTask"]]),
    ("CloudFormation", "cloudformation.amazonaws.com", [["cloudformation:CreateStack"]]),
    ("Glue", "glue.amazonaws.com", [["glue:CreateDevEndpoint"]]),
    ("CodeBuild", "codebuild.amazonaws.com", [["codebuild:CreateProject"], ["codebuild:StartBuild"]]),
    ("SageMaker", "sagemaker.amazonaws.com", [["sagemaker:CreateNotebookInstance"]]),
]
NEEDS_USE = "the need to also be able to use one of those roles"


def hits(statement, arn):
    if "NotResource" in statement:
        return not any(fnmatch.fnmatchcase(arn, r) for r in as_list(statement["NotResource"]))
    return any(fnmatch.fnmatchcase(arn, r) for r in as_list(statement.get("Resource")))


def on(statements, action, arn, boundary):
    """The right to do this action to this one resource: None, or (reasons, granting)."""
    return right(statements, action, lambda s: hits(s, arn), boundary)


def both(*found):
    """Several rights needed together."""
    return set().union(*(f[0] for f in found)), [s for f in found for s in f[1]]


def _own_paths(statements, holder, iam):
    """Changing its own permissions, or joining an admin group."""
    boundary, arn = holder.get("boundary", False), holder["arn"]
    own = [(a, arn, "itself") for a in (ROLE_WRITES if ":role/" in arn else USER_WRITES)]
    own += [(a, iam["groups"][g]["arn"], f"its group {g}") for g in holder.get("groups", [])
            if g in iam["groups"] for a in GROUP_WRITES]
    # AWS's own policies cannot be edited.
    own += [(a, policy, "a policy it has") for policy in holder.get("attached", [])
            if ":iam::aws:" not in policy for a in VERSION_WRITES]
    for action, target, where in own:
        found = on(statements, action, target, boundary)
        if found:
            yield f"`{action}` on {where}", found[0], found[1]
    for name, group in iam["groups"].items():
        control = full_control(group["statements"])
        found = control and not control[1] and on(statements, "iam:AddUserToGroup", group["arn"], boundary)
        if found:
            # A user adds itself. A role would also need to sign in as the user it added.
            reasons = found[0] if ":user/" in arn else found[0] | {"the need to also sign in as that user"}
            yield f"`iam:AddUserToGroup` to the admin group {name}", reasons, found[1]


def _other_role_paths(statements, holder, iam):
    """Changing the permissions of another role it can reach."""
    boundary = holder.get("boundary", False)
    for name, role in iam["roles"].items():
        if role["service_linked"] or role["arn"] == holder["arn"]:
            continue
        retrust = on(statements, "iam:UpdateAssumeRolePolicy", role["arn"], boundary)
        control = retrust and full_control(role["statements"], role.get("boundary", False))
        if control and not control[1]:
            yield f"`iam:UpdateAssumeRolePolicy` on the admin role {name}", retrust[0], retrust[1]
        for action in ROLE_WRITES:
            write = on(statements, action, role["arn"], boundary)
            if not write:
                continue
            trust = retrust
            reasons, granting = both(write, trust) if trust else both(write)
            if role.get("boundary"):
                reasons.add(BOUNDARY)
            if trust:
                yield f"`{action}` and `iam:UpdateAssumeRolePolicy` on the role {name}", reasons, granting
            else:
                yield f"`{action}` on the role {name}", reasons | {NEEDS_USE}, granting
            break


def _pass_role_paths(statements, holder, iam):
    """Starting a new service that runs as an admin role."""
    boundary = holder.get("boundary", False)
    startable = []
    for service, principal, needed in STARTERS:
        found = [best_right(statements, group, boundary=boundary) for group in needed]
        if all(found):
            startable.append((service, principal, [(f[1], f[2]) for f in found]))
    for name, role in iam["roles"].items() if startable else []:
        if role["arn"] == holder["arn"]:
            continue
        passing = on(statements, "iam:PassRole", role["arn"], boundary)
        control = passing and full_control(role["statements"], role.get("boundary", False))
        if not control or control[1]:
            continue
        trusted = {p for s in role["trust"] if s.get("Effect") == "Allow" and isinstance(s.get("Principal"), dict)
                   for p in as_list(s["Principal"].get("Service"))}
        for service, principal, found in startable:
            if principal in trusted and (service != "EC2" or role.get("instance_profiles")):
                reasons, granting = both(passing, *found)
                yield f"`iam:PassRole` of the admin role {name} to a new {service} resource", reasons, granting


def other_ways(holder, iam):
    """Ways to full control that are not a rule on every resource: None, or (text, reasons, granting).

    A confirmed way is preferred. Each needs a target that exists in this account.
    """
    statements = holder["statements"]
    if not iam or not any(s.get("Effect") == "Allow" and names_action(s, a) for s in statements
                          for a in ESCALATION + ["iam:AddUserToGroup", "iam:PassRole"]):
        return None
    first = None
    for paths in (_own_paths, _other_role_paths, _pass_role_paths):
        for found in paths(statements, holder, iam):
            if not found[1]:
                return found
            first = first or found
    return first
