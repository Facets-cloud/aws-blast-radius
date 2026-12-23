"""What IAM statements allow, and what may limit it. No AWS calls.

A right is confirmed when nothing seen here could limit it. Otherwise the reasons
are returned, and the report must not state the right as a fact. A Deny with no
condition on every resource removes the right.
"""
import fnmatch
import functools
import re

BOUNDARY = "a permissions boundary"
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
