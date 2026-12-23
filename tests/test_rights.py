"""Wrong answers that were reproduced: the report must not state more, or less, than the policies say."""
import json

from test_scan import ACCOUNT, made_up_role, run, section, variant


def allow(action, resource="*", **more):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **more}


def deny(action, resource="*", **more):
    return {"Effect": "Deny", "Action": action, "Resource": resource, **more}


def role(name, *statements, **more):
    made = made_up_role(name)
    made["RolePolicyList"] = [{"PolicyName": "p", "PolicyDocument": {"Statement": list(statements)}}]
    made.update(more)
    return made


def with_iam(tmp_path, roles=(), users=(), groups=()):
    return run(tmp_path, variant(tmp_path, "tidy", {
        "iam get-account-authorization-details Role": {"RoleDetailList": list(roles)},
        "iam get-account-authorization-details User": {"UserDetailList": list(users)},
        "iam get-account-authorization-details Group": {"GroupDetailList": list(groups)},
    }))


def found(r, name):
    return next((x for x in r.json["roles"] if x["role"] == name), {"risks": {}, "limited": {}})


def test_users_with_full_control_through_a_group_are_listed(tmp_path):
    group = {"GroupName": "ops", "AttachedManagedPolicies": [],
             "GroupPolicyList": [{"PolicyName": "all", "PolicyDocument": {"Statement": [allow("*")]}}]}
    user = {"UserName": "dana", "Arn": f"arn:aws:iam::{ACCOUNT}:user/dana", "GroupList": ["ops"],
            "UserPolicyList": [], "AttachedManagedPolicies": []}
    r = with_iam(tmp_path, users=[user], groups=[group])
    people = section(r.md, "People who can take full control")
    assert "dana" in people and "ops" in people
    assert [u["user"] for u in r.json["admin_users"]] == ["dana"]


def test_deny_removes_a_right_and_anything_unclear_is_not_stated_as_fact(tmp_path):
    mfa = {"Bool": {"aws:MultiFactorAuthPresent": "false"}}
    r = with_iam(tmp_path, roles=[
        role("shut", allow("*"), deny("*")),
        role("fenced", allow("*"), PermissionsBoundary={"PermissionsBoundaryArn": "x"}),
        role("mfa", allow("secretsmanager:GetSecretValue"), deny("secretsmanager:GetSecretValue", Condition=mfa)),
        role("nearly", {"Effect": "Allow", "NotAction": "s3:DeleteBucket", "Resource": "*"}),
    ])
    assert "admin" not in found(r, "shut")["risks"]
    assert "boundary" in found(r, "fenced")["limited"]["admin"]
    assert "condition" in found(r, "mfa")["limited"]["secrets"]
    assert "NotAction" in found(r, "nearly")["limited"]["admin"]
    assert "its policies allow this, but" in section(r.md, "Roles with too much access")
    five = section(r.md, "Five things to fix first")
    assert "fenced" not in five.split("Why:")[0]


def test_allow_everything_but_deny_iam_is_not_full_control(tmp_path):
    r = with_iam(tmp_path, roles=[role("no-iam", allow("*"), deny("iam:*"))])
    assert "admin" not in found(r, "no-iam")["risks"] and "admin" not in found(r, "no-iam")["limited"]
    assert "Deny" in found(r, "no-iam")["limited"]["wildcard"]


def test_writing_policies_on_every_resource_counts_as_full_control(tmp_path):
    r = with_iam(tmp_path, roles=[role("writer", allow(["iam:AttachRolePolicy", "iam:PutRolePolicy"])),
                                  role("own-only", allow("iam:CreateAccessKey",
                                                         "arn:aws:iam::*:user/${aws:username}"))])
    assert "iam:PutRolePolicy" in found(r, "writer")["risks"]["admin"]
    assert "admin" not in found(r, "own-only")["risks"]


def test_web_sign_in_without_a_condition_is_flagged(tmp_path):
    trust = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                            "Principal": {"Federated": "accounts.example.com"}}]}
    r = with_iam(tmp_path, roles=[role("open-web", allow("sqs:GetQueueUrl", "x"),
                                       AssumeRolePolicyDocument=trust)])
    assert "any token from accounts.example.com" in found(r, "open-web")["risks"]["web"]


def test_state_bucket_respects_deny_and_not_resource(tmp_path):
    state = "arn:aws:s3:::acme-terraform-state"
    r = with_iam(tmp_path, roles=[
        role("denied", allow("s3:*"), deny("s3:GetObject", f"{state}/*")),
        role("excluded", {"Effect": "Allow", "Action": "s3:*", "NotResource": [state, f"{state}/*"]}),
        role("reader", allow("s3:GetObject", f"{state}/*")),
    ])
    assert [x["role"] for x in r.json["state_bucket"]["roles"]] == ["reader"]


def test_very_long_policies_stay_quick():
    """Real AWS managed policies list thousands of actions. Matching them must not take minutes."""
    import time

    import scan

    actions = [f"svc{n // 100}:Change{n}" for n in range(3000)]
    big = {"arn": "x", "boundary": True, "trust": [], "statements": [allow(actions), allow(["svc1:Get*"] * 200)]}
    started = time.time()
    for _ in range(5):
        scan.role_risks(big, ACCOUNT)
    assert time.time() - started < 3
