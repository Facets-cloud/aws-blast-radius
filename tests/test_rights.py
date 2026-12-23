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
    assert "anyone who can sign in through accounts.example.com" in found(r, "open-web")["risks"]["web"]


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


def test_conditions_are_shown_in_plain_words_and_the_external_id_never_is(tmp_path):
    trust = {"Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
         "Condition": {"StringEquals": {"sts:ExternalId": "VERYPRIVATE-123", "aws:PrincipalOrgID": "o-abc123",
                                        "aws:RequestedRegion": "eu-west-1"},
                       "Bool": {"aws:MultiFactorAuthPresent": "true"},
                       "StringNotEquals": {"sts:ExternalId": "VERYPRIVATE-456"}}},
        {"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
         "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/sign.example.com"},
         "Condition": {"StringLike": {"sign.example.com:sub": "repo:acme/*"}}}]}
    tagged = {"StringEquals": {"aws:ResourceTag/team": "web"}}
    r = with_iam(tmp_path, roles=[role("vendor", allow("iam:PassRole", Condition=tagged),
                                       AssumeRolePolicyDocument=trust)])
    everything = r.md + json.dumps(r.json) + (tmp_path / "out" / "report.html").read_text()
    assert "VERYPRIVATE" not in everything and "conditions that were not evaluated" not in r.md
    said = section(r.md, "Roles with too much access")
    for words in ("an external ID is required", "MFA (a second sign-in factor) is required",
                  "organisation ID must be o-abc123", "web sign-in subject must match repo:acme/*",
                  "StringEquals on aws:RequestedRegion: not evaluated",
                  "StringNotEquals on sts:ExternalId: not evaluated"):
        assert words in said, words
    note = next(line for line in said.splitlines() if "aws:ResourceTag/team" in line)
    assert "iam:PassRole" in note
    assert "safe" not in said.lower()


def test_the_top_says_what_was_found_and_which_accounts_were_not_checked(tmp_path):
    empty = {f"ec2 describe-instances {r}": {} for r in ("us-east-1", "eu-west-1")}
    empty |= {f"eks list-clusters {r}": {} for r in ("us-east-1", "eu-west-1")}
    accounts = {"Accounts": [{"Id": ACCOUNT, "Name": "this-one", "Status": "ACTIVE"},
                             {"Id": "222233334444", "Name": "payments", "Status": "ACTIVE",
                              "Email": "owner@example.com"}]}
    for name, answer in (("listed", accounts), ("denied", {"__error__": "AccessDeniedException"})):
        (tmp_path / name).mkdir()
        r = run(tmp_path / name, variant(tmp_path / name, "tidy",
                                         {**empty, "organizations list-accounts": answer}))
        top = r.md.split("\n## ")[0]
        assert "No EC2 servers or EKS clusters were found in the regions checked." in top
        assert f"Only account {ACCOUNT} was checked." in top
        if name == "listed":
            assert "payments" in top and "222233334444" in top
            assert "owner@example.com" not in r.md + json.dumps(r.json)
        else:
            assert "may not list the accounts in your organisation" in top


def test_one_secret_is_named_and_a_grant_on_other_things_is_not_a_secret_grant(tmp_path):
    one = "arn:aws:secretsmanager:us-east-1:111122223333:secret:ci/token-??????"
    r = with_iam(tmp_path, roles=[
        role("one", allow("secretsmanager:GetSecretValue", one)),
        role("every", allow("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:*:*:secret:*")),
        role("short", allow("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:*")),
        role("bucket-only", allow("*", "arn:aws:s3:::some-bucket/*"))])
    assert "secrets" not in found(r, "one")["risks"]
    assert "`ci/token`" in found(r, "one")["risks"]["secret_named"]
    assert found(r, "every")["risks"]["secrets"] == "can read secrets"
    assert "secrets" in found(r, "short")["risks"]
    assert not {"secrets", "secret_named"} & set(found(r, "bucket-only")["risks"])


def lambda_trust():
    return {"Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}]}


def test_other_ways_to_become_admin_are_counted_only_when_they_lead_somewhere(tmp_path):
    arn = f"arn:aws:iam::{ACCOUNT}:role/"
    admins = {"GroupName": "admins", "Arn": f"arn:aws:iam::{ACCOUNT}:group/admins", "AttachedManagedPolicies": [],
              "GroupPolicyList": [{"PolicyName": "all", "PolicyDocument": {"Statement": [allow("*")]}}]}
    joiner = {"UserName": "joiner", "Arn": f"arn:aws:iam::{ACCOUNT}:user/joiner", "GroupList": [],
              "AttachedManagedPolicies": [], "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": {
                  "Statement": [allow("iam:AddUserToGroup")]}}]}
    r = with_iam(tmp_path, users=[joiner], groups=[admins], roles=[
        role("self", allow("iam:PutRolePolicy", arn + "self")),
        role("retrust", allow("iam:UpdateAssumeRolePolicy", arn + "boss")),
        role("adder", allow("iam:AddUserToGroup")),
        role("versions", allow("iam:CreatePolicyVersion", "arn:aws:iam::*:policy/*"),
             AttachedManagedPolicies=[{"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
                                       "PolicyName": "ReadOnlyAccess"}]),
        role("taker", allow(["iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy"], arn + "app-*")),
        role("writer", allow("iam:PutRolePolicy", arn + "app-*")),
        role("nothing-there", allow("iam:PutRolePolicy", arn + "gone-*")),
        role("app-one", allow("sqs:SendMessage")),
        role("boss", allow("*"), AssumeRolePolicyDocument=lambda_trust()),
        role("starter", allow("iam:PassRole", arn + "boss"),
             allow(["lambda:CreateFunction", "lambda:InvokeFunction"])),
        role("passer-only", allow("iam:PassRole", arn + "boss")),
        role("harmless", allow("iam:PassRole", arn + "app-one"),
             allow(["lambda:CreateFunction", "lambda:InvokeFunction"]))])
    sure = {x["role"] for x in r.json["roles"] if "admin" in x["risks"]}
    maybe = {x["role"] for x in r.json["roles"] if "admin" in x["limited"]}
    assert sure == {"boss", "self", "taker", "starter", "retrust"}
    assert maybe == {"writer", "adder"}
    assert [u["user"] for u in r.json["admin_users"]] == ["joiner"]
