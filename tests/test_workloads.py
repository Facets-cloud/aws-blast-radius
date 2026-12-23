"""Exposure is stated by service, and every app is listed with its role."""
import json

from test_dashboard import browser, dom
from test_scan import made_up_role, run, section, variant

ACCOUNT = "111122223333"
ARN = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:loadbalancer/app/k8s-shop/abc"


def server(instance, name, **more):
    return {"InstanceId": instance, "State": {"Name": "running"}, "Tags": [{"Key": "Name", "Value": name}],
            "IamInstanceProfile": {"Arn": f"arn:aws:iam::{ACCOUNT}:instance-profile/{name}"},
            "MetadataOptions": {"HttpTokens": "required", "HttpPutResponseHopLimit": 1}, **more}


def classic(name, scheme, instance, port):
    return {"LoadBalancerName": name, "Scheme": scheme, "Instances": [{"InstanceId": instance}],
            "ListenerDescriptions": [{"Listener": {"LoadBalancerPort": port, "InstancePort": 30000}}]}


def account(tmp_path):
    trust = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                            "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/oidc.example"},
                            "Condition": {"StringEquals": {"oidc.example:sub": "system:serviceaccount:pay/worker"
                                                           .replace("/", ":")}}}]}
    worker = made_up_role("pay-worker", ["iam:PassRole"])
    worker["AssumeRolePolicyDocument"] = trust
    return variant(tmp_path, "tidy", {
        "iam get-account-authorization-details Role": {"RoleDetailList": [
            made_up_role("legacy-web", ["secretsmanager:GetSecretValue"]), worker]},
        "ec2 describe-instances us-east-1": {"Reservations": [{"Instances": [server("i-0aaa", "legacy-web")]}]},
        "elb describe-load-balancers us-east-1": {"LoadBalancerDescriptions": [
            classic("a1b2c3", "internet-facing", "i-0aaa", 443), classic("inside", "internal", "i-0aaa", 80)]},
        "elb describe-tags us-east-1": {"TagDescriptions": [{"LoadBalancerName": "a1b2c3", "Tags": [
            {"Key": "kubernetes.io/service-name", "Value": "shop/web"}]}]},
        "elbv2 describe-load-balancers us-east-1": {"LoadBalancers": [
            {"LoadBalancerArn": ARN, "LoadBalancerName": "k8s-shop", "Scheme": "internet-facing",
             "Type": "application"}]},
        "elbv2 describe-tags us-east-1": {"TagDescriptions": [{"ResourceArn": ARN, "Tags": [
            {"Key": "ingress.k8s.aws/stack", "Value": "shop/checkout"}]}]},
        "elbv2 describe-listeners us-east-1": {"Listeners": [{"Port": 8443}]},
        "elbv2 describe-target-groups us-east-1": {"TargetGroups": [
            {"TargetGroupArn": "tg", "TargetType": "ip", "LoadBalancerArns": [ARN]}]},
    })


def test_public_services_are_named_and_a_classic_balancer_counts(tmp_path):
    r = run(tmp_path, account(tmp_path))
    assert r.returncode == 0, r.stderr
    reach = section(r.md, "Reachable from the internet")
    web = next(line for line in reach.splitlines() if "shop/web" in line)
    assert "a1b2c3" in web and "443" in web
    checkout = next(line for line in reach.splitlines() if "shop/checkout" in line)
    assert "k8s-shop" in checkout and "8443" in checkout
    assert "inside" not in reach and "not known without Kubernetes access" in reach
    machine = r.json["instances"][0]
    assert machine["public"] and not machine["public_ip"] and machine["balancers"] == ["shop/web"]
    found = next(x for x in r.json["roles"] if x["role"] == "legacy-web")
    assert found["internet_facing"]
    workloads = {w["app"]: w for w in r.json["workloads"]}
    assert workloads["legacy-web"]["exposed"] == "Reachable through a public load balancer (shop/web)"
    assert workloads["pay/worker"]["role"] == "pay-worker" and workloads["pay/worker"]["exposed"] == "Not known"
    assert workloads["shop/checkout"]["role"] == ""


@browser
def test_reachable_tab_names_every_workload_and_server(tmp_path):
    r = run(tmp_path, account(tmp_path))
    shown = dom(tmp_path / "out" / "report.html", tmp_path / "profile")
    reach = shown[shown.index('id="panel-reach"'):shown.index('id="panel-activity"')]
    # Workloads come first: app or service account, Kubernetes service, server, each as its own row.
    assert reach.index('data-view="workloads"') < reach.index('data-view="servers"')
    assert reach.count('class="workload-row"') == len(r.json["workloads"]) == 4
    assert all(name in reach for name in ("pay/worker", "pay-worker", "shop/web", "shop/checkout", "legacy-web"))
    assert "i-0aaa" in reach and "EKS cluster" in reach


def trail(name, when, identity, params, error=None):
    record = {"eventName": name, "eventTime": when, "userIdentity": identity, "requestParameters": params}
    if error:
        record["errorCode"] = error
    return {"EventName": name, "CloudTrailEvent": json.dumps(record)}


def test_cloudtrail_shows_which_service_account_took_which_role_and_what_a_server_pulled(tmp_path):
    role_arn = f"arn:aws:iam::{ACCOUNT}:role/pay-worker"

    def took(who, when, error=None):
        return trail("AssumeRoleWithWebIdentity", when, {"type": "WebIdentityUser", "userName": who},
                     {"roleArn": role_arn}, error)

    def pulled(session, repo):
        return trail("BatchGetImage", "2026-12-20T00:00:00Z",
                     {"arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/legacy-web/{session}"},
                     {"repositoryName": repo, "imageIds": [{"imageTag": "v7"}]})

    data = json.loads(account(tmp_path).read_text())
    data["cloudtrail lookup-events us-east-1 AssumeRoleWithWebIdentity"] = {"Events": [
        took("system:serviceaccount:pay:worker", "2026-12-20T09:00:00Z"),
        took("system:serviceaccount:pay:worker", "2026-12-18T09:00:00Z"),
        took("system:serviceaccount:pay:batch", "2026-12-19T09:00:00Z"),
        took("system:serviceaccount:pay:refused", "2026-12-19T09:00:00Z", "AccessDenied"),
        took("repo:acme/site", "2026-12-19T09:00:00Z")]}
    data["cloudtrail lookup-events us-east-1 BatchGetImage"] = {"Events": [
        pulled("i-0aaa", "shop/web"), pulled("a-person", "other/thing")]}
    path = tmp_path / "seen.json"
    path.write_text(json.dumps(data))
    r = run(tmp_path, path)
    assert r.returncode == 0, r.stderr
    workloads = {w["app"]: w for w in r.json["workloads"]}
    assert workloads["pay/worker"]["seen"] == "Took this role, last on 2026-12-20"
    assert workloads["pay/batch"]["role"] == "pay-worker"
    assert "pay/refused" not in workloads
    assert workloads["legacy-web"]["images"] == ["shop/web:v7"]
    said = section(r.md, "Seen in CloudTrail")
    assert "last 7 days" in said and "pay/batch" in said and "shop/web:v7" in said and "other/thing" not in said


def test_a_search_cut_short_says_how_far_back_it_reached(tmp_path):
    role_arn = f"arn:aws:iam::{ACCOUNT}:role/pay-worker"
    one = trail("AssumeRoleWithWebIdentity", "2026-12-23T06:00:00Z",
                {"userName": "system:serviceaccount:pay:worker"}, {"roleArn": role_arn})
    data = json.loads(account(tmp_path).read_text())
    data["cloudtrail lookup-events us-east-1 AssumeRoleWithWebIdentity"] = {"Events": [one], "NextToken": "more"}
    path = tmp_path / "busy.json"
    path.write_text(json.dumps(data))
    r = run(tmp_path, path)
    assert r.returncode == 0, r.stderr
    said = section(r.md, "Seen in CloudTrail")
    assert "Role use: only back to 2026-12-23 06:00 UTC, not the full 7 days (us-east-1)" in said
    assert "Image pulls: the full 7 days" in said
    assert "only back to 2026-12-23 06:00 UTC" in (tmp_path / "out" / "report.html").read_text()
