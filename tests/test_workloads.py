"""Exposure is stated by service, and every app is listed with its role."""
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
def test_workloads_tab_lists_apps_and_their_roles(tmp_path):
    run(tmp_path, account(tmp_path))
    shown = dom(tmp_path / "out" / "report.html", tmp_path / "profile")
    assert 'data-tab="workloads"' in shown
    assert shown.count('class="workload-row"') == 4
    assert "pay/worker" in shown and "pay-worker" in shown
