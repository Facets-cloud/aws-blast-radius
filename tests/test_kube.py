"""--kubeconfig: which pods sit behind a public load balancer, and which roles they can use."""
import json

import pytest

from test_dashboard import browser, dom
from test_scan import ACCOUNT, made_up_role, run, section, variant
import dashboard
import kube

SERVER = "https://ABC.gr7.us-east-1.eks.amazonaws.com"
ISSUER = "oidc.eks.us-east-1.amazonaws.com/id/ABC"
ALB, ELB = "k8s-front-1.us-east-1.elb.amazonaws.com", "a1b2-2.us-east-1.elb.amazonaws.com"
ARN = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:loadbalancer/app/front/abc"


def role_arn(name):
    return f"arn:aws:iam::{ACCOUNT}:role/{name}"


def irsa_role(name, actions, sub):
    role = made_up_role(name, actions)
    role["AssumeRolePolicyDocument"] = {"Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
        "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/{ISSUER}"},
        "Condition": {"StringLike": {f"{ISSUER}:sub": f"system:serviceaccount:{sub}"}}}]}
    return role


def node(instance, dns, hops):
    return {"InstanceId": instance, "State": {"Name": "running"}, "PrivateDnsName": dns,
            "Tags": [{"Key": "eks:cluster-name", "Value": "shop"}],
            "IamInstanceProfile": {"Arn": f"arn:aws:iam::{ACCOUNT}:instance-profile/node-role"},
            "MetadataOptions": {"HttpTokens": "required", "HttpPutResponseHopLimit": hops}}


def account(tmp_path):
    return variant(tmp_path, "tidy", {
        "iam get-account-authorization-details Role": {"RoleDetailList": [
            made_up_role("node-role", ["secretsmanager:GetSecretValue"]),
            irsa_role("pay-role", ["iam:PassRole"], "pay:*"),
            irsa_role("strict-role", ["iam:PassRole"], "other:app"),
            made_up_role("jobs-role", ["s3:GetObject"])]},
        "ec2 describe-instances us-east-1": {"Reservations": [{"Instances": [
            node("i-0open", "ip-10-0-0-1.ec2.internal", 2), node("i-0shut", "ip-10-0-0-2.ec2.internal", 1)]}]},
        "elbv2 describe-load-balancers us-east-1": {"LoadBalancers": [
            {"LoadBalancerArn": ARN, "LoadBalancerName": "front", "Scheme": "internet-facing",
             "Type": "application", "DNSName": ALB}]},
        "elb describe-load-balancers us-east-1": {"LoadBalancerDescriptions": [
            {"LoadBalancerName": "a1b2", "Scheme": "internet-facing", "DNSName": ELB,
             "Instances": [], "ListenerDescriptions": []}]},
        "eks list-clusters us-east-1": {"clusters": ["shop"]},
        "eks describe-cluster us-east-1 shop": {"cluster": {
            "name": "shop", "endpoint": SERVER, "identity": {"oidc": {"issuer": "https://" + ISSUER}}}},
        "eks list-pod-identity-associations us-east-1": {"associations": [{"associationId": "a-1"}]},
        "eks describe-pod-identity-association us-east-1 a-1": {"association": {
            "roleArn": role_arn("jobs-role"), "namespace": "jobs", "serviceAccount": "runner"}},
    })


def meta(name, namespace, **more):
    return {"name": name, "namespace": namespace, **more}


def service(name, namespace, selector, host=""):
    return {"metadata": meta(name, namespace), "spec": {"selector": selector},
            "status": {"loadBalancer": {"ingress": [{"hostname": host}] if host else []}}}


def pod(namespace, app, account_, node_="ip-10-0-0-2.ec2.internal", phase="Running", **spec):
    return {"metadata": meta(f"{app}-xyz", namespace, labels={"app": app}), "status": {"phase": phase},
            "spec": {"serviceAccountName": account_, "nodeName": node_,
                     "containers": [{"env": [{"name": "TOKEN", "value": "FAKESECRET-env"}]}], **spec}}


def serviceaccount(namespace, name, role=""):
    notes = {"eks.amazonaws.com/role-arn": role_arn(role)} if role else {}
    return {"metadata": meta(name, namespace, annotations={**notes, "other": "FAKESECRET-note"})}


def cluster(tmp_path, **changes):
    """A made-up cluster. The load balancer sends to a front proxy; an Ingress sends on to pay/api."""
    rule = {"http": {"paths": [{"backend": {"service": {"name": "api"}}}]}}
    data = {
        "contexts": {"shop": SERVER, "elsewhere": "https://somewhere-else.example"},
        "shop services": {"items": [
            service("proxy", "edge", {"app": "proxy"}, ALB),
            service("api", "pay", {"app": "api"}),
            service("run", "jobs", {"app": "run"}, ELB),
            service("hidden", "pay", {"app": "hidden"}, "internal.us-east-1.elb.amazonaws.com")]},
        "shop ingresses": {"items": [{"metadata": meta("shop", "pay"), "spec": {"rules": [rule]},
                                      "status": {"loadBalancer": {"ingress": [{"hostname": ALB}]}}}]},
        "shop pods": {"items": [
            pod("edge", "proxy", "default", "ip-10-0-0-1.ec2.internal"),
            pod("pay", "api", "api"), pod("pay", "api", "api"),
            pod("pay", "api", "old", phase="Succeeded"),
            pod("jobs", "run", "runner"),
            pod("pay", "hidden", "locked"),
            pod("kube-system", "agent", "agent", hostNetwork=True)]},
        "shop serviceaccounts": {"items": [
            serviceaccount("pay", "api", "pay-role"), serviceaccount("pay", "locked", "strict-role"),
            serviceaccount("jobs", "runner"), serviceaccount("edge", "default")]},
        **changes}
    path = tmp_path / "kubeconfig"
    path.write_text(json.dumps(data))
    return path


def calls(config):
    return [json.loads(line) for line in (config.parent / (config.name + ".log")).read_text().splitlines()]


def scan(tmp_path, config):
    return run(tmp_path, account(tmp_path), "--kubeconfig", str(config))


def test_public_balancer_is_followed_to_pods_service_account_and_role(tmp_path):
    config = cluster(tmp_path)
    r = scan(tmp_path, config)
    assert r.returncode == 0, r.stderr
    found = r.json["kubernetes"]
    paths = {(p["app"], p["role"]): p for p in found["paths"]}
    # Through the proxy and the Ingress, by IRSA; through a Service, by Pod Identity; and the node's role.
    assert set(paths) == {("pay/api", "pay-role"), ("jobs/runner", "jobs-role"), ("edge/default", "node-role")}
    assert paths["pay/api", "pay-role"]["pods"] == 2
    assert "ingress pay/shop" in paths["pay/api", "pay-role"]["through"][0]
    assert paths["jobs/runner", "jobs-role"]["how"] == "EKS Pod Identity"
    # Hop limit 2 and host network reach the node's role; hop limit 1 with the new version only does not.
    on_node = {p["app"]: p["why"] for p in found["node_role_pods"]}
    assert set(on_node) == {"edge/default", "kube-system/agent"}
    assert on_node["kube-system/agent"] == "host network" and on_node["edge/default"] == "hop limit 2"
    said = section(r.md, "Inside Kubernetes")
    assert "pay/api" in said and "does not mean" in said and "strict-role" in said
    everything = r.stdout + r.stderr + r.md + json.dumps(r.json) + (tmp_path / "out" / "report.html").read_text()
    assert "FAKESECRET" not in everything
    # Only the four reads, only in the cluster whose API address is one of this account's clusters.
    reads = [c for c in calls(config) if "get" in c]
    assert sorted(c[c.index("get") + 1] for c in reads) == ["ingresses", "pods", "serviceaccounts", "services"]
    assert all("--context=shop" in c for c in reads)
    assert any("elsewhere" in item["what"] for item in r.json["not_checked"])


def test_without_kubeconfig_nothing_is_read_and_the_report_says_what_is_missing(tmp_path):
    r = run(tmp_path, account(tmp_path))
    assert r.returncode == 0, r.stderr
    assert "--kubeconfig" in section(r.md, "Inside Kubernetes")
    assert r.json["kubernetes"] == {"read": False}
    assert not any(c[1] == "describe-cluster" for c in r.calls)


def test_a_refused_or_private_api_is_reported_and_the_rest_still_runs(tmp_path):
    refused = {"__error__": 'Error from server (Forbidden): pods is forbidden: User "FAKESECRET-user"'}
    unreachable = {"__error__": "Unable to connect to the server: dial tcp 10.0.0.9:443: i/o timeout"}
    r = scan(tmp_path, cluster(tmp_path, **{"shop pods": refused, "shop services": unreachable}))
    assert r.returncode == 0, r.stderr
    why = {item["what"]: item["why"] for item in r.json["not_checked"]}
    assert "refused" in why["kubernetes pods in shop"] and "private" in why["kubernetes services in shop"]
    # No pod was found behind either balancer, so both are listed as not followed.
    assert set(r.json["kubernetes"]["unmatched"]) == {"front", "a1b2"}
    assert r.json["kubernetes"]["paths"] == [] and "FAKESECRET" not in r.md + json.dumps(r.json)


def test_only_the_listed_reads_are_made_and_never_with_the_default_kubeconfig(tmp_path):
    assert set(kube.ALLOWED) == {"services", "ingresses", "pods", "serviceaccounts"}
    for resource in ("secrets", "configmaps", "pods/exec"):
        with pytest.raises(kube.NotAllowed):
            kube.get("unused", "unused", resource)
    default = tmp_path / ".kube" / "config"
    default.parent.mkdir()
    default.write_text("{}")
    r = scan(tmp_path, default)
    assert r.returncode == 2 and "separate" in r.stderr and not r.calls


def preflight(tmp_path, config):
    return run(tmp_path, account(tmp_path), "--kubeconfig", str(config), "--preflight", confirm=False)


def test_start_screen_names_the_cluster_what_is_read_and_warns_if_it_can_change_things(tmp_path):
    config = cluster(tmp_path, **{"shop can-i create pods/exec": True, "shop can-i delete deployments": True})
    r = preflight(tmp_path, config)
    assert r.returncode == 0, r.stderr
    said = r.stdout
    assert "shop (us-east-1)" in said and "services, ingresses, pods, service accounts" in said
    assert "Not read: secrets" in said and "Nothing is changed" in said
    assert "can do more than read" in said and "run commands in pods" in said and "delete deployments" in said
    assert "elsewhere" in said
    # Only the context of this account's cluster is asked, only questions, and nothing is listed or scanned.
    asked = [c for c in calls(config) if "view" not in c]
    assert asked and all("can-i" in c and "--context=shop" in c for c in asked)
    assert {c[1] for c in r.calls} == {"get-caller-identity", "describe-regions", "list-clusters", "describe-cluster"}
    # A kubeconfig that can only read gets no warning.
    assert "can do more than read" not in preflight(tmp_path, cluster(tmp_path)).stdout


def test_start_screen_shows_refused_or_unreachable_access(tmp_path):
    r = preflight(tmp_path, cluster(tmp_path, **{"shop can-i list pods": False}))
    assert "REFUSED" in r.stdout and "pods" in r.stdout.split("REFUSED")[1].splitlines()[0]
    r = preflight(tmp_path, cluster(tmp_path, **{
        "shop down": "Unable to connect to the server: dial tcp 10.0.0.9:443: i/o timeout FAKESECRET"}))
    assert r.returncode == 0 and "NOT REACHED" in r.stdout and "may be private" in r.stdout
    assert "FAKESECRET" not in r.stdout + r.stderr


def test_only_listed_questions_are_asked(tmp_path):
    with pytest.raises(kube.NotAllowed):
        kube.can_i("unused", "unused", "delete", "nodes")


@browser
def test_dashboard_shows_the_likely_paths(tmp_path):
    r = scan(tmp_path, cluster(tmp_path))
    shown = dom(tmp_path / "out" / "report.html", tmp_path / "profile")
    reach = shown[shown.index('id="panel-reach"'):shown.index('id="panel-activity"')]
    assert reach.count('class="path-row"') == len(r.json["kubernetes"]["paths"]) == 3
    assert reach.count('class="node-row"') == 2
    exposed = next(a for a in dashboard.page_data(r.json, "guide")["actions"] if a["id"] == "exposed")
    said = " ".join(exposed["more"])
    assert "2 more apps have a likely path" in said and "AWS does not show" not in said


# ---------------------------------------------------------------- kube2iam: roles named by a pod annotation


def node_trusting_role(name, actions, trusted="node-role"):
    role = made_up_role(name, actions)
    role["AssumeRolePolicyDocument"] = {"Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": role_arn(trusted)}}]}
    return role


def kube2iam_account(tmp_path):
    data = json.loads(account(tmp_path).read_text())
    data["iam get-account-authorization-details Role"]["RoleDetailList"] += [
        node_trusting_role("app-role", ["iam:*"]), node_trusting_role("other-role", ["iam:*"], "someone")]
    # An older server, tagged only the Kubernetes way.
    for server in data["ec2 describe-instances us-east-1"]["Reservations"][0]["Instances"]:
        server["Tags"] = [{"Key": "kubernetes.io/cluster/shop", "Value": "owned"}]
    path = tmp_path / "kube2iam.json"
    path.write_text(json.dumps(data))
    return path


def annotated(namespace, app, role="", node_="ip-10-0-0-2.ec2.internal"):
    made = pod(namespace, app, app, node_)
    if role:
        made["metadata"]["annotations"] = {"iam.amazonaws.com/role": role}
    return made


def kube2iam(args=("--iptables=true", "--auto-discover-default-role=true")):
    made = pod("default", "kube2iam", "kube2iam", hostNetwork=True)
    made["spec"]["containers"] = [{"image": "jtblin/kube2iam:0.11", "args": list(args),
                                   "env": [{"name": "TOKEN", "value": "FAKESECRET-env"}]}]
    return made


def kube2iam_cluster(tmp_path, pods):
    return cluster(tmp_path, **{
        "shop pods": {"items": pods},
        "shop services": {"items": [service("proxy", "edge", {"app": "proxy"}, ALB),
                                    service("run", "jobs", {"app": "run"}, ELB)]},
        "shop ingresses": {"items": []}, "shop serviceaccounts": {"items": []}})


def test_kube2iam_roles_are_followed_and_the_hop_limit_is_not_trusted(tmp_path):
    config = kube2iam_cluster(tmp_path, [kube2iam(), annotated("edge", "proxy", "app-role"),
                                         annotated("jobs", "run")])
    r = run(tmp_path, kube2iam_account(tmp_path), "--kubeconfig", str(config))
    assert r.returncode == 0, r.stderr
    paths = {(p["app"], p["role"]): p["how"] for p in r.json["kubernetes"]["paths"]}
    assert paths["edge/proxy", "app-role"] == "kube2iam"
    # No annotation: the server's role, although its hop limit is 1.
    assert "kube2iam" in paths["jobs/run", "node-role"]
    assert "FAKESECRET" not in r.md + json.dumps(r.json)


def test_what_was_not_understood_never_reads_as_no_likely_path(tmp_path):
    for name, pods in (("untrusted", [kube2iam(("--iptables=true",)), annotated("edge", "proxy", "other-role")]),
                       ("no tool", [annotated("edge", "proxy", "app-role")])):
        (tmp_path / name).mkdir()
        config = kube2iam_cluster(tmp_path / name, pods)
        r = run(tmp_path / name, kube2iam_account(tmp_path / name), "--kubeconfig", str(config))
        assert r.returncode == 0, r.stderr
        found = r.json["kubernetes"]
        assert found["paths"] == [] and found["not_understood"], name
        assert "None was found" not in section(r.md, "Inside Kubernetes")
        for service_ in r.json["public_services"]:
            service_["kind"] = "Kubernetes service"  # as AWS tags show it on a real cluster
        exposed = next(a for a in dashboard.page_data(r.json, "guide")["actions"] if a["id"] == "exposed")
        said = " ".join(exposed["more"])
        assert "No likely path" not in said and "may be missing" in said and "check and remove" in said
        # The second balancer's service has no pods: it can be removed.
        assert found["empty"] == ["a1b2"] and "remove" in section(r.md, "Inside Kubernetes")


def test_without_kubeconfig_a_role_trusting_the_servers_is_not_shown_as_unused(tmp_path):
    r = run(tmp_path, kube2iam_account(tmp_path))
    assert r.returncode == 0, r.stderr
    page = dashboard.page_data(r.json, "guide")
    actions = {a["id"]: a for a in page["actions"]}
    assert actions["nodes"]["rows"] == ["app-role"] and "kube2iam" in actions["nodes"]["why"]
    assert "app-role" in actions["full"]["rows"]
    assert next(x for x in page["roles"] if x["name"] == "app-role")["node"] == ["shop"]
    taken = {w["role"] for w in r.json["workloads"] if w["app"] == "pods on shop's servers"}
    assert taken == {"app-role"}
    line = next(x for x in r.md.splitlines() if x.startswith("- `app-role`"))
    assert "pods on shop's servers can take it" in line and "kube2iam" in line
