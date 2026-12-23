"""Many EKS clusters in one account: every one is listed, and one that was not read is never shown as safe."""
import json
import re
import subprocess
from pathlib import Path

from test_dashboard import CHROME, browser
from test_kube import ALB, ISSUER, SERVER, account, cluster, irsa_role, node, pod, service, serviceaccount
from test_scan import ROOT, run, section
import dashboard

DATA_SERVER = "https://DEF.gr7.us-east-1.eks.amazonaws.com"
VAULT_SERVER = "https://GHI.gr7.us-east-1.eks.amazonaws.com"
DATA_ALB = "k8s-data-9.us-east-1.elb.amazonaws.com"
REFUSED = {"__error__": "Error from server (Forbidden): forbidden"}


def two_clusters(tmp_path):
    """The account of test_kube with a second and third cluster. Both read ones use the same node address."""
    data = json.loads(account(tmp_path).read_text())
    data["iam get-account-authorization-details Role"]["RoleDetailList"].append(
        irsa_role("etl-role", ["iam:*"], "etl:loader"))
    twin = node("i-0data", "ip-10-0-0-1.ec2.internal", 1)
    twin["Tags"] = [{"Key": "eks:cluster-name", "Value": "data"}]
    data["ec2 describe-instances us-east-1"]["Reservations"][0]["Instances"].append(twin)
    data["elbv2 describe-load-balancers us-east-1"]["LoadBalancers"].append(
        {"LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/data/def",
         "LoadBalancerName": "data-front", "Scheme": "internet-facing", "Type": "application", "DNSName": DATA_ALB})
    data["eks list-clusters us-east-1"] = {"clusters": ["shop", "data", "vault"]}
    for name, server in (("data", DATA_SERVER), ("vault", VAULT_SERVER)):
        data[f"eks describe-cluster us-east-1 {name}"] = {"cluster": {
            "name": name, "endpoint": server, "identity": {"oidc": {"issuer": "https://" + ISSUER}}}}
    path = tmp_path / "two.json"
    path.write_text(json.dumps(data))
    return path


def configs(tmp_path, **data_context):
    """Two kubeconfig files. The first has two contexts, one of which is refused for the second cluster."""
    first = cluster(tmp_path)
    one = json.loads(first.read_text())
    one["contexts"] = {"shop": SERVER, "data-old": DATA_SERVER}
    one.update({f"data-old {kind}": REFUSED for kind in ("services", "ingresses", "pods", "serviceaccounts")})
    one["data-old down"] = "You must be logged in to the server (Unauthorized)"
    first.write_text(json.dumps(one))
    second = tmp_path / "second"
    second.write_text(json.dumps({
        "contexts": {"data-view": DATA_SERVER},
        "data-view services": {"items": [service("loader", "etl", {"app": "loader"}, DATA_ALB)]},
        "data-view pods": {"items": [pod("etl", "loader", "loader", "ip-10-0-0-1.ec2.internal")]},
        "data-view serviceaccounts": {"items": [serviceaccount("etl", "loader", "etl-role")]},
        **data_context}))
    return ["--kubeconfig", str(first), "--kubeconfig", str(second)]


def test_every_cluster_is_read_from_many_kubeconfigs_and_findings_name_it(tmp_path):
    r = run(tmp_path, two_clusters(tmp_path), *configs(tmp_path))
    assert r.returncode == 0, r.stderr
    found = r.json["kubernetes"]
    paths = {(p["cluster"], p["app"], p["role"]) for p in found["paths"]}
    assert {("shop", "pay/api", "pay-role"), ("data", "etl/loader", "etl-role")} <= paths
    # Both clusters have a node called ip-10-0-0-1. In "data" its hop limit is 1, so it gives no role.
    assert not [p for p in found["node_role_pods"] if p["cluster"] == "data"]
    assert [c["cluster"] for c in found["unread"]] == ["vault"]
    # The likely path comes first and names the app and the role.
    first = dashboard.page_data(r.json, "guide")["actions"][0]
    said = " ".join([first["title"], first["why"], *first["more"]])
    assert first["id"] == "exposed" and "internet" in first["title"]
    assert "etl/loader" in said and "etl-role" in said and "cluster data" in said
    assert "vault" in said and "not read" in said
    assert "vault" in section(r.md, "Inside Kubernetes")
    assert section(r.md, "Five things to fix first").strip().startswith("1. **" + first["title"])


def test_start_screen_lists_every_cluster_and_what_was_not_read_is_never_safe(tmp_path):
    fixture = two_clusters(tmp_path)
    said = run(tmp_path, fixture, *configs(tmp_path), "--preflight", confirm=False).stdout
    lines = {name: next(x for x in said.splitlines() if x.startswith(f"  Cluster {name} ("))
             for name in ("shop", "data", "vault")}
    assert "will be read" in lines["shop"] and "will be read" in lines["data"] and "data-view" in lines["data"]
    assert "no kubeconfig" in lines["vault"]
    refused = configs(tmp_path, **{"data-view down": "You must be logged in to the server (Unauthorized)",
                                   **{f"data-view {kind}": REFUSED
                                      for kind in ("services", "ingresses", "pods", "serviceaccounts")}})
    said = run(tmp_path, fixture, *refused, "--preflight", confirm=False).stdout
    assert re.search(r"Cluster data \(us-east-1\).*REFUSED", said)
    plain = run(tmp_path, fixture, "--preflight", confirm=False).stdout
    assert all(re.search(rf"Cluster {name} \(us-east-1\): no kubeconfig", plain) for name in ("shop", "data", "vault"))
    # Nothing was found in the one cluster read, so the others must be named wherever "no path" is said.
    empty = configs(tmp_path)
    one = json.loads((tmp_path / "kubeconfig").read_text())
    one.update({"shop services": {"items": []}, "shop ingresses": {"items": []}})
    (tmp_path / "kubeconfig").write_text(json.dumps(one))
    second = json.loads((tmp_path / "second").read_text())
    second.update({f"data-view {kind}": REFUSED for kind in ("services", "ingresses", "pods", "serviceaccounts")})
    (tmp_path / "second").write_text(json.dumps(second))
    r = run(tmp_path, fixture, *empty)
    assert {c["cluster"] for c in r.json["kubernetes"]["unread"]} == {"data", "vault"}
    assert [c["cluster"] for c in r.json["kubernetes"]["clusters"]] == ["shop"]
    # Here nothing calls for the "open to the internet" row, so the first screen says it above the list.
    page = dashboard.page_data(r.json, "guide")
    words = " ".join([*page["gaps"], *(x for a in page["actions"] for x in a["more"])])
    assert "No likely path" not in words and "2 of 3 clusters were not read" in words
    inside = section(r.md, "Inside Kubernetes")
    assert "None was found in what was read" not in inside and "`data`" in inside and "`vault`" in inside


@browser
def test_first_tab_of_the_break_in_example_fits_a_laptop_screen(tmp_path):
    text = (ROOT / "examples" / "breakin" / "report.html").read_text()
    text = re.sub(r'<meta http-equiv="Content-Security-Policy"[^>]*>', "", text)
    text = text.replace("</body>", "<script>var rows=document.querySelector('.actions');"
                        "while(rows.children.length<12)rows.append(rows.children[1].cloneNode(true));"
                        "document.body.dataset.bottom=Math.ceil("
                        "document.querySelector('.actions').getBoundingClientRect().bottom+scrollY);"
                        "document.body.dataset.view=innerWidth+'x'+innerHeight</script></body>")
    page = tmp_path / "page.html"
    page.write_text(text)
    shown = subprocess.run(
        [CHROME, "--headless", "--disable-gpu", "--no-first-run", f"--user-data-dir={tmp_path / 'profile'}",
         "--window-size=1440,900", "--virtual-time-budget=3000", "--dump-dom", page.as_uri()],
        capture_output=True, text=True, timeout=60).stdout
    assert int(re.search(r'data-bottom="(\d+)"', shown).group(1)) <= 900
    assert 'data-action="exposed"' in shown.split('class="actions"')[1].split("</li>")[0]
