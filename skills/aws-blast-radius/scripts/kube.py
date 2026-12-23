"""Optional Kubernetes reads (--kubeconfig), and the join from a public load balancer to the roles behind it.

Every cluster read goes through get, which refuses anything that is not listed in ALLOWED. Only the few
fields used here are kept: environment values, other annotations and the rest are dropped as each answer
is read. Nothing is matched by a look-alike name: a load balancer is matched by the address Kubernetes
reports for it, a server by the node name of the pod, a cluster by its API address.
"""
import fnmatch
import json
import os
import subprocess

import dashboard
from rights import as_list, names_action

# Only `kubectl get` of these. No secrets or config maps.
ALLOWED = ("services", "ingresses", "pods", "serviceaccounts")
# And `kubectl auth can-i`, which only asks, for these changes: (verb, resource, in words).
CHANGES = (("create", "pods", "create pods"), ("create", "pods/exec", "run commands in pods"),
           ("delete", "pods", "delete pods"), ("patch", "deployments", "change deployments"),
           ("delete", "deployments", "delete deployments"),
           ("create", "clusterrolebindings", "give out cluster rights"))
CAN_I = {(verb, resource) for verb, resource, _ in CHANGES} | {("list", resource) for resource in ALLOWED}
ROLE_NOTE = "eks.amazonaws.com/role-arn"


class NotAllowed(Exception):
    pass


def plain_reason(error_text, exit_code):
    """Why kubectl failed, in words. Its message is never copied."""
    if "getting credentials" in error_text or "Unauthorized" in error_text or "must be logged in" in error_text:
        return "access refused: the cluster did not accept this sign-in"
    if "forbidden" in error_text.lower():
        return "access refused: this identity may not list these in the cluster"
    if any(x in error_text for x in ("Unable to connect", "i/o timeout", "no such host", "connection refused")):
        return "could not reach the cluster API, it may be private"
    return f"kubectl stopped with exit code {exit_code} and did not say why"


def start_kubectl(argv):
    """The only place kubectl is started. None if it timed out."""
    try:
        return subprocess.run(["kubectl", *argv], env=dict(os.environ, AWS_PAGER=""), capture_output=True,
                              text=True, timeout=600)
    except FileNotFoundError:
        raise SystemExit("kubectl is not installed. It is needed for --kubeconfig.")
    except subprocess.TimeoutExpired:
        return None


def run_kubectl(argv):
    done = start_kubectl(argv)
    if done is None:
        return None, "timed out"
    if done.returncode != 0:
        return None, plain_reason(done.stderr, done.returncode)
    try:
        return json.loads(done.stdout), ""
    except ValueError:
        return None, "the answer was cut off or could not be read"


def contexts(path):
    """[(context, API address)] from the kubeconfig. Reads the file only, no cluster."""
    answer, reason = run_kubectl(["config", "view", "--output=json", f"--kubeconfig={path}"])
    if answer is None:
        raise SystemExit(f"Could not read the kubeconfig {path}: {reason}.")
    servers = {c["name"]: c["cluster"].get("server", "") for c in answer.get("clusters") or []}
    return [(c["name"], servers.get(c["context"]["cluster"], "")) for c in answer.get("contexts") or []]


def address(url):
    return url.lower().rstrip("/").removesuffix(":443")


def get(path, context, resource):
    """One allowed list, over all namespaces. Returns (items, "") or (None, plain reason)."""
    if resource not in ALLOWED:
        raise NotAllowed(f"kubectl get {resource} is not on the read-only list")
    answer, reason = run_kubectl([f"--kubeconfig={path}", f"--context={context}", "get", resource,
                                  "--all-namespaces", "--output=json", "--request-timeout=60s"])
    return (None, reason) if answer is None else (answer.get("items") or [], "")


def can_i(path, context, verb, resource):
    """One allowed question, in all namespaces. Returns (True or False, "") or (None, plain reason)."""
    if (verb, resource) not in CAN_I:
        raise NotAllowed(f"kubectl auth can-i {verb} {resource} is not on the list")
    name, _, part = resource.partition("/")
    done = start_kubectl([f"--kubeconfig={path}", f"--context={context}", "auth", "can-i", verb, name,
                          "--all-namespaces", "--request-timeout=20s",
                          *([f"--subresource={part}"] if part else [])])
    if done is None:
        return None, "timed out"
    said = done.stdout.strip()
    if said.startswith(("yes", "no")):  # "no" also exits with 1
        return said.startswith("yes"), ""
    return None, plain_reason(done.stderr, done.returncode)


def access(path, context):
    """What this context may do: (lists refused, changes allowed, changes not known, why not reached)."""
    refused, allowed, unknown = [], [], 0
    for resource in ALLOWED:
        yes, reason = can_i(path, context, "list", resource)
        if yes is None:
            return [], [], 0, reason
        if not yes:
            refused.append(resource)
    for verb, resource, words in CHANGES:
        yes, _ = can_i(path, context, verb, resource)
        unknown += yes is None
        if yes:
            allowed.append(words)
    return refused, allowed, unknown, ""


def hosts(item):
    """The load balancer addresses Kubernetes reports for a service or ingress."""
    found = ((item.get("status") or {}).get("loadBalancer") or {}).get("ingress") or []
    return [h["hostname"].lower().rstrip(".") for h in found if h.get("hostname")]


def backends(spec):
    """The services an ingress sends to."""
    found = [spec.get("defaultBackend") or {}]
    for rule in spec.get("rules") or []:
        found += [p.get("backend") or {} for p in (rule.get("http") or {}).get("paths") or []]
    return sorted({b["service"]["name"] for b in found if b.get("service")})


def keep(resource, item):
    """The only fields of an object that are kept."""
    meta, spec = item.get("metadata") or {}, item.get("spec") or {}
    kept = {"namespace": meta.get("namespace", ""), "name": meta.get("name", "")}
    if resource == "services":
        kept.update(selector=spec.get("selector") or {}, hosts=hosts(item))
    elif resource == "ingresses":
        kept.update(backends=backends(spec), hosts=hosts(item))
    elif resource == "serviceaccounts":
        kept["role"] = (meta.get("annotations") or {}).get(ROLE_NOTE, "")
    else:
        if (item.get("status") or {}).get("phase") in ("Succeeded", "Failed"):
            return None
        kept = {"namespace": kept["namespace"], "labels": meta.get("labels") or {},
                "account": spec.get("serviceAccountName") or "default", "node": spec.get("nodeName", ""),
                "host_network": bool(spec.get("hostNetwork"))}
    return kept


def read(path, context_list, eks, miss):
    """Each context whose API address is one of this account's clusters.

    eks: {API address: {"cluster", "region", "issuer"}}. miss(what, region, why) records what was not read.
    """
    found = []
    for context, server in context_list:
        cluster = eks.get(address(server))
        if not cluster:
            miss(f"kubernetes context {context}", "all",
                 "its API address is not an EKS cluster found in this account and these regions, so it was not read")
            continue
        if any(c["cluster"] == cluster["cluster"] and c["region"] == cluster["region"] for c in found):
            continue
        cluster = dict(cluster, not_read=[])
        for resource in ALLOWED:
            items, reason = get(path, context, resource)
            if items is None:
                cluster["not_read"].append(resource)
                miss(f"kubernetes {resource} in {cluster['cluster']}", cluster["region"], reason)
            cluster[resource] = [kept for kept in (keep(resource, i) for i in items or []) if kept]
        found.append(cluster)
    for cluster in eks.values():
        if not any(c["cluster"] == cluster["cluster"] and c["region"] == cluster["region"] for c in found):
            miss(f"kubernetes in cluster {cluster['cluster']}", cluster["region"], "no context for it in the kubeconfig")
    return found


def trusts(role, issuer, subject):
    """Do the role's trust rules clearly let this service account of this cluster use it?"""
    provider = "oidc-provider/" + issuer.removeprefix("https://")
    for s in role["trust"]:
        principal = s.get("Principal")
        if s.get("Effect") != "Allow" or not isinstance(principal, dict) \
                or not names_action(s, "sts:AssumeRoleWithWebIdentity") \
                or not any(p.endswith(provider) for p in as_list(principal.get("Federated"))):
            continue
        for operator, tests in (s.get("Condition") or {}).items():
            for key, value in tests.items():
                if key.endswith(":sub"):
                    exact = operator == "StringEquals" and subject in as_list(value)
                    like = operator == "StringLike" and any(fnmatch.fnmatchcase(subject, v) for v in as_list(value))
                    if not (exact or like):
                        break
                elif not key.endswith(":aud"):
                    break
            else:
                continue
            break
        else:
            return True
    return False


def node_way(pod, server):
    """Why this pod can fetch its server's role keys from the metadata service, or ''."""
    if not server["metadata_on"]:
        return ""
    if pod["host_network"]:
        return "host network"
    if server["tokens"] != "required":
        return "old metadata version allowed (IMDSv1), which the hop limit does not stop"
    return f"hop limit {server['hops']}" if (server["hops"] or 1) >= 2 else ""


def account_roles(cluster, iam, account, pod_roles):
    """({(namespace, service account): [(role, how)]}, roles named but not confirmed)."""
    found, unsure = {}, []
    for item in cluster["serviceaccounts"]:
        if not item["role"]:
            continue
        name = item["role"].rsplit("/", 1)[-1]
        role = (iam or {}).get("roles", {}).get(name)
        if f":{account}:role/" not in item["role"]:
            why = "the role is in another account, which was not checked"
        elif not role or role["arn"] != item["role"]:
            why = "the role was not found or could not be read"
        elif not trusts(role, cluster["issuer"],
                        f"system:serviceaccount:{item['namespace']}:{item['name']}"):
            why = "the role's trust rules do not clearly let this service account use it"
        else:
            found[(item["namespace"], item["name"])] = [(name, "IRSA")]
            continue
        unsure.append({"cluster": cluster["cluster"], "app": f"{item['namespace']}/{item['name']}",
                       "role": name, "why": why})
    for p in pod_roles:
        if p["how"] == "EKS Pod Identity" and p.get("region") == cluster["region"]:
            name, namespace, account_name = (p["app"].split("/", 2) + ["", ""])[:3]
            if name == cluster["cluster"]:
                found.setdefault((namespace, account_name), []).append((p["role"], "EKS Pod Identity"))
    return found, unsure


def reached(cluster, balancer):
    """{(namespace, service): [how the balancer reaches it]}, by the address Kubernetes reports."""
    found = {}
    for service in cluster["services"]:
        if balancer["dns"] in service["hosts"]:
            found.setdefault((service["namespace"], service["name"]), []).append(
                f"service {service['namespace']}/{service['name']}")
    for ingress in cluster["ingresses"]:
        if balancer["dns"] in ingress["hosts"]:
            for name in ingress["backends"]:
                found.setdefault((ingress["namespace"], name), []).append(
                    f"ingress {ingress['namespace']}/{ingress['name']} to service {ingress['namespace']}/{name}")
    return found


def join(clusters, balancers, instances, pod_roles, iam, account, rows, clean):
    """Public load balancer to pods to service account to role. rows are the flagged roles."""
    harm = {r["name"]: r for r in rows if dashboard.harmful(r)}
    servers = {i["private_dns"]: i for i in instances if i["private_dns"]}
    by_profile = {p: name for name, r in (iam or {}).get("roles", {}).items() for p in r["instance_profiles"]}
    behind, node_pods, unsure, matched, unmatched_nodes = {}, {}, [], set(), {}

    def words(role):
        return dashboard.harm_words(harm[role]) if role in harm else ""

    for cluster in clusters:
        roles, not_confirmed = account_roles(cluster, iam, account, pod_roles)
        unsure += not_confirmed
        on_node = []  # one entry per pod: (its way to the node's role) or None
        for pod in cluster["pods"]:
            server = servers.get(pod["node"].lower())
            way = None
            if not server:
                unmatched_nodes.setdefault(cluster["cluster"], set()).add(pod["node"])
            else:
                role = by_profile.get(server["profile"], server["profile"])
                why = node_way(pod, server) if role else ""
                if why:
                    way = (role, why)
                    key = (cluster["cluster"], f"{pod['namespace']}/{pod['account']}", role, why)
                    node_pods[key] = node_pods.get(key, 0) + 1
            on_node.append(way)
        for balancer in balancers:
            for (namespace, name), through in reached(cluster, balancer).items():
                selector = next((s["selector"] for s in cluster["services"]
                                 if (s["namespace"], s["name"]) == (namespace, name)), {})
                for number, pod in enumerate(cluster["pods"]):
                    if not selector or pod["namespace"] != namespace \
                            or any(pod["labels"].get(k) != v for k, v in selector.items()):
                        continue
                    label = balancer["service"] or balancer["name"]
                    entry = behind.setdefault((label, cluster["cluster"], namespace, pod["account"]),
                                              {"through": [], "pods": set(), "roles": [], "node": []})
                    matched.add(balancer["name"])
                    entry["pods"].add(number)
                    entry["through"] += [t for t in through if t not in entry["through"]]
                    entry["roles"] = roles.get((namespace, pod["account"]), [])
                    if on_node[number] and on_node[number] not in entry["node"]:
                        entry["node"].append(on_node[number])

    joined, paths = [], []
    for (label, cluster, namespace, account_name), entry in sorted(behind.items()):
        base = {"balancer": clean(label), "through": [clean(t, 300) for t in entry["through"]],
                "cluster": clean(cluster), "app": clean(f"{namespace}/{account_name}"), "pods": len(entry["pods"])}
        joined.append(dict(base, roles=[{"role": clean(r), "how": how} for r, how in entry["roles"]]))
        ways = entry["roles"] + [(role, f"the node's role ({why})") for role, why in entry["node"]]
        paths += [dict(base, role=clean(role), how=how, harm=words(role)) for role, how in ways if role in harm]
    paths.sort(key=lambda p: (dashboard.harm_rank(harm[p["role"]]), p["app"], p["balancer"]))
    on_nodes = [{"cluster": clean(c), "app": clean(app), "role": clean(role), "why": why, "pods": n,
                 "harm": words(role)} for (c, app, role, why), n in node_pods.items()]
    on_nodes.sort(key=lambda p: (not p["harm"], p["cluster"], p["app"]))
    return {
        "read": True,
        "clusters": [{"cluster": clean(c["cluster"]), "region": c["region"], "pods": len(c["pods"]),
                      "not_read": c["not_read"]} for c in clusters],
        "services": joined, "paths": paths, "node_role_pods": on_nodes,
        "unconfirmed": [{k: clean(v) for k, v in u.items()} for u in unsure],
        "unmatched": [clean(b["service"] or b["name"]) for b in balancers if b["name"] not in matched],
        "unmatched_nodes": {clean(c): len(n) for c, n in unmatched_nodes.items()},
    }
