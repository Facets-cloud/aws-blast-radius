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
TOOL_NOTE = "iam.amazonaws.com/role"  # kube2iam and kiam read the role a pod names here
TOOLS = ("kube2iam", "kiam")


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
                "host_network": bool(spec.get("hostNetwork")),
                "named_role": (meta.get("annotations") or {}).get(TOOL_NOTE, ""), **role_tool(spec)}
    return kept


def role_tool(spec):
    """If this pod is kube2iam or kiam: which, and the two settings that matter. Its other flags are dropped."""
    for c in spec.get("containers") or []:
        name = next((t for t in TOOLS if t in c.get("image", "")), "")
        if name:
            flags = dict(a.partition("=")[::2] for a in (c.get("command") or []) + (c.get("args") or []))
            auto = flags.get("--auto-discover-default-role") in ("", "true")
            return {"tool": name, "default_role": flags.get("--default-role", ""), "node_default": auto,
                    "intercepts": flags.get("--iptables") in ("", "true")}
    return {}


def read(context_list, eks, miss):
    """Each of this account's clusters that has a context. context_list: [(kubeconfig, context, API address)].

    A cluster with several contexts is read with the first one that works, list by list.
    eks: {API address: {"cluster", "region", "issuer"}}. miss(what, region, why) records what was not read.
    """
    ways = {}
    for path, context, server in context_list:
        if address(server) not in eks:
            miss(f"kubernetes context {context}", "all",
                 "its API address is not an EKS cluster found in this account and these regions, so it was not read")
            continue
        ways.setdefault(address(server), []).append((path, context))
    found = []
    for server, cluster in eks.items():
        if server not in ways:
            miss(f"kubernetes in cluster {cluster['cluster']}", cluster["region"], "no context for it in the kubeconfig")
            continue
        cluster = dict(cluster, not_read=[])
        for resource in ALLOWED:
            for path, context in ways[server]:
                items, reason = get(path, context, resource)
                if items is not None:
                    break
            if items is None:
                cluster["not_read"].append(resource)
                miss(f"kubernetes {resource} in {cluster['cluster']}", cluster["region"], reason)
            cluster[resource] = [kept for kept in (keep(resource, i) for i in items or []) if kept]
        found.append(cluster)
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


def lets_take(role, node, iam):
    """Do the role's trust rules let this server role take it? True, "limited" (a condition) or False."""
    limited = False
    for s in role["trust"]:
        if s.get("Effect") != "Allow" or not names_action(s, "sts:AssumeRole"):
            continue
        principal = s.get("Principal")
        trusted = ["*"] if principal == "*" else as_list((principal or {}).get("AWS"))
        arn = iam["roles"][node]["arn"]
        account = arn.split(":")[4]
        named = arn in trusted or "*" in trusted
        # The whole account is trusted: the server role also needs the right to take roles.
        whole = bool({account, f"arn:aws:iam::{account}:root"} & set(trusted)) and any(
            n.get("Effect") == "Allow" and names_action(n, "sts:AssumeRole") for n in iam["roles"][node]["statements"])
        if named or whole:
            if "Condition" not in s:
                return True
            limited = "limited"
    return limited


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
    by_profile = {p: name for name, r in (iam or {}).get("roles", {}).items() for p in r["instance_profiles"]}
    behind, node_pods, unsure, matched, unmatched_nodes, empty = {}, {}, [], set(), {}, set()

    not_understood = []

    def words(role):
        return dashboard.harm_words(harm[role]) if role in harm else ""

    def by_tool(pod, tool, node, nodes):
        """(role given, way to the node's role, why not confirmed) for a pod whose calls the tool answers."""
        named = pod["named_role"] or tool["default_role"]
        if not named:
            if tool["node_default"] and node:
                return "", (node, f"{tool['tool']} gives it to pods that name no role"), ""
            return "", None, ""
        name = named.rsplit("/", 1)[-1]
        role = (iam or {}).get("roles", {}).get(name)
        if not role:
            return "", None, (name, "the role was not found in this account or could not be read")
        answers = [lets_take(role, n, iam) for n in ([node] if node else nodes) if n in iam["roles"]]
        if True in answers:
            return name, None, ""
        why = ("a condition on its trust rules may stop the server's role taking it" if "limited" in answers
               else "its trust rules do not let the server's role take it")
        return "", None, (name, why)

    names_ = [c["cluster"] for c in clusters]
    for cluster in clusters:
        # Two regions can each have a cluster of the same name.
        here = cluster["cluster"]
        if names_.count(here) > 1:
            here = f"{here} ({cluster['region']})"
        # Two clusters can use the same node addresses, so look only at this cluster's own servers.
        mine = [i for i in instances if i["region"] == cluster["region"] and i["cluster"] in ("", cluster["cluster"])]
        servers = {i["private_dns"]: i for i in sorted(mine, key=lambda i: bool(i["cluster"])) if i["private_dns"]}
        roles, not_confirmed = account_roles(cluster, iam, account, pod_roles)
        unsure += [dict(u, cluster=here) for u in not_confirmed]
        tool = next((p for p in cluster["pods"] if p.get("tool")), None)
        if tool and tool["tool"] == "kube2iam" and not tool["intercepts"]:
            not_understood.append(f"{here}: kube2iam does not set up the network rules itself, "
                                  "so which pods it covers is not known.")
        nodes = sorted({by_profile.get(i["profile"], i["profile"]) for i in mine
                        if i["cluster"] == cluster["cluster"] and i["profile"]})
        on_node = []  # one entry per pod: (its way to the node's role) or None
        given = []    # one entry per pod: the role kube2iam or kiam gives it, or ''
        for pod in cluster["pods"]:
            server = servers.get(pod["node"].lower())
            way, role_given = None, ""
            node = by_profile.get(server["profile"], server["profile"]) if server else ""
            app = f"{pod['namespace']}/{pod['account']}"
            if not server:
                unmatched_nodes.setdefault(here, set()).add(pod["node"])
            # A pod on the host network is not intercepted: it reaches the metadata service directly.
            if tool and not pod["host_network"]:
                role_given, way, doubt = by_tool(pod, tool, node, nodes)
                if doubt:
                    entry = {"cluster": here, "app": app, "role": doubt[0], "why": doubt[1]}
                    if entry not in unsure:
                        unsure.append(entry)
                # Without its own network rules, the server's metadata settings still count.
                if not way and tool["tool"] == "kube2iam" and not tool["intercepts"] and node:
                    why = node_way(pod, server)
                    way = (node, why) if why else None
            elif node:
                why = node_way(pod, server)
                way = (node, why) if why else None
            if not tool and pod["named_role"]:
                text = (f"{here}: some pods name a role ({TOOL_NOTE}), but the tool that "
                        "gives it was not found.")
                if text not in not_understood:
                    not_understood.append(text)
            if way:
                key = (here, app, *way)
                node_pods[key] = node_pods.get(key, 0) + 1
            on_node.append(way)
            given.append(role_given)
        for balancer in balancers:
            targets = reached(cluster, balancer)
            selectors = [next((s["selector"] for s in cluster["services"]
                               if (s["namespace"], s["name"]) == target), {}) for target in targets]
            if targets and all(selectors) and not set(cluster["not_read"]) & {"services", "ingresses", "pods"} \
                    and not any(p["namespace"] == namespace and all(p["labels"].get(k) == v for k, v in s.items())
                                for (namespace, _), s in zip(targets, selectors) for p in cluster["pods"]):
                empty.add(balancer["name"])
            for (namespace, name), through in targets.items():
                selector = next((s["selector"] for s in cluster["services"]
                                 if (s["namespace"], s["name"]) == (namespace, name)), {})
                for number, pod in enumerate(cluster["pods"]):
                    if not selector or pod["namespace"] != namespace \
                            or any(pod["labels"].get(k) != v for k, v in selector.items()):
                        continue
                    label = balancer["service"] or balancer["name"]
                    entry = behind.setdefault((label, here, namespace, pod["account"]),
                                              {"through": [], "pods": set(), "roles": [], "node": []})
                    matched.add(balancer["name"])
                    entry["pods"].add(number)
                    entry["through"] += [t for t in through if t not in entry["through"]]
                    found = list(roles.get((namespace, pod["account"]), []))
                    if given[number]:
                        found.append((given[number], tool["tool"]))
                    entry["roles"] += [r for r in found if r not in entry["roles"]]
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
    empty -= matched
    unmatched = [b for b in balancers if b["name"] not in matched | empty]
    if unsure:
        not_understood.append("Some roles that apps name could not be confirmed.")
    if unmatched_nodes:
        not_understood.append("Some pods run on servers that could not be matched.")
    if unmatched:
        not_understood.append("Some public load balancers could not be followed to a pod.")
    return {
        "read": True,
        "not_understood": [clean(x, 300) for x in not_understood],
        "empty": [clean(b["service"] or b["name"]) for b in balancers if b["name"] in empty],
        "clusters": [{"cluster": clean(c["cluster"]), "region": c["region"], "pods": len(c["pods"]),
                      "not_read": c["not_read"]} for c in clusters],
        "services": joined, "paths": paths, "node_role_pods": on_nodes,
        "unconfirmed": [{k: clean(v) for k, v in u.items()} for u in unsure],
        "unmatched": [clean(b["service"] or b["name"]) for b in unmatched],
        "unmatched_nodes": {clean(c): len(n) for c, n in unmatched_nodes.items()},
    }
