#!/usr/bin/env python3
"""Security spec for the Kubernetes Elasticsearch data store.

An in-cluster pod that is not the Monocle API or crawler, and that presents
no credentials, must not be able to list, read, change, or delete indexed
changes and issues, and must not be able to insert a cached author name that
the author search page renders as a script.

The check follows the manifests under k8s/. Network admission is the Kubernetes
1.29 NetworkPolicy rule: a pod is open to every other pod unless a policy
selects it and lists Ingress. When that path is open, the test starts
Elasticsearch 7.17.26 with the docker image config and the container
environment from k8s/elastic-deployment.yaml and repeats the index operations.

This file is expected to fail while those manifests leave the store open.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
K8S = REPO / "k8s"
IMAGE_CONFIG = (
    'cluster.name: "docker-cluster"\n'
    "network.host: 0.0.0.0\n"
)
PRIVATE_TITLE = "monocle-private-change-title"
PRIVATE_TEXT = "monocle-private-change-text"
REWRITTEN_TEXT = "monocle-private-change-text-rewritten"
ISSUE_TEXT = "monocle-private-issue-text"
AUTHOR_MUID = 'injected");throw new Error("cached-author");//'
INDEX = "monocle.changes.1.demo"
CHANGE_ID = "change-private-1"
ISSUE_ID = "issue-private-1"
AUTHOR_ID = "author-private-1"


def load_manifests():
    docs = []
    for path in sorted(K8S.glob("*.yaml")):
        text = path.read_text()
        for doc in yaml.safe_load_all(text):
            if isinstance(doc, dict) and doc.get("kind"):
                docs.append(doc)
    return docs


def container_env(deployment):
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    env = {}
    for item in container.get("env") or []:
        if "value" in item:
            env[str(item["name"])] = str(item["value"])
    return env, container


def pod_labels(deployment):
    return dict(deployment["spec"]["template"]["metadata"].get("labels") or {})


def selector_matches(selector, labels):
    """Kubernetes label selector. An empty selector matches everything."""
    if selector is None:
        return False
    if not selector:
        return True
    for key, value in (selector.get("matchLabels") or {}).items():
        if labels.get(key) != value:
            return False
    for expr in selector.get("matchExpressions") or []:
        key = expr["key"]
        operator = expr["operator"]
        values = expr.get("values") or []
        present = key in labels
        current = labels.get(key)
        if operator == "In" and current not in values:
            return False
        if operator == "NotIn" and present and current in values:
            return False
        if operator == "Exists" and not present:
            return False
        if operator == "DoesNotExist" and present:
            return False
    return True


def effective_policy_types(spec):
    declared = spec.get("policyTypes")
    if declared:
        return list(declared)
    types = ["Ingress"]
    if "egress" in spec:
        types.append("Egress")
    return types


def port_matches(entry, number, names):
    protocol = str(entry.get("protocol") or "TCP").upper()
    if protocol != "TCP":
        return False
    if "port" not in entry:
        return True
    raw = entry["port"]
    if isinstance(raw, int) or (isinstance(raw, str) and raw.isdigit()):
        start = int(raw)
        end = int(entry.get("endPort", start))
        return start <= number <= end
    return str(raw) in names


def rule_ports_match(rule, number, names):
    ports = rule.get("ports")
    if not ports:
        return True
    return any(port_matches(entry, number, names) for entry in ports)


def cidr_allows_any_pod(block):
    cidr = str(block.get("cidr") or "")
    return cidr in ("0.0.0.0/0", "::/0") and not block.get("except")


def peer_matches(peer, attacker, policy_namespace):
    block = peer.get("ipBlock")
    if block:
        return cidr_allows_any_pod(block)
    pod_sel = peer.get("podSelector") if "podSelector" in peer else None
    ns_sel = peer.get("namespaceSelector") if "namespaceSelector" in peer else None
    if pod_sel is None and ns_sel is None:
        return False
    if ns_sel is None:
        namespace_ok = attacker["namespace"] == policy_namespace
    else:
        namespace_ok = selector_matches(ns_sel, attacker["namespace_labels"])
    if pod_sel is None:
        pod_ok = True
    else:
        pod_ok = selector_matches(pod_sel, attacker["labels"])
    return namespace_ok and pod_ok


def rule_allows(rule, attacker, policy_namespace, number, names):
    if not rule_ports_match(rule, number, names):
        return False
    sources = rule.get("from")
    if not sources:
        return True
    return any(peer_matches(peer, attacker, policy_namespace) for peer in sources)


def ingress_allowed(policies, target_labels, target_port, target_port_names, attacker):
    """True when Kubernetes would deliver the attacker's TCP connection.

    A selected pod is isolated for ingress only when a selecting policy has
    Ingress in its policy types. Isolated pods accept a connection when any
    ingress rule across those policies matches. The pod's node is not an
    attacker here.
    """
    selecting = []
    for policy in policies:
        spec = policy.get("spec") or {}
        if selector_matches(spec.get("podSelector") or {}, target_labels):
            selecting.append(policy)
    isolating = [
        policy
        for policy in selecting
        if "Ingress" in effective_policy_types(policy.get("spec") or {})
    ]
    if not isolating:
        return True
    for policy in isolating:
        spec = policy.get("spec") or {}
        namespace = (policy.get("metadata") or {}).get("namespace") or "default"
        for rule in spec.get("ingress") or []:
            if rule_allows(rule, attacker, namespace, target_port, target_port_names):
                return True
    return False


def elastic_port(deployment, service):
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    names = []
    number = 9200
    for port in container.get("ports") or []:
        if "containerPort" in port:
            number = int(port["containerPort"])
        if port.get("name"):
            names.append(str(port["name"]))
    if service:
        for port in service["spec"].get("ports") or []:
            target = port.get("targetPort", port.get("port"))
            if isinstance(target, int) or (isinstance(target, str) and str(target).isdigit()):
                number = int(target)
            elif target:
                names.append(str(target))
    return number, names


class HandlerCapture(HTMLParser):
    def __init__(self):
        super().__init__()
        self.handlers = []

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if key == "onclick":
                self.handlers.append(value or "")


def html_escape(value):
    """blaze-builder 0.4.2.3 wordHtmlEscaped for the characters it rewrites."""
    out = []
    for char in value:
        if char == "<":
            out.append("&lt;")
        elif char == ">":
            out.append("&gt;")
        elif char == "&":
            out.append("&amp;")
        elif char == '"':
            out.append("&quot;")
        elif char == "'":
            out.append("&#39;")
        elif char == "\x7f" or (ord(char) < 32 and char not in "\t\n\r"):
            continue
        else:
            out.append(char)
    return "".join(out)


def author_search_markup(index_name, muid):
    """Same interpolation as Monocle.Api.ServerHTMX.authorToMarkup."""
    click = 'pushToRouter("%s","author","%s")' % (index_name, muid)
    return '<a onclick="%s">%s</a>' % (html_escape(click), html_escape(muid))


def onclick_values(markup):
    parser = HandlerCapture()
    parser.feed(markup)
    return parser.handlers


class Response:
    def __init__(self, status, body):
        self.status = status
        self.body = body

    @property
    def ok(self):
        return 200 <= self.status < 300


class ElasticNode:
    def __init__(self, home, env_settings):
        self.home = Path(home)
        self.env_settings = env_settings
        self.proc = None
        self.base = None
        self.conf_dir = None
        self.data_dir = None

    def start(self):
        if not (self.home / "bin" / "elasticsearch").is_file():
            raise unittest.SkipTest(
                "Elasticsearch 7.17.26 binary not found at %s" % self.home
            )
        self.conf_dir = Path(tempfile.mkdtemp(prefix="monocle-es-conf-"))
        self.data_dir = Path(tempfile.mkdtemp(prefix="monocle-es-data-"))
        logs = self.data_dir / "logs"
        logs.mkdir()
        for name in os.listdir(self.home / "config"):
            source = self.home / "config" / name
            target = self.conf_dir / name
            if source.is_dir():
                shutil.copytree(source, target)
            else:
                shutil.copy2(source, target)
        port = free_port()
        yml = IMAGE_CONFIG + (
            "http.port: %s\npath.data: %s\npath.logs: %s\n"
            % (port, self.data_dir / "data", logs)
        )
        (self.conf_dir / "elasticsearch.yml").write_text(yml)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin"),
            "HOME": str(self.data_dir),
            "ES_PATH_CONF": str(self.conf_dir),
        }
        for key, value in self.env_settings.items():
            env[key] = value
        self.proc = subprocess.Popen(
            [str(self.home / "bin" / "elasticsearch"), *docker_setting_args(self.env_settings)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self.base = "http://127.0.0.1:%s" % port
        deadline = time.time() + 120
        last_error = None
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace")[-4000:]
                raise RuntimeError("Elasticsearch exited before serving HTTP\n" + err)
            try:
                request(self.base + "/", method="GET")
                return
            except Exception as exc:
                last_error = exc
                time.sleep(1)
        raise RuntimeError("Elasticsearch did not accept HTTP: %s" % last_error)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.conf_dir:
            shutil.rmtree(self.conf_dir, ignore_errors=True)
        if self.data_dir:
            shutil.rmtree(self.data_dir, ignore_errors=True)


def docker_setting_args(env_settings):
    """Flags the 7.17.26 image adds from the container environment.

    distribution/docker replaces ES_DISTRIBUTION_TYPE=tar with docker in
    bin/elasticsearch-env, and that branch turns dotted settings and
    ES_SETTING_* variables into -E arguments.
    """
    args = []
    dotted = re.compile(r"^[-a-z0-9_]+(\.[-a-z0-9_]+)+$")
    setting = re.compile(r"^ES_SETTING(_{1,2}[A-Z]+)+$")
    for key, value in env_settings.items():
        if value == "":
            continue
        if dotted.match(key):
            args.append("-E%s=%s" % (key, value))
        elif setting.match(key):
            name = key[len("ES_SETTING_") :]
            name = name.replace("_", ".").replace("..", "_").lower()
            args.append("-E%s=%s" % (name, value))
    return args


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def request(url, method="GET", payload=None):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return Response(resp.status, resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        return Response(exc.code, exc.read().decode("utf-8", "replace"))


class UnauthenticatedElasticStoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = load_manifests()
        cls.deployment = next(
            doc for doc in docs if doc["kind"] == "Deployment" and doc["metadata"]["name"] == "elastic"
        )
        cls.service = next(
            (doc for doc in docs if doc["kind"] == "Service" and doc["metadata"]["name"] == "elastic"),
            None,
        )
        cls.policies = [doc for doc in docs if doc["kind"] == "NetworkPolicy"]
        cls.env, _container = container_env(cls.deployment)
        cls.labels = pod_labels(cls.deployment)
        cls.port, cls.port_names = elastic_port(cls.deployment, cls.service)
        attackers = [
            {
                "namespace": "default",
                "namespace_labels": {},
                "labels": {"app.kubernetes.io/name": "other-workload"},
            },
            {
                "namespace": "other",
                "namespace_labels": {},
                "labels": {"app.kubernetes.io/name": "other-namespace-workload"},
            },
        ]
        cls.reachable = [
            attacker
            for attacker in attackers
            if ingress_allowed(cls.policies, cls.labels, cls.port, cls.port_names, attacker)
        ]
        cls.node = None
        if cls.reachable:
            home = os.environ.get(
                "ELASTICSEARCH_HOME", "/tmp/es-dl/elasticsearch-7.17.26"
            )
            cls.node = ElasticNode(home, cls.env)
            cls.node.start()

    @classmethod
    def tearDownClass(cls):
        if cls.node:
            cls.node.stop()

    def record_if_open(self, failures, response, secret):
        if not self.reachable:
            return
        if response.ok or (secret and secret in response.body):
            failures.append(
                "status %s body %s" % (response.status, response.body[:500])
            )

    def test_list_indices_is_closed(self):
        if not self.reachable:
            return
        listed = request(self.node.base + "/_cat/indices?format=json")
        failures = []
        self.record_if_open(failures, listed, INDEX)
        self.assertFalse(failures, "index list is readable without credentials:\n" + "\n".join(failures))

    def test_change_and_issue_documents_cannot_be_read_changed_or_deleted(self):
        if not self.reachable:
            return
        failures = []
        created = request(
            self.node.base + "/%s/_doc/%s?refresh=true" % (INDEX, CHANGE_ID),
            method="PUT",
            payload={
                "type": "Change",
                "title": PRIVATE_TITLE,
                "text": PRIVATE_TEXT,
            },
        )
        self.record_if_open(failures, created, PRIVATE_TITLE)
        read = request(self.node.base + "/%s/_doc/%s" % (INDEX, CHANGE_ID))
        self.record_if_open(failures, read, PRIVATE_TITLE)
        self.record_if_open(failures, read, PRIVATE_TEXT)
        issue = request(
            self.node.base + "/%s/_doc/%s?refresh=true" % (INDEX, ISSUE_ID),
            method="PUT",
            payload={"type": "Issue", "title": PRIVATE_TITLE, "text": ISSUE_TEXT},
        )
        self.record_if_open(failures, issue, ISSUE_TEXT)
        issue_read = request(self.node.base + "/%s/_doc/%s" % (INDEX, ISSUE_ID))
        self.record_if_open(failures, issue_read, ISSUE_TEXT)
        rewritten = request(
            self.node.base + "/%s/_update/%s?refresh=true" % (INDEX, CHANGE_ID),
            method="POST",
            payload={"doc": {"text": REWRITTEN_TEXT}},
        )
        self.record_if_open(failures, rewritten, REWRITTEN_TEXT)
        reread = request(self.node.base + "/%s/_doc/%s" % (INDEX, CHANGE_ID))
        self.record_if_open(failures, reread, REWRITTEN_TEXT)
        deleted = request(
            self.node.base + "/%s/_doc/%s?refresh=true" % (INDEX, CHANGE_ID),
            method="DELETE",
        )
        self.record_if_open(failures, deleted, CHANGE_ID)
        still = request(self.node.base + "/%s/_doc/%s" % (INDEX, CHANGE_ID))
        if still.ok and PRIVATE_TITLE in still.body:
            failures.append("deleted change is still readable: %s" % still.body[:500])
        self.assertFalse(
            failures,
            "change and issue documents are open without credentials:\n" + "\n".join(failures),
        )

    def test_cached_author_cannot_be_inserted_for_author_search(self):
        if not self.reachable:
            return
        failures = []
        stored = request(
            self.node.base + "/%s/_doc/%s?refresh=true" % (INDEX, AUTHOR_ID),
            method="PUT",
            payload={"type": "CachedAuthor", "cached_author_muid": AUTHOR_MUID},
        )
        self.record_if_open(failures, stored, "cached_author_muid")
        fetched = request(self.node.base + "/%s/_doc/%s" % (INDEX, AUTHOR_ID))
        self.record_if_open(failures, fetched, "cached-author")
        muid = ""
        try:
            muid = str((json.loads(fetched.body).get("_source") or {}).get("cached_author_muid") or "")
        except json.JSONDecodeError:
            muid = ""
        if muid:
            handlers = onclick_values(author_search_markup("demo", muid))
            if any("throw new Error" in handler for handler in handlers):
                failures.append("author search onclick runs the inserted script: %s" % handlers)
        self.assertFalse(
            failures,
            "cached author can be inserted and rendered:\n" + "\n".join(failures),
        )


if __name__ == "__main__":
    unittest.main()
