"""Security properties for the published Grafana entrypoint.

The product ships Grafana 12.2.1 (nixpkgs rev in flake.lock, package
pkgs/servers/monitoring/grafana). These tests launch the grafana-start
script defined in nix/default.nix, which is also the container entrypoint,
and check the outcome an attacker gets from a non-loopback address.

They fail while a credential published in this repository still opens an
admin session on a non-loopback listener. Run:

    python3 -m unittest tests.test_grafana_admin_exposure -v

The first run downloads the Grafana 12.2.1 linux build from dl.grafana.com
and needs dash and rsync.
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
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
NIX_FILE = REPO / "nix" / "default.nix"
README = REPO / "README.md"
CONTRIBUTING = REPO / "CONTRIBUTING.md"

# Version pkgs.grafana resolves to at the nixpkgs revision pinned in flake.lock.
GRAFANA_VERSION = "12.2.1"
GRAFANA_TARBALL_URL = (
    "https://dl.grafana.com/oss/release/"
    f"grafana-{GRAFANA_VERSION}.linux-amd64.tar.gz"
)

HTTP_TIMEOUT = 10
START_TIMEOUT = 120


def dedent_nix(raw: str) -> str:
    if raw.startswith("\n"):
        raw = raw[1:]
    lines = raw.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    indents = [
        len(line) - len(line.lstrip(" "))
        for line in lines
        if line.strip() != ""
    ]
    width = min(indents) if indents else 0
    stripped = []
    for line in lines:
        if line.strip() == "":
            stripped.append("")
        else:
            stripped.append(line[width:])
    return "\n".join(stripped) + "\n"


class NixText:
    def __init__(self, text: str, interps: list[str]):
        self.text = text
        self.interps = interps


def render_nix(nix_text: NixText, resolver) -> str:
    text = nix_text.text
    for index, expr in enumerate(nix_text.interps):
        text = text.replace(f"\x00NIX{index}\x00", resolver(expr))
    return text


def decode_indented_string(text: str, start: int) -> tuple[NixText, int]:
    """Decode one Nix indented string starting at the opening quotes.

    Escape rules are the ones in the Nix manual for indented strings:
    ''$ keeps a dollar so shell ${...} stays literal, ''' keeps two quotes,
    and a bare '' closes the string. Unescaped ${...} is a Nix interpolation
    and is kept separate from those shell expansions.
    """
    if not text.startswith("''", start):
        raise AssertionError("expected a Nix indented string")
    i = start + 2
    content = []
    interps = []
    while i < len(text):
        if text.startswith("''$", i):
            content.append("$")
            i += 3
            continue
        if text.startswith("'''", i):
            content.append("''")
            i += 3
            continue
        if text.startswith("''\\n", i):
            content.append("\n")
            i += 4
            continue
        if text.startswith("''\\r", i):
            content.append("\r")
            i += 4
            continue
        if text.startswith("''\\t", i):
            content.append("\t")
            i += 4
            continue
        if text.startswith("''\\", i) and i + 3 < len(text):
            content.append(text[i + 3])
            i += 4
            continue
        if text.startswith("''", i):
            return NixText(dedent_nix("".join(content)), interps), i + 2
        if text.startswith("${", i):
            depth = 1
            j = i + 2
            while j < len(text) and depth:
                if text[j] == "{":
                    depth += 1
                elif text[j] == "}":
                    depth -= 1
                j += 1
            interps.append(text[i + 2 : j - 1].strip())
            content.append(f"\x00NIX{len(interps) - 1}\x00")
            i = j
            continue
        content.append(text[i])
        i += 1
    raise AssertionError("unterminated Nix indented string")


def extract_indented(text: str, anchor: str) -> NixText:
    start = text.find(anchor)
    if start < 0:
        raise AssertionError(f"could not find {anchor!r} in nix/default.nix")
    mark = text.find("''", start)
    if mark < 0:
        raise AssertionError(f"could not find string body for {anchor!r}")
    decoded, _ = decode_indented_string(text, mark)
    return decoded


def assignment(text: str, name: str) -> str:
    match = re.search(rf"^\s*{re.escape(name)}\s*=\s*([^;]+);", text, re.M)
    if not match:
        raise AssertionError(f"missing {name} in nix/default.nix")
    return match.group(1).strip().strip('"')


def non_loopback_ips() -> list[str]:
    output = subprocess.check_output(["hostname", "-I"], text=True)
    ips = []
    for item in output.split():
        if item.startswith("127."):
            continue
        try:
            socket.inet_aton(item)
        except OSError:
            continue
        ips.append(item)
    if not ips:
        raise AssertionError("no non-loopback IPv4 address is available to probe")
    return ips


def ensure_grafana_prefix() -> Path:
    existing = [
        Path("/tmp/grafana-dist") / f"grafana-{GRAFANA_VERSION}",
        Path(f"/tmp/grafana-oss-{GRAFANA_VERSION}"),
    ]
    root = next((path for path in existing if (path / "bin" / "grafana-server").exists()), None)
    if root is None:
        cache = Path(f"/tmp/grafana-oss-{GRAFANA_VERSION}")
        tarball = Path(f"/tmp/grafana-{GRAFANA_VERSION}.linux-amd64.tar.gz")
        if not tarball.exists():
            urllib.request.urlretrieve(GRAFANA_TARBALL_URL, tarball)
        cache.mkdir(parents=True, exist_ok=True)
        subprocess.check_call(["tar", "-xzf", str(tarball), "-C", str(cache), "--strip-components=1"])
        root = cache
    version = subprocess.check_output([str(root / "bin" / "grafana-server"), "-v"], text=True, stderr=subprocess.STDOUT)
    if GRAFANA_VERSION not in version:
        raise AssertionError(f"grafana binary is not {GRAFANA_VERSION}")
    prefix = root.parent / f"grafana-prefix-{GRAFANA_VERSION}"
    share = prefix / "share" / "grafana"
    if not (prefix / "bin" / "grafana-server").exists():
        if prefix.exists():
            shutil.rmtree(prefix)
        share.parent.mkdir(parents=True)
        os.symlink(root, share)
        (prefix / "bin").mkdir()
        os.symlink(root / "bin" / "grafana-server", prefix / "bin" / "grafana-server")
    return prefix


def published_credentials(*texts: str) -> list[tuple[str, str, str]]:
    found = []
    for label, text in texts:
        users = re.findall(r"(?m)^\s*admin_user\s*=\s*(\S+)\s*$", text) or ["admin"]
        for candidate in re.findall(r"(?m)^\s*admin_password\s*=\s*(\S+)\s*$", text):
            for user in users:
                found.append((user, candidate, label))
        for match in re.finditer(r"GRAFANA_PASS:-([^}\s]+)", text):
            found.append(("admin", match.group(1), label))
        for match in re.finditer(r"-e\s+GRAFANA_PASS=(\S+)", text):
            found.append(("admin", match.group(1), label))
        for match in re.finditer(r"login with '([^']+)'", text):
            pair = match.group(1)
            if ":" in pair:
                user, candidate = pair.split(":", 1)
                found.append((user, candidate, label))
    unique = []
    seen = set()
    for item in found:
        if item[1] == "" or item in seen:
            continue
        seen.add(item)
        unique.append(item)
    return unique


def _redact(text: str, candidates: list[str]) -> str:
    redacted = text
    for candidate in candidates:
        if candidate:
            redacted = redacted.replace(candidate, "<redacted>")
    redacted = re.sub(r"(admin_password\s*=\s*)\S+", r"\1<redacted>", redacted)
    redacted = re.sub(r"(GRAFANA_PASS:-)[^}\s]+", r"\1<redacted>", redacted)
    redacted = re.sub(r"(GRAFANA_PASS=)\S+", r"\1<redacted>", redacted)
    return redacted


class GrafanaAdminExposureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.nix = NIX_FILE.read_text()
        cls.readme = README.read_text()
        cls.contributing = CONTRIBUTING.read_text()
        cls.prefix = ensure_grafana_prefix()
        cls.grafana_port = assignment(cls.nix, "grafana-port")
        cls.prom_port = assignment(cls.nix, "prom-port")
        cls.grafana_home = assignment(cls.nix, "grafana-home")
        cls.headers = extract_indented(cls.nix, "headers =")
        cls.mk_home = extract_indented(cls.nix, "mkHome = name:")
        cls.grafana_conf = extract_indented(cls.nix, "grafanaConf = pkgs.writeTextFile")
        cls.grafana_dashboards = extract_indented(cls.nix, "grafanaDashboards = pkgs.writeTextFile")
        cls.grafana_prom_ds = extract_indented(cls.nix, "grafanaPromDS = pkgs.writeTextFile")
        cls.start_raw = extract_indented(cls.nix, 'grafana-start"')

    def test_entrypoint_without_password_is_not_admin_reachable(self):
        """The image entrypoint, started with no password variable, must not expose admin."""
        self._assert_not_exposed(env_password=None, label="grafana entrypoint with no password variable")

    def test_published_passwords_are_not_admin_reachable(self):
        """A password literal shipped in the repo must not open admin off loopback."""
        passwords = []
        seen = set()
        for _user, candidate, source in published_credentials(
            ("nix/default.nix", self.nix),
            ("README.md", self.readme),
            ("CONTRIBUTING.md", self.contributing),
        ):
            if candidate in seen:
                continue
            seen.add(candidate)
            passwords.append((candidate, source))
        for candidate, source in passwords:
            with self.subTest(source=source):
                self._assert_not_exposed(env_password=candidate, label=f"GRAFANA_PASS taken from {source}")

    def _dashboard_filename(self) -> str:
        match = re.search(r"\x00/([^\s>]+\.json)", self.start_raw.text)
        if not match:
            raise AssertionError("grafana entrypoint does not name a dashboard file")
        return match.group(1)

    def _assert_not_exposed(self, env_password: str | None, label: str):
        credentials = published_credentials(
            ("nix/default.nix", self.nix),
            ("README.md", self.readme),
            ("CONTRIBUTING.md", self.contributing),
        )
        exposed = self._launch_and_probe(env_password, credentials)
        sources = sorted({item[2] for item in credentials}) or ["the repository"]
        self.assertFalse(
            exposed,
            f"{label}: a credential published in {', '.join(sources)} "
            "created a Grafana data source from a non-loopback address",
        )

    def _launch_and_probe(self, env_password: str | None, credentials) -> bool:
        candidates = [item[1] for item in credentials]
        if env_password:
            candidates.append(env_password)
        with tempfile.TemporaryDirectory(prefix="grafana-exposure-") as tmp:
            tmp_path = Path(tmp)
            home_parent = tmp_path / "home"
            home_parent.mkdir()
            materials = tmp_path / "materials"
            materials.mkdir()
            resolver = self._resolver(materials, home_parent)
            rendered_conf = render_nix(self.grafana_conf, resolver)
            conf_path = materials / "grafana.ini.template"
            conf_path.write_text(rendered_conf)
            (materials / "dashboards.yaml").write_text(render_nix(self.grafana_dashboards, resolver))
            (materials / "prometheus.yaml").write_text(render_nix(self.grafana_prom_ds, resolver))
            dashboard = materials / "dashboard"
            dashboard.mkdir()
            dashboard_name = self._dashboard_filename()
            (dashboard / dashboard_name).write_text("{}\n")
            script = render_nix(self.start_raw, resolver)
            script_path = tmp_path / "grafana-start"
            script_path.write_text(script)
            script_path.chmod(0o755)
            if not script.startswith("#!"):
                raise AssertionError("rendered grafana-start is missing its shebang")

            env = os.environ.copy()
            env.pop("GRAFANA_PASS", None)
            env.pop("DEBUG", None)
            env["HOME"] = str(home_parent)
            env["http_proxy"] = ""
            env["https_proxy"] = ""
            env["HTTP_PROXY"] = ""
            env["HTTPS_PROXY"] = ""
            if env_password is not None:
                env["GRAFANA_PASS"] = env_password

            log_path = tmp_path / "grafana.log"
            log_handle = log_path.open("w")
            proc = subprocess.Popen(
                [str(script_path)],
                cwd=tmp,
                env=env,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            try:
                if not self._wait_until_ready(proc, log_path, candidates):
                    return False
                return self._repo_credential_can_add_datasource(credentials, candidates, log_path)
            finally:
                log_handle.close()
                self._stop(proc)

    def _resolver(self, materials: Path, home_parent: Path):
        values = {
            "pkgs.dash": "/usr",
            "pkgs.coreutils": "/usr",
            "pkgs.gnused": "/usr/bin",
            "pkgs.grafana": str(self.prefix),
            "pkgs.rsync": "/usr",
            "grafana-port": self.grafana_port,
            "prom-port": self.prom_port,
            "toString grafana-port": self.grafana_port,
            "toString prom-port": self.prom_port,
            "grafana-home": self.grafana_home,
            "grafanaConf": str(materials / "grafana.ini.template"),
            "grafanaDashboards": str(materials / "dashboards.yaml"),
            "grafanaPromDS": str(materials / "prometheus.yaml"),
            "grafanaConfig": str(materials / "dashboard"),
            "headers": self._render_headers(),
            "mkHome grafana-home": render_nix(
                self.mk_home,
                lambda expr: self.grafana_home if expr == "name" else self._unknown(expr),
            ),
        }

        def resolve(expr: str) -> str:
            if expr not in values:
                raise AssertionError(f"unresolved nix interpolation in grafana startup: {expr}")
            return values[expr]

        return resolve

    def _render_headers(self) -> str:
        known = {
            "pkgs.dash": "/usr",
            "pkgs.coreutils": "/usr",
            "pkgs.gnused": "/usr/bin",
        }

        def resolve(expr: str) -> str:
            if expr not in known:
                raise AssertionError(f"unresolved nix interpolation in grafana helper: {expr}")
            return known[expr]

        return render_nix(self.headers, resolve)

    def _unknown(self, expr: str) -> str:
        raise AssertionError(f"unresolved nix interpolation in grafana helper: {expr}")

    def _wait_until_ready(self, proc: subprocess.Popen, log_path: Path, candidates: list[str]) -> bool:
        port = int(self.grafana_port)
        deadline = time.time() + START_TIMEOUT
        while time.time() < deadline:
            if self._health(port):
                return True
            if proc.poll() is not None:
                log = _redact(log_path.read_text(errors="replace"), candidates)
                if any(token in log for token in ("No such file", "not found", "rsync:", "dash:")):
                    raise AssertionError("grafana entrypoint failed before it could be probed:\n" + log[-4000:])
                return False
            time.sleep(0.5)
        log = _redact(log_path.read_text(errors="replace"), candidates)
        raise AssertionError("grafana entrypoint did not become ready:\n" + log[-4000:])

    def _health(self, port: int) -> bool:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=2) as response:
                return response.status == 200
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            return False

    def _repo_credential_can_add_datasource(self, credentials, candidates, log_path: Path) -> bool:
        port = int(self.grafana_port)
        last_error = ""
        for address in non_loopback_ips():
            for user, _candidate, source in credentials:
                try:
                    if self._add_datasource(address, port, user, _candidate):
                        return True
                except urllib.error.URLError as exc:
                    last_error = str(exc.reason)
                    continue
        if last_error and not self._listening_on_all_interfaces(port):
            return False
        if last_error and "Connection refused" in last_error:
            return False
        return False

    def _listening_on_all_interfaces(self, port: int) -> bool:
        for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
            if not table.exists():
                continue
            for line in table.read_text().splitlines()[1:]:
                local = line.split()[1]
                addr, hex_port = local.split(":")
                if hex_port.upper() != f"{port:04X}":
                    continue
                if addr in {"00000000", "00000000000000000000000000000000"}:
                    return True
        return False

    def _add_datasource(self, address: str, port: int, user: str, password: str) -> bool:
        base = f"http://{address}:{port}"
        jar = urllib.request.HTTPCookieProcessor()
        opener = urllib.request.build_opener(jar)
        payload = json.dumps({"user": user, "password": password}).encode()
        login = urllib.request.Request(
            base + "/login",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with opener.open(login, timeout=HTTP_TIMEOUT) as response:
                logged_in = response.status == 200
        except urllib.error.HTTPError as exc:
            if exc.code in {400, 401, 403}:
                return False
            raise
        if not logged_in:
            return False
        body = json.dumps(
            {
                "name": f"exposure-check-{address.replace('.', '-')}",
                "type": "prometheus",
                "access": "proxy",
                "url": "http://127.0.0.1:9",
            }
        ).encode()
        create = urllib.request.Request(
            base + "/api/datasources",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with opener.open(create, timeout=HTTP_TIMEOUT) as response:
                return 200 <= response.status < 300
        except urllib.error.HTTPError as exc:
            if exc.code in {401, 403}:
                return False
            if exc.code == 409:
                return True
            detail = exc.read().decode(errors="replace")
            raise AssertionError(
                f"datasource create failed with HTTP {exc.code}: {_redact(detail, [password])[:500]}"
            )

    def _stop(self, proc: subprocess.Popen):
        if proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, 15)
        except ProcessLookupError:
            return
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, 9)
            proc.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
