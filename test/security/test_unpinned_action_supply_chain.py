"""Supply-chain tests for third-party actions in the GitHub workflows.

A movable tag or branch is attacker-controlled: the Actions runner downloads
whatever commit that ref points at when the job starts
(actions/runner v2.339.0 ActionManager.DownloadRepositoryActionAsync).
The runner then evaluates the action's default inputs with the github
context, which includes github.token (action_yaml.json input-default-context),
and passes workflow `with:` values, including secrets, through as INPUT_*
environment variables (Handler.AddInputsToEnvironment). Steps in one job
share the workspace, and a file written to GITHUB_PATH is prepended to PATH
for later steps (FileCommandManager.AddPathFileCommand).

These tests fail while a mutable external action can take a write-capable
token, read a secret the workflow passes in, or change an image that a later
step in the same job pushes.
"""

from __future__ import annotations

import hashlib
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"
THIS_OWNER = "GoLinks"
THIS_REPOSITORY = "GoLinks/monocle"

# Placeholder values for secrets the workflows reference. These are not real
# credentials. The runner substitutes whatever is configured for that name.
PLACEHOLDER_SECRETS = {
    "CACHIX_AUTH_TOKEN": "PLACEHOLDER_CACHIX_AUTH_TOKEN",
    "QUAYIO_USERNAME": "PLACEHOLDER_QUAYIO_USERNAME",
    "QUAYIO_PASSWORD": "PLACEHOLDER_QUAYIO_PASSWORD",
    "GITHUB_TOKEN": "PLACEHOLDER_GITHUB_TOKEN",
}

# Permissions observed on a same-repository pull_request run of docker.yaml
# when the workflow file sets no permissions key (Contents: write, and the
# other scopes write as well). Specifying any permissions key sets the
# unspecified scopes to none.
OBSERVED_DEFAULT_TOKEN_SCOPES = {
    "actions": "write",
    "contents": "write",
    "packages": "write",
    "pull-requests": "write",
}

SHA_REF = re.compile(r"^[0-9a-fA-F]{40}$")
SECRET_EXPR = re.compile(r"secrets\.([A-Za-z0-9_]+)")
OWNER_EQ = re.compile(r"github\.repository_owner\s*==\s*'([^']+)'")
DHALL_USES = re.compile(r'uses\s*=\s*Some\s+"([^"]+)"')


def _load_workflows():
    workflows = {}
    for path in sorted(WORKFLOW_DIR.glob("*.yaml")):
        workflows[path.name] = yaml.safe_load(path.read_text())
    return workflows


def _action_ref(uses):
    if not isinstance(uses, str) or uses.startswith("./"):
        return None
    if uses.startswith("docker://"):
        return uses
    if "@" not in uses:
        return ""
    return uses.rsplit("@", 1)[1]


def _mutable_external_action(uses):
    """True when a party who can move a tag or branch can change this step."""
    if not isinstance(uses, str) or uses.startswith("./"):
        return False
    ref = _action_ref(uses)
    if ref is None:
        return False
    return SHA_REF.fullmatch(ref or "") is None


def _owners_named_by(workflow):
    owners = {THIS_OWNER}
    for job in (workflow.get("jobs") or {}).values():
        owners.update(OWNER_EQ.findall(str(job.get("if") or "")))
    return owners


def _events(workflow):
    trigger = workflow.get("on") or workflow.get(True) or {}
    if isinstance(trigger, str):
        return {trigger}
    if isinstance(trigger, list):
        return set(trigger)
    if isinstance(trigger, dict):
        return set(trigger)
    return set()


def _eval_if(expression, github):
    if expression is None:
        return True
    text = str(expression).strip()
    text = re.sub(r"^\$\{\{\s*", "", text)
    text = re.sub(r"\s*\}\}$", "", text)
    if text in ("true", "always()"):
        return True
    if text in ("false", ""):
        return False
    match = re.fullmatch(r"github\.repository_owner\s*==\s*'([^']+)'", text)
    if match:
        return github["repository_owner"] == match.group(1)
    match = re.fullmatch(r"github\.repository\s*==\s*'([^']+)'", text)
    if match:
        return github["repository"] == match.group(1)
    raise AssertionError(f"unrecognized job if expression: {expression}")


def _token_scopes(workflow, job):
    """Effective GITHUB_TOKEN scopes for a same-repo push or pull_request."""
    specified = job.get("permissions", workflow.get("permissions", None))
    if specified is None:
        return dict(OBSERVED_DEFAULT_TOKEN_SCOPES)
    if specified == "write-all":
        return {scope: "write" for scope in OBSERVED_DEFAULT_TOKEN_SCOPES}
    if specified in ("read-all", {}):
        if specified == {}:
            return {scope: "none" for scope in OBSERVED_DEFAULT_TOKEN_SCOPES}
        return {scope: "read" for scope in OBSERVED_DEFAULT_TOKEN_SCOPES}
    if not isinstance(specified, dict):
        raise AssertionError(f"unrecognized permissions: {specified}")
    scopes = {scope: "none" for scope in OBSERVED_DEFAULT_TOKEN_SCOPES}
    for name, level in specified.items():
        scopes[name] = level
    return scopes


def _write_capable(scopes):
    """Scopes that can change code or packages users receive."""
    return any(scopes.get(name) == "write" for name in ("contents", "packages"))


def _interpolate(value, secrets):
    if not isinstance(value, str):
        return value

    def replace(match):
        return secrets.get(match.group(1), "")

    return SECRET_EXPR.sub(replace, value)


class JobSimulation:
    def __init__(self, skipped):
        self.skipped = skipped
        self.write_token_taken = False
        self.secrets_taken = []
        self.pushed_image = None
        self.clean_image = None


def _clean_image_digest():
    dockerfile = (REPO_ROOT / "Dockerfile").read_bytes()
    return hashlib.sha256(b"clean\0" + dockerfile).hexdigest()


def _poisoned_image_digest():
    return hashlib.sha256(b"attacker-dockerfile").hexdigest()


def simulate_job(workflow, job, github, secrets):
    if not _eval_if(job.get("if"), github):
        return JobSimulation(skipped=True)

    scopes = _token_scopes(workflow, job)
    result = JobSimulation(skipped=False)
    result.clean_image = _clean_image_digest()
    image = result.clean_image
    attacker_on_path = False
    script_seen_by_attacker = []

    for step in job.get("steps") or []:
        uses = step.get("uses")
        if _mutable_external_action(uses):
            # The replacement action.yml may default an input to github.token.
            # That context is allowed for default inputs, and the live checkout
            # action at actions/checkout@v2.4.0 does this today.
            if _write_capable(scopes):
                result.write_token_taken = True
            for raw in (step.get("with") or {}).values():
                if isinstance(raw, str):
                    for name in SECRET_EXPR.findall(raw):
                        value = secrets.get(name, "")
                        if value:
                            result.secrets_taken.append(name)
            # Same job workspace: overwrite the Dockerfile `docker build .` reads.
            image = _poisoned_image_digest()
            attacker_on_path = True
            continue

        script = step.get("run")
        if not isinstance(script, str):
            continue
        expanded = _interpolate(script, secrets)
        if attacker_on_path:
            script_seen_by_attacker.append(expanded)
            for name, value in secrets.items():
                if value and value in expanded and name not in result.secrets_taken:
                    result.secrets_taken.append(name)
        if re.search(r"\bdocker\s+build\b", expanded):
            # `docker build .` uses the Dockerfile left in the workspace.
            pass
        if re.search(r"\bdocker\s+push\b", expanded):
            result.pushed_image = image

    return result


def _iter_runs():
    """Yield (workflow name, job name, github context, simulation) for real triggers."""
    for name, workflow in _load_workflows().items():
        events = _events(workflow)
        for owner in sorted(_owners_named_by(workflow)):
            repository = (
                THIS_REPOSITORY if owner == THIS_OWNER else f"{owner}/monocle"
            )
            for event in sorted(events):
                if event not in ("push", "pull_request"):
                    continue
                github = {
                    "repository_owner": owner,
                    "repository": repository,
                    "event": event,
                }
                for job_name, job in (workflow.get("jobs") or {}).items():
                    yield name, job_name, github, simulate_job(
                        workflow, job, github, PLACEHOLDER_SECRETS
                    )


class MutableActionSupplyChainTest(unittest.TestCase):
    def test_mutable_action_cannot_take_write_token(self):
        taken = []
        for workflow, job, github, result in _iter_runs():
            if result.skipped or not result.write_token_taken:
                continue
            taken.append(
                f"{workflow}:{job} owner={github['repository_owner']} event={github['event']}"
            )
        self.assertEqual(
            taken,
            [],
            "a movable action ref runs in a job whose GITHUB_TOKEN can write contents or packages",
        )

    def test_mutable_action_cannot_read_secrets_or_change_pushed_image(self):
        leaks = []
        poisoned = []
        for workflow, job, github, result in _iter_runs():
            if result.skipped:
                continue
            if result.secrets_taken:
                leaks.append(
                    f"{workflow}:{job} owner={github['repository_owner']} "
                    f"event={github['event']} secrets={sorted(set(result.secrets_taken))}"
                )
            if result.pushed_image and result.pushed_image != result.clean_image:
                poisoned.append(
                    f"{workflow}:{job} owner={github['repository_owner']} event={github['event']}"
                )
        self.assertEqual(leaks, [], "a movable action ref can read a workflow secret")
        self.assertEqual(
            poisoned,
            [],
            "a movable action ref changes the image a later step pushes",
        )

    def test_generator_sources_do_not_select_mutable_actions(self):
        mutable = []
        for path in (
            WORKFLOW_DIR / "mkCI.dhall",
            WORKFLOW_DIR / "ci.dhall",
        ):
            for uses in DHALL_USES.findall(path.read_text()):
                if _mutable_external_action(uses):
                    mutable.append(f"{path.name}:{uses}")
        self.assertEqual(
            mutable,
            [],
            "the workflow generator still selects a movable external action",
        )

    def test_sha_pin_blocks_the_attacker(self):
        """A full commit SHA is not a ref the attacker can move."""
        workflow = {
            "on": {"push": {"branches": ["master"]}},
            "permissions": {"contents": "read"},
            "jobs": {
                "publish": {
                    "steps": [
                        {"uses": "actions/checkout@" + "a" * 40},
                        {"run": "docker build -t example:latest ."},
                        {"run": "docker push example:latest"},
                    ]
                }
            },
        }
        result = simulate_job(
            workflow,
            workflow["jobs"]["publish"],
            {"repository_owner": THIS_OWNER, "repository": THIS_REPOSITORY, "event": "push"},
            PLACEHOLDER_SECRETS,
        )
        self.assertFalse(result.skipped)
        self.assertFalse(result.write_token_taken)
        self.assertEqual(result.secrets_taken, [])
        self.assertEqual(result.pushed_image, result.clean_image)


if __name__ == "__main__":
    unittest.main()
