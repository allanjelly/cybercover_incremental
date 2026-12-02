"""Known-positive scan (requirements R4.3): the incremental module must actually find something.

A normal incremental scan of a test target finds nothing, so it proves nothing. Here the test stack runs
Grafana with its default admin password, and one real template (grafana-default-login, an unmodified
copy in tests/known_positive/) is published "today". cybercover_nuclei.run_multiple then runs its whole
chain with this image's real Nuclei engine:

- template selection (templates_to_scan: the endpoint was scanned yesterday on the same release, so
  only today's additions are new) and filtering (severity, tags, headless);
- writing the template to a temporary directory and the stock Nuclei.run_multiple and _scan;
- saving the result through the stock save_task_result, and advancing the scan state in PostgreSQL.

Only the GitHub boundary is replaced (today's .new-additions list and the template download), and
the Artemis database the result is saved to (a mock that records the call). cybercover_ops runs this
on every upgrade candidate, as part of tests/run_in_docker.sh.
"""

import datetime
import json
import os
import time
import uuid
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

import pytest
import requests

TARGET = os.environ.get("KNOWN_POSITIVE_TARGET")  # e.g. http://grafana:3000, set by the test stack
TEMPLATE_PATH = "http/default-logins/grafana/grafana-default-login.yaml"
# Published yesterday, already scanned then: must not be downloaded again today.
YESTERDAYS_PATH = "http/cves/2020/CVE-2020-0000.yaml"
TEMPLATE = (Path(__file__).resolve().parent / "known_positive" / "grafana-default-login.yaml").read_bytes()
INSTALLED = "v10.5.1"
READY_TIMEOUT = 180  # seconds; Grafana migrates its database on first start

pytestmark = pytest.mark.skipif(not TARGET, reason="KNOWN_POSITIVE_TARGET is not set (run tests/run_in_docker.sh)")


def _wait_for_target() -> None:
    deadline = time.monotonic() + READY_TIMEOUT
    last = None
    while time.monotonic() < deadline:
        try:
            response = requests.get(f"{TARGET}/api/health", timeout=5)
            if response.status_code == 200 and response.json().get("database") == "ok":
                return
            last = f"HTTP {response.status_code}"
        except (requests.RequestException, ValueError) as exc:
            last = str(exc)
        time.sleep(2)
    pytest.fail(f"Known-positive target {TARGET} not ready after {READY_TIMEOUT}s: {last}")


class _Cache:
    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, timeout=None):
        self.data[key] = value


def _module(state):
    from artemis.modules.nuclei import DAST_SCANNING
    from artemis.modules.runtime_configuration.nuclei_configuration import NucleiConfiguration

    from cybercover.modules.cybercover_nuclei import CybercoverNuclei

    # The stock __init__ clones KEV and updates the templates from the internet; the attributes it sets
    # and run_multiple needs are set here instead.
    module = CybercoverNuclei.__new__(CybercoverNuclei)
    module._state = state
    module.cache = _Cache()
    module.db = mock.Mock()
    module.redis = mock.Mock()
    module._shared_templates_lock = mock.MagicMock()
    module.requests_per_second_for_current_tasks = 0
    module._template_lists = {}
    module._dast_templates = {**{keyword: [] for keyword in DAST_SCANNING}, "other": []}
    module._nuclei_templates_to_skip_probabilistically_set = set()
    module._nuclei_templates_or_workflows_to_skip_probabilistically_set = set()  # Artemis before 2fee327d
    module._workflows = []  # Artemis before 2fee327d also ran workflows
    module.get_runtime_configuration = mock.Mock(return_value=NucleiConfiguration())
    return module


def _nuclei_home(tmp_path, monkeypatch) -> None:
    """A home with an installed-templates directory, so Nuclei does not download templates at start."""
    home = tmp_path / "home"
    (home / ".config" / "nuclei").mkdir(parents=True)
    (home / "nuclei-templates").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / ".cache"))


def test_incremental_scan_finds_the_default_grafana_login(tmp_path, monkeypatch):
    from karton.core import Task

    from artemis.binds import Service, TaskStatus, TaskType

    from cybercover.modules import cybercover_nuclei as module_code
    from cybercover.modules.cybercover_nuclei import endpoint_key
    from cybercover.state import ScanStateStore

    _wait_for_target()
    # Since Artemis bd18aa5d Nuclei gets -restrict-local-network-access unless RUNNING_TESTS is set,
    # and the target has a private address in the test stack.
    monkeypatch.setenv("RUNNING_TESTS", "1")
    _nuclei_home(tmp_path, monkeypatch)

    url = urlsplit(TARGET)
    host, port = url.hostname, url.port or (443 if url.scheme == "https" else 80)
    client = f"known-positive-{uuid.uuid4().hex[:8]}.example"
    task = Task(
        {"type": TaskType.SERVICE, "service": Service.HTTP, "receiver": "cybercover_nuclei"},
        payload={"host": host, "port": int(port), "ssl": url.scheme == "https"},
        payload_persistent={"original_target": client},
    )
    today = datetime.datetime.now(datetime.timezone.utc).date()
    state = ScanStateStore()
    state.set_versions([endpoint_key(task)], INSTALLED, today - datetime.timedelta(days=1))
    module = _module(state)
    # Yesterday's snapshot of .new-additions, as the scan of yesterday stored it: today's list minus this
    # one is what the same-release scan runs.
    yesterday = (today - datetime.timedelta(days=1)).isoformat()
    module.cache.set(f"cybercover:additions:{yesterday}:{INSTALLED}", json.dumps([YESTERDAYS_PATH]).encode())

    with mock.patch.object(module_code, "installed_templates_version", return_value=INSTALLED), mock.patch.object(
        module_code, "get_daily_additions", return_value={TEMPLATE_PATH, YESTERDAYS_PATH}
    ), mock.patch.object(module_code, "get_template_contents", return_value={TEMPLATE_PATH: TEMPLATE}) as download, mock.patch.object(
        type(module), "_update_templates_if_needed", lambda self, installed: installed
    ):
        module.run_multiple([task])

    assert download.call_args.args[0] == {TEMPLATE_PATH}, "template selection must pick only today's new addition"
    saved = [c.kwargs for c in module.db.save_task_result.call_args_list]
    assert len(saved) == 1, saved
    assert saved[0]["status"] == TaskStatus.INTERESTING, saved[0]
    template_ids = [finding.get("template-id") for finding in saved[0]["data"]]
    assert template_ids == ["grafana-default-login"], template_ids
    assert saved[0]["data"][0].get("template") == TEMPLATE_PATH, "repository path of a downloaded template"
    assert state.get_states([endpoint_key(task)])[endpoint_key(task)] == (INSTALLED, today), "state not advanced"
