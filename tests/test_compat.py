"""Compatibility with the Artemis internals this package relies on (requirements R4.2).

cybercover_ops runs this suite against every upgrade candidate (./ops update), so a change in Artemis
that breaks the modules is found before the upgrade is applied. Example: Artemis 2fee327d removed
ScanUsing and changed Nuclei._scan.

Generic part: every `from artemis... import name` and every `Config.<Section>.<SETTING>` in the package
must resolve. Imports inside `try: ... except ImportError:` are optional and skipped.
Explicit part: the stock methods the modules override or call, with the arguments they pass.
"""

import ast
import importlib
import inspect
import re
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "cybercover"


def _guarded(node: ast.AST, parents: dict) -> bool:
    """In the body of a `try` whose handlers catch ImportError: an optional import. Imports in the
    handlers, `else` and `finally` (e.g. a fallback import) are required."""
    while node in parents:
        child, node = node, parents[node]
        if isinstance(node, ast.Try) and child in node.body:
            for handler in node.handlers:
                names = [handler.type] if not isinstance(handler.type, ast.Tuple) else list(handler.type.elts)
                if any(isinstance(n, ast.Name) and n.id in ("ImportError", "ModuleNotFoundError") for n in names):
                    return True
    return False


def artemis_imports() -> Iterator[Tuple[str, str, Optional[str]]]:
    for file in sorted(PACKAGE.rglob("*.py")):
        tree = ast.parse(file.read_text(), str(file))
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for node in ast.walk(tree):
            if _guarded(node, parents):
                continue
            if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] == "artemis":
                for alias in node.names:
                    yield file.name, node.module, alias.name
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] == "artemis":
                        yield file.name, alias.name, None


def config_settings() -> List[str]:
    found = set()
    for file in PACKAGE.rglob("*.py"):
        found.update(re.findall(r"\bConfig((?:\.[A-Za-z_][A-Za-z0-9_]*){2,})", file.read_text()))
    return sorted(found)


IMPORTS = sorted(set(artemis_imports()), key=lambda item: (item[0], item[1], item[2] or ""))


def test_the_package_imports_something_from_artemis():
    assert len(IMPORTS) > 10, IMPORTS


@pytest.mark.parametrize("file,module,name", IMPORTS, ids=[f"{m}.{n or ''} ({f})" for f, m, n in IMPORTS])
def test_artemis_import_resolves(file, module, name):
    mod = importlib.import_module(module)
    if name is None or hasattr(mod, name):
        return
    try:
        importlib.import_module(f"{module}.{name}")  # a submodule, e.g. `from artemis import load_risk_class`
    except ImportError:
        pytest.fail(f"{file} imports {name} from {module}, which this Artemis no longer has")


@pytest.mark.parametrize("setting", config_settings())
def test_config_setting_exists(setting):
    from artemis.config import Config

    obj = Config
    for part in setting.strip(".").split("."):
        assert hasattr(obj, part), f"Config{setting}: no {part}"
        obj = getattr(obj, part)


def _bind(func, *args, **kwargs) -> None:
    """The stock function accepts the arguments our code passes (by count and keyword)."""
    inspect.signature(func).bind(*args, **kwargs)


def test_nuclei_methods_we_override_or_call():
    from artemis.modules import nuclei as nuclei_module
    from artemis.modules.nuclei import NUCLEI_TEMPLATES_LOCATION, Nuclei

    assert isinstance(NUCLEI_TEMPLATES_LOCATION, str) and NUCLEI_TEMPLATES_LOCATION
    # The shared template lock of cybercover_nuclei is keyed by this identity.
    assert Nuclei.identity == "nuclei-module"
    _bind(Nuclei.run_multiple, "self", ["tasks"])
    _bind(Nuclei._get_links, "self", "https://example.com")
    assert callable(nuclei_module.check_output_log_on_error_with_stderr)

    params = list(inspect.signature(Nuclei._scan).parameters)
    try:
        from artemis.modules.nuclei import ScanUsing  # Artemis before 2fee327d
    except ImportError:
        ScanUsing = None
    if ScanUsing is None:
        assert params[:3] == ["self", "templates", "targets"], params
        _bind(Nuclei._scan, "self", ["t.yaml"], ["https://example.com"], extra_nuclei_args=[])
    else:
        assert params[:4] == ["self", "templates_or_workflows", "scan_using", "targets"], params
        assert {"TEMPLATES", "WORKFLOWS"} <= set(ScanUsing.__members__)
        _bind(Nuclei._scan, "self", ["t.yaml"], ScanUsing.TEMPLATES, ["https://example.com"], extra_nuclei_args=[])


def test_port_scanner_and_base_methods():
    from artemis.module_base import ArtemisBase
    from artemis.modules.port_scanner import PortScanner

    _bind(PortScanner.run_multiple, "self", ["tasks"])
    _bind(ArtemisBase.add_task, "self", "current_task", "new_task")
    _bind(ArtemisBase.add_task_if_domain_exists, "self", "current_task", "new_task")
    _bind(ArtemisBase.save_task_result, "self", task="task", status="status", status_reason=None, data={})
    # A failed batch must still save a result for each task (cybercover_nuclei relies on it).
    assert hasattr(ArtemisBase, "process_multiple")


def test_shared_infrastructure():
    from unittest import mock

    from artemis.modules.runtime_configuration.nuclei_configuration import NucleiConfiguration
    from artemis.redis_cache import RedisCache
    from artemis.resource_lock import ResourceLock
    from artemis.utils import directory_backup

    _bind(ResourceLock, res_name="nuclei-module")  # as cybercover_nuclei creates the shared template lock

    # cybercover_nuclei._cache_add writes `<cache_name>:<key>` with redis.set(..., ex=, nx=True) next to the
    # stock cache, and reads it back with cache.get: the key layout and the attributes must stay.
    redis = mock.Mock()
    redis.set.return_value = True
    cache = RedisCache(redis, "nuclei-module")
    assert cache.redis is redis
    assert isinstance(cache.cache_name, str) and cache.cache_name
    cache.get("k")
    assert redis.get.call_args.args[0] == f"{cache.cache_name}:k", redis.get.call_args
    _bind(cache.set, "k", b"v", timeout=60)
    import redis as redis_client  # the client Artemis gives RedisCache

    _bind(redis_client.Redis.set, "self", f"{cache.cache_name}:k", b"v", ex=60, nx=True)
    _bind(redis_client.Redis.get, "self", f"{cache.cache_name}:k")

    _bind(directory_backup, "/root/nuclei-templates/", "/root/.config/nuclei/", logger=None)
    severities = NucleiConfiguration().get_severity_options()
    assert isinstance(severities, list) and severities, severities


def test_order_of_the_stock_nuclei_scans():
    """cybercover_nuclei._scan cannot see which of the stock scans it runs: it relies on their order. The
    first scan without -dast is the main scan of the targets (all new templates); every later one is a
    scan of homepage links (only the templates of NUCLEI_TEMPLATES_TO_RUN_ON_HOMEPAGE_LINKS). If Artemis
    changed this order, new templates would run against the links only and the main scan would be cut
    down, with no error: findings would be missed silently."""
    from unittest import mock

    from karton.core import Task

    from artemis.binds import Service, TaskType
    from artemis.modules import nuclei as nuclei_module
    from artemis.modules.nuclei import DAST_SCANNING, Nuclei
    from artemis.modules.runtime_configuration.nuclei_configuration import NucleiConfiguration

    try:
        from artemis.modules.nuclei import ScanUsing  # Artemis before 2fee327d
    except ImportError:
        ScanUsing = None

    task = Task(
        {"type": TaskType.SERVICE, "service": Service.HTTP, "receiver": "nuclei"},
        payload={"host": "target.example", "port": 80, "ssl": False},
        payload_persistent={"original_target": "target.example"},
    )
    target = nuclei_module.get_target_url(task)
    link = target.rstrip("/") + "/page"

    module = Nuclei.__new__(Nuclei)
    for name in ("db", "redis", "cache"):
        setattr(module, name, mock.MagicMock())
    module.requests_per_second_for_current_tasks = 0
    module._template_lists = {}
    module._dast_templates = {**{keyword: [] for keyword in DAST_SCANNING}, "other": []}
    module._nuclei_templates_to_skip_probabilistically_set = set()
    module._nuclei_templates_or_workflows_to_skip_probabilistically_set = set()
    module._workflows = []
    module.get_runtime_configuration = mock.Mock(return_value=NucleiConfiguration())
    module._get_nuclei_router_flags = mock.Mock(return_value=[])
    module._get_links = mock.Mock(return_value=[link])

    scans = []

    def record(templates=None, *args, **kwargs):
        if templates is None:
            templates = kwargs.pop("templates_or_workflows", None)
        if ScanUsing is not None:
            kind = args[0] if args else kwargs.get("scan_using")
            if kind == ScanUsing.WORKFLOWS:
                return []  # incremental scans skip workflows
            targets = args[1] if len(args) > 1 else kwargs["targets"]
        else:
            targets = args[0] if args else kwargs["targets"]
        scans.append(("-dast" in kwargs.get("extra_nuclei_args", []), list(targets)))
        return []

    module._scan = record
    with mock.patch.object(Nuclei, "log", new_callable=mock.PropertyMock):
        module.run_multiple([task])

    main = [targets for is_dast, targets in scans if not is_dast]
    assert main, scans
    assert main[0] == [target], f"the first scan without -dast must be the main scan of the targets: {scans}"
    for targets in main[1:]:
        assert target not in targets and all(t.startswith(link) for t in targets), (
            f"a later scan without -dast must be a scan of homepage links: {scans}"
        )
    dast = [targets for is_dast, targets in scans if is_dast]
    assert dast and all(t.startswith(target) for t in dast[0]), f"the first -dast scan is of the targets: {scans}"
    for targets in dast[1:]:
        assert all(t.startswith(link) for t in targets), f"a later -dast scan must be of homepage links: {scans}"


def test_original_target_is_kept_in_the_persistent_payload():
    """stock_results and the client keys read payload_persistent["original_target"], set by the classifier
    and copied by Karton to every derived task."""
    from artemis.modules.classifier import Classifier

    # The service tasks (host and port) are what cybercover_nuclei and cybercover_port_scanner receive.
    source = inspect.getsource(Classifier._create_service_task)
    assert re.search(r"payload_persistent\s*=\s*\{.{0,300}?\"original_target\"", source, re.S), (
        "the classifier's service tasks no longer carry payload_persistent original_target"
    )


def test_task_result_columns():
    from artemis.db import TaskResult

    columns = set(TaskResult.__table__.columns.keys())
    assert {"receiver", "target_string", "status", "task", "result", "created_at"} <= columns, columns
