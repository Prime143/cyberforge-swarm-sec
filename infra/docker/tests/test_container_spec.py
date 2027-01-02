"""Static specification tests for infra/docker/Dockerfile.gateway."""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT: Path = Path(__file__).resolve().parents[3]
DOCKERFILE_PATH: Path = Path(__file__).resolve().parent.parent / "Dockerfile.gateway"
REQUIREMENTS_PATH: Path = REPO_ROOT / "requirements.txt"

MAX_STAGED_APP_BYTES: int = 100 * 1024  # 100 KiB hard ceiling for copied repo code

ALLOWED_RUNTIME_DEPS: frozenset[str] = frozenset(
    {"pydantic", "pymavlink", "cryptography", "pynacl"}
)
FORBIDDEN_DEV_TOOLS: tuple[str, ...] = (
    "pytest",
    "pytest-cov",
    "ruff",
    "mypy",
    "coverage",
    "flake8",
    "black",
    "ipython",
    "setuptools",
)
FORBIDDEN_COPY_PATHS: tuple[str, ...] = (
    "adversary_harness",
    "telemetry_emitter",
    "infra/docker",
    "infra/monitoring",
    ".github",
    ".git",
    "pyproject.toml",
    "requirements.txt",
    "README.md",
    "docs/",
    "AGENTS.md",
)
REQUIRED_COPY_PATHS: tuple[str, ...] = (
    "contracts/__init__.py",
    "contracts/telemetry_frame.py",
    "services/__init__.py",
    "services/ingress_gateway",
    "infra/__init__.py",
    "infra/scripts/chaos_injector.py",
)
REQUIRED_PRUNED_PATHS: tuple[str, ...] = (
    "/install/bin",
    "/install/pymavlink/dialects/v10",
    "/install/pymavlink/tools",
    "/install/pymavlink/message_definitions",
    "/install/pymavlink/dfindexer",
    "/install/lxml/html",
    "/install/lxml/includes",
    "/install/lxml/isoschematron",
)
REQUIRED_PRUNED_EXTENSIONS: tuple[str, ...] = (
    "*.pyc",
    "*.pyo",
    "*.pyi",
    "*.h",
    "*.pxd",
    "*.pxi",
    "*.pyx",
    "*.swift",
    "*.cs",
    "*.java",
    "*.xsl",
)
REQUIRED_V2_DIALECTS: tuple[str, ...] = (
    "__init__.py",
    "ardupilotmega.py",
    "common.py",
    "minimal.py",
    "standard.py",
)
REQUIRED_SELF_TEST_MARKERS: tuple[str, ...] = (
    "TelemetryFrame",
    "SigningKey.generate()",
    "Ed25519PrivateKey.generate()",
    "ardupilotmega.MAVLink",
    "heartbeat_encode",
    "BadSignatureError",
    "InvalidSignature",
    "ValidationError",
    "start_chaos_engine",
    "Ed25519Verifier",
    "KinematicFilter",
    "ReplayGuard",
)
EXPECTED_RUNTIME_ENV: dict[str, str] = {
    "PYTHONPATH": "/install:/app",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONUNBUFFERED": "1",
    "PYTHONSAFEPATH": "1",
    "PYTHONNOUSERSITE": "1",
    "MAVLINK20": "1",
}
FORBIDDEN_RUNTIME_PATTERNS: tuple[str, ...] = (
    r"\bapt-get\b",
    r"\bapt\s+(?:install|update|upgrade)\b",
    r"\bapk\s+add\b",
    r"\byum\s+install\b",
    r"\bdnf\s+install\b",
    r"\bpip\s+install\b",
    r"\bcurl\b",
    r"\bwget\b",
    r"\bsudo\b",
    r"/bin/sh\b",
    r"/bin/bash\b",
)


def _read_logical_lines(path: Path) -> list[str]:
    """Read Dockerfile lines with comments stripped and backslash continuations joined."""
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    logical: list[str] = []
    buffer = ""

    for raw in raw_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
        else:
            buffer += stripped
            logical.append(buffer.strip())
            buffer = ""

    if buffer.strip():
        logical.append(buffer.strip())

    return logical


def _split_stages(lines: list[str]) -> list[tuple[str, list[str]]]:
    """Split logical Dockerfile lines into (FROM_instruction, stage_body_lines)."""
    stages: list[tuple[str, list[str]]] = []
    current_from: str | None = None
    current_body: list[str] = []

    for line in lines:
        if re.match(r"^FROM\s+", line, flags=re.IGNORECASE):
            if current_from is not None:
                stages.append((current_from, current_body))
            current_from = line
            current_body = []
        elif current_from is not None:
            current_body.append(line)

    if current_from is not None:
        stages.append((current_from, current_body))

    return stages


def _parse_env(stage_body: list[str]) -> dict[str, str]:
    """Extract KEY=VALUE pairs from ENV instructions within a stage."""
    env_vars: dict[str, str] = {}
    for line in stage_body:
        match = re.match(r"^ENV\s+(.+)$", line, flags=re.IGNORECASE)
        if not match:
            continue
        for token in match.group(1).split():
            if "=" in token:
                key, value = token.split("=", maxsplit=1)
                env_vars[key] = value.strip("\"'")
    return env_vars


def _parse_pip_specs(pip_cmd: str) -> dict[str, str]:
    """Extract {normalized_package_name: raw_spec} from a pip install command."""
    tokens = [tok.strip("\"'") for tok in pip_cmd.split()]
    install_idx = tokens.index("install")
    specs: dict[str, str] = {}

    for tok in tokens[install_idx + 1 :]:
        if tok.startswith("-"):
            continue
        pkg_name = re.split(r"[<>=!~]", tok, maxsplit=1)[0].strip().lower()
        specs[pkg_name] = tok

    return specs


def _parse_requirements_specs(path: Path) -> dict[str, str]:
    """Extract {normalized_package_name: raw_spec} from requirements.txt."""
    specs: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        pkg_name = re.split(r"[<>=!~]", line, maxsplit=1)[0].strip().lower()
        specs[pkg_name] = line
    return specs


def _extract_copy_sources(copy_lines: list[str]) -> list[str]:
    """Extract source path token from each simple COPY instruction."""
    sources: list[str] = []
    for line in copy_lines:
        parts = [tok for tok in line.split()[1:] if not tok.startswith("--")]
        assert len(parts) == 2, f"Expected single COPY <src> <dst>: {line}"
        sources.append(parts[0])
    return sources


def _measure_staged_source_bytes(sources: list[str]) -> int:
    """Calculate total non-cache bytes copied from the repository into /staging/app."""
    total = 0
    for src in sources:
        target = REPO_ROOT / src
        if target.is_file():
            total += target.stat().st_size
        else:
            for item in target.rglob("*"):
                if (
                    item.is_file()
                    and "__pycache__" not in item.parts
                    and "tests" not in item.parts
                    and not item.name.endswith((".pyc", ".pyo"))
                    and not item.name.startswith("test_")
                ):
                    total += item.stat().st_size
    return total


def test_dockerfile_exists_and_non_empty() -> None:
    assert DOCKERFILE_PATH.is_file(), f"Missing {DOCKERFILE_PATH}"
    content = DOCKERFILE_PATH.read_text(encoding="utf-8").strip()
    assert content, "Dockerfile.gateway must not be empty"


def test_multi_stage_abi_matched_builder_to_distroless() -> None:
    stages = _split_stages(_read_logical_lines(DOCKERFILE_PATH))
    assert len(stages) == 2, f"Expected exactly 2 stages, found {len(stages)}"

    builder_from, _ = stages[0]
    runtime_from, _ = stages[1]

    assert re.fullmatch(
        r"FROM\s+python:3\.11-slim-bookworm\s+AS\s+builder",
        builder_from,
        flags=re.IGNORECASE,
    ), f"Builder must pin Debian 12 Python 3.11: {builder_from}"
    assert re.fullmatch(
        r"FROM\s+gcr\.io/distroless/python3-debian12:nonroot",
        runtime_from,
        flags=re.IGNORECASE,
    ), f"Runtime must pin Debian 12 Distroless nonroot: {runtime_from}"


def test_runtime_dependencies_match_requirements_txt() -> None:
    _, builder_body = _split_stages(_read_logical_lines(DOCKERFILE_PATH))[0]
    pip_lines = [line for line in builder_body if "pip install" in line]
    assert len(pip_lines) == 1, f"Expected single pip install instruction, got {pip_lines}"

    pip_cmd = pip_lines[0]
    for required_flag in ("--no-cache-dir", "--no-compile", "--prefer-binary", "--target=/install"):
        assert required_flag in pip_cmd, f"pip install must pass {required_flag}"

    installed_specs = _parse_pip_specs(pip_cmd)
    assert set(installed_specs) == ALLOWED_RUNTIME_DEPS, (
        f"Installed packages {sorted(installed_specs)} do not match "
        f"allowed runtime set {sorted(ALLOWED_RUNTIME_DEPS)}"
    )

    for tool in FORBIDDEN_DEV_TOOLS:
        assert tool not in installed_specs, f"Forbidden dev tool in runtime image: {tool}"

    req_specs = _parse_requirements_specs(REQUIREMENTS_PATH)
    for pkg in ALLOWED_RUNTIME_DEPS:
        assert installed_specs[pkg] == req_specs[pkg], (
            f"Version constraint mismatch for {pkg}: "
            f"Dockerfile={installed_specs[pkg]!r} vs requirements.txt={req_specs[pkg]!r}"
        )


def test_no_add_instruction_used() -> None:
    lines = _read_logical_lines(DOCKERFILE_PATH)
    add_lines = [line for line in lines if re.match(r"^ADD\s+", line, flags=re.IGNORECASE)]
    assert not add_lines, f"Use COPY instead of ADD to avoid implicit tar/URL fetch: {add_lines}"


def test_final_stage_copies_from_builder_only() -> None:
    _, runtime_body = _split_stages(_read_logical_lines(DOCKERFILE_PATH))[1]
    copy_lines = [line for line in runtime_body if re.match(r"^COPY\s+", line, re.IGNORECASE)]
    assert len(copy_lines) == 2, f"Expected exact 2 COPY lines in runtime stage, got {copy_lines}"

    for line in copy_lines:
        assert "--from=builder" in line, f"Runtime COPY must come from builder stage: {line}"

    assert copy_lines[0].endswith("/install /install"), f"Unexpected copy: {copy_lines[0]}"
    assert copy_lines[1].endswith("/staging/app /app"), f"Unexpected copy: {copy_lines[1]}"


def test_builder_copy_sources_exist_and_stay_minimal() -> None:
    _, builder_body = _split_stages(_read_logical_lines(DOCKERFILE_PATH))[0]
    copy_lines = [line for line in builder_body if re.match(r"^COPY\s+", line, re.IGNORECASE)]
    sources = _extract_copy_sources(copy_lines)

    for src in sources:
        assert (REPO_ROOT / src).exists(), f"COPY source path does not exist in repo: {src}"

    for required in REQUIRED_COPY_PATHS:
        assert required in sources, f"Required runtime path missing from COPY: {required}"

    staged_bytes = _measure_staged_source_bytes(sources)
    assert staged_bytes < MAX_STAGED_APP_BYTES, (
        f"Staged repo source payload ({staged_bytes} bytes) exceeds "
        f"budget ({MAX_STAGED_APP_BYTES} bytes)"
    )


def test_excludes_adversary_harness_tests_and_bloat() -> None:
    stages = _split_stages(_read_logical_lines(DOCKERFILE_PATH))
    builder_body = stages[0][1]
    runtime_body = stages[1][1]
    copy_lines = [
        line for line in builder_body + runtime_body if re.match(r"^COPY\s+", line, re.IGNORECASE)
    ]

    for line in copy_lines:
        assert not re.search(r"^COPY\s+(?:--[^\s]+\s+)*\.\s+", line, re.IGNORECASE), (
            f"Wildcard COPY from build context is forbidden: {line}"
        )
        for forbidden in FORBIDDEN_COPY_PATHS:
            assert forbidden not in line, f"Forbidden path {forbidden!r} found in: {line}"

    builder_runs = " ".join(
        line for line in builder_body if re.match(r"^RUN\s+", line, re.IGNORECASE)
    )
    for pruned_path in REQUIRED_PRUNED_PATHS:
        assert pruned_path in builder_runs, f"Builder must prune dead path: {pruned_path}"
    for pruned_ext in REQUIRED_PRUNED_EXTENSIONS:
        assert pruned_ext in builder_runs, f"Builder must prune dead extension: {pruned_ext}"
    for dialect in REQUIRED_V2_DIALECTS:
        assert f'! -name "{dialect}"' in builder_runs, f"Must keep v20 dialect: {dialect}"

    assert "__pycache__" in builder_runs, "Builder must prune __pycache__ directories"
    assert '"tests"' in builder_runs, "Builder must prune tests/ directories"
    assert "test_*.py" in builder_runs, "Builder must prune test_*.py files"


def test_builder_runs_functional_self_test() -> None:
    _, builder_body = _split_stages(_read_logical_lines(DOCKERFILE_PATH))[0]
    builder_runs = " ".join(
        line for line in builder_body if re.match(r"^RUN\s+", line, re.IGNORECASE)
    )
    for flag in (
        "PYTHONPATH=/install:/staging/app",
        "PYTHONDONTWRITEBYTECODE=1",
        "PYTHONSAFEPATH=1",
        "PYTHONNOUSERSITE=1",
        "MAVLINK20=1",
    ):
        assert flag in builder_runs, f"Self-test must set {flag}"

    for marker in REQUIRED_SELF_TEST_MARKERS:
        assert marker in builder_runs, f"Functional self-test missing marker: {marker}"


def test_zero_apt_cache_and_shell_bloat() -> None:
    stages = _split_stages(_read_logical_lines(DOCKERFILE_PATH))
    builder_text = "\n".join(stages[0][1])
    runtime_text = "\n".join(stages[1][1])

    assert not re.search(r"\bapt-get\b", builder_text), "Builder must not introduce apt-get bloat"

    for pattern in FORBIDDEN_RUNTIME_PATTERNS:
        assert not re.search(pattern, runtime_text, flags=re.IGNORECASE), (
            f"Forbidden runtime pattern {pattern!r} found in final stage"
        )


def test_nonroot_user_and_no_privileged_ports() -> None:
    _, runtime_body = _split_stages(_read_logical_lines(DOCKERFILE_PATH))[1]
    user_lines = [line for line in runtime_body if re.match(r"^USER\s+", line, re.IGNORECASE)]
    assert user_lines, "Runtime stage must explicitly set USER nonroot"

    effective_user = user_lines[-1].split(maxsplit=1)[1].strip()
    assert effective_user == "nonroot", f"Effective USER must be nonroot, got {effective_user!r}"

    for line in runtime_body:
        match = re.match(r"^EXPOSE\s+(\d+)", line, flags=re.IGNORECASE)
        if match:
            assert int(match.group(1)) >= 1024, f"Privileged port exposed for nonroot: {line}"


def test_stopsignal_sigterm_configured() -> None:
    _, runtime_body = _split_stages(_read_logical_lines(DOCKERFILE_PATH))[1]
    signals = [line for line in runtime_body if re.match(r"^STOPSIGNAL\s+", line, re.IGNORECASE)]
    assert signals == ["STOPSIGNAL SIGTERM"], f"Expected STOPSIGNAL SIGTERM, got {signals}"


def test_runtime_environment_variables() -> None:
    _, runtime_body = _split_stages(_read_logical_lines(DOCKERFILE_PATH))[1]
    env_vars = _parse_env(runtime_body)

    for key, expected in EXPECTED_RUNTIME_ENV.items():
        assert env_vars.get(key) == expected, (
            f"Expected {key}={expected!r}, got {env_vars.get(key)!r}"
        )


def test_exec_form_entrypoint_is_valid_json() -> None:
    _, runtime_body = _split_stages(_read_logical_lines(DOCKERFILE_PATH))[1]
    entrypoints = [
        line for line in runtime_body if re.match(r"^ENTRYPOINT\s+", line, re.IGNORECASE)
    ]
    assert len(entrypoints) == 1, f"Expected single ENTRYPOINT, got {entrypoints}"

    raw_args = entrypoints[0].split(maxsplit=1)[1].strip()
    parsed = json.loads(raw_args)
    assert parsed == [
        "/usr/bin/python3",
        "-m",
        "services.ingress_gateway.crypto.verifier",
    ], f"Unexpected ENTRYPOINT JSON: {parsed!r}"


def test_read_only_artifact_permissions() -> None:
    _, builder_body = _split_stages(_read_logical_lines(DOCKERFILE_PATH))[0]
    chmod_lines = [line for line in builder_body if "chmod" in line]
    assert chmod_lines, "Builder should set explicit read-only permissions for runtime artifacts"
    joined = " ".join(chmod_lines)
    assert "u=rX,go=rX" in joined
    assert "/install" in joined and "/staging/app" in joined


def test_no_hardcoded_secrets_or_external_ips() -> None:
    content = DOCKERFILE_PATH.read_text(encoding="utf-8")
    forbidden_secret_patterns = (
        r"BEGIN (?:RSA |OPENSSH |EC |)PRIVATE KEY",
        r"(?i)(?:api_key|secret_key|password|access_token)\s*=",
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    )
    for pattern in forbidden_secret_patterns:
        assert not re.search(pattern, content), f"Potential secret/IP match: {pattern!r}"


def test_oci_labels_present() -> None:
    _, runtime_body = _split_stages(_read_logical_lines(DOCKERFILE_PATH))[1]
    labels = " ".join(line for line in runtime_body if re.match(r"^LABEL\s+", line, re.IGNORECASE))
    assert "org.opencontainers.image.title" in labels
    assert 'org.opencontainers.image.source="https://github.com/Prime143/tomos-swarm-sec"' in (
        labels
    ), "OCI source label must point to https://github.com/Prime143/tomos-swarm-sec"
    assert "TOMOS Corporation" in labels
