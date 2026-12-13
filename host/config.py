"""Settings, read once from environment variables named CBOM_HOST_*."""

import os
from dataclasses import dataclass

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TOOLS_DIR = os.path.join(REPO, "submodules", "pkic-cbom", "docs", "methodology")

MIB = 1024 * 1024


def _flag(env, name, default):
    value = env.get(name)
    if value is None or value == "":
        return default
    if value in ("1", "true", "yes"):
        return True
    if value in ("0", "false", "no"):
        return False
    raise ValueError("%s must be 1 or 0, not %r" % (name, value))


def _int(env, name, default):
    value = env.get(name)
    return default if value in (None, "") else int(value)


@dataclass(frozen=True)
class Config:
    bind: str
    port: int
    data_dir: str
    users_file: str
    tools_dir: str
    tool_commit: str
    tmp_dir: str
    cookie_secure: bool
    session_idle_seconds: int
    session_max_seconds: int
    retention_days: int
    step_timeout_seconds: int
    allow_no_sandbox: bool
    max_cbom_bytes: int
    max_answers_bytes: int
    max_body_bytes: int
    max_parallel_runs: int


def from_env(env=None):
    env = os.environ if env is None else env
    data_dir = env.get("CBOM_HOST_DATA_DIR") or os.path.join(REPO, "data")
    max_cbom = _int(env, "CBOM_HOST_MAX_CBOM_BYTES", 5 * MIB)
    max_answers = _int(env, "CBOM_HOST_MAX_ANSWERS_BYTES", 256 * 1024)
    return Config(
        bind=env.get("CBOM_HOST_BIND") or "127.0.0.1",
        port=_int(env, "CBOM_HOST_PORT", 8080),
        data_dir=data_dir,
        users_file=env.get("CBOM_HOST_USERS_FILE") or os.path.join(data_dir, "users.json"),
        tools_dir=env.get("CBOM_HOST_TOOLS_DIR") or DEFAULT_TOOLS_DIR,
        tool_commit=env.get("CBOM_HOST_TOOL_COMMIT") or "",
        tmp_dir=env.get("CBOM_HOST_TMP_DIR") or "",
        cookie_secure=_flag(env, "CBOM_HOST_COOKIE_SECURE", True),
        session_idle_seconds=_int(env, "CBOM_HOST_SESSION_IDLE_SECONDS", 30 * 60),
        session_max_seconds=_int(env, "CBOM_HOST_SESSION_MAX_SECONDS", 8 * 3600),
        retention_days=_int(env, "CBOM_HOST_RETENTION_DAYS", 365),
        step_timeout_seconds=_int(env, "CBOM_HOST_STEP_TIMEOUT_SECONDS", 60),
        allow_no_sandbox=_flag(env, "CBOM_HOST_ALLOW_NO_SANDBOX", False),
        max_cbom_bytes=max_cbom,
        max_answers_bytes=max_answers,
        # The body carries both files base64-encoded (4/3) inside a JSON object.
        max_body_bytes=(max_cbom + max_answers) * 4 // 3 + 64 * 1024,
        max_parallel_runs=_int(env, "CBOM_HOST_MAX_PARALLEL_RUNS", 2),
    )
