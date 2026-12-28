"""Settings, read once from environment variables named CBOM_HOST_*."""

import datetime
import os
import re
from dataclasses import dataclass

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TOOLS_DIR = os.path.join(REPO, "submodules", "pkic-cbom", "docs", "methodology")

MIB = 1024 * 1024
OFFSET_RE = re.compile(r"^([+-])(\d{2}):(\d{2})\Z")
# Credits last at most 6 months, and the monthly allowance counts by month:
# the ledger that records both is kept at least this long.
MIN_LEDGER_RETENTION_DAYS = 366


def _flag(env, name, default):
    value = env.get(name)
    if value is None or value == "":
        return default
    if value in ("1", "true", "yes"):
        return True
    if value in ("0", "false", "no"):
        return False
    raise ValueError("%s must be 1 or 0, not %r" % (name, value))


def _int(env, name, default, minimum=None, maximum=None):
    value = env.get(name)
    number = default if value in (None, "") else int(value)
    if minimum is not None and number < minimum:
        raise ValueError("%s must be at least %d, not %d" % (name, minimum, number))
    if maximum is not None and number > maximum:
        raise ValueError("%s must be at most %d, not %d" % (name, maximum, number))
    return number


def _offset(env, name, default):
    value = env.get(name) or default
    m = OFFSET_RE.match(value)
    if not m or int(m.group(2)) > 14 or int(m.group(3)) > 59:
        raise ValueError("%s must be like +09:00 or -05:00, not %r" % (name, value))
    minutes = int(m.group(2)) * 60 + int(m.group(3))
    return datetime.timedelta(minutes=-minutes if m.group(1) == "-" else minutes)


def _choice(env, name, default, choices):
    value = env.get(name) or default
    if value not in choices:
        raise ValueError("%s must be one of %s, not %r" % (name, ", ".join(choices), value))
    return value


@dataclass(frozen=True)
class Config:
    bind: str
    port: int
    data_dir: str
    users_file: str
    sessions_file: str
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
    # Readiness
    min_free_data_bytes: int
    max_json_depth: int
    tmp_bytes_per_run: int
    tmpfs_margin_bytes: int
    ready_recheck_seconds: int
    # Admission
    max_runs_per_account: int
    max_queued_runs: int
    queue_wait_seconds: int
    retry_after_seconds: int
    max_parallel_logins: int
    login_wait_seconds: int
    body_seconds: int
    account_rate_per_minute: int
    max_connections: int
    shutdown_grace_seconds: int
    # The contact form, for all senders together
    contact_per_hour: int
    contact_per_day: int
    # Billing
    billing: bool
    beta_credits: int
    ledger_retention_days: int
    billing_utc_offset: datetime.timedelta
    idempotency_hours: int
    # The payment-notification receiver (python -m host.webhook)
    webhook_bind: str
    webhook_port: int
    fastspring_secret_file: str
    fastspring_products_file: str
    fastspring_mode: str
    fastspring_account_tag: str
    # The operator's page (python -m host.admin)
    admin_bind: str
    admin_port: int


def from_env(env=None):
    env = os.environ if env is None else env
    data_dir = env.get("CBOM_HOST_DATA_DIR") or os.path.join(REPO, "data")
    max_cbom = _int(env, "CBOM_HOST_MAX_CBOM_BYTES", 5 * MIB)
    max_answers = _int(env, "CBOM_HOST_MAX_ANSWERS_BYTES", 256 * 1024)
    max_parallel = _int(env, "CBOM_HOST_MAX_PARALLEL_RUNS", 2, minimum=1)
    return Config(
        bind=env.get("CBOM_HOST_BIND") or "127.0.0.1",
        port=_int(env, "CBOM_HOST_PORT", 8080),
        data_dir=data_dir,
        users_file=env.get("CBOM_HOST_USERS_FILE") or os.path.join(data_dir, "users.json"),
        sessions_file=os.path.join(data_dir, "sessions.json"),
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
        max_body_bytes=(max_cbom + 2 * max_answers) * 4 // 3 + 64 * 1024,  # answers and a policy
        max_parallel_runs=max_parallel,
        min_free_data_bytes=_int(env, "CBOM_HOST_MIN_FREE_DATA_BYTES", 32 * MIB, minimum=0),
        max_json_depth=_int(env, "CBOM_HOST_MAX_JSON_DEPTH", 512, minimum=0),
        # A run's directory holds the CBOM, the answers file and the document a
        # converter writes, which is at most about as large again.
        tmp_bytes_per_run=_int(env, "CBOM_HOST_TMP_BYTES_PER_RUN",
                               12 * MIB, minimum=0),
        tmpfs_margin_bytes=_int(env, "CBOM_HOST_TMPFS_MARGIN_BYTES", 8 * MIB, minimum=0),
        ready_recheck_seconds=_int(env, "CBOM_HOST_READY_RECHECK_SECONDS", 60, minimum=1),
        max_runs_per_account=_int(env, "CBOM_HOST_MAX_RUNS_PER_ACCOUNT", 1, minimum=1),
        max_queued_runs=_int(env, "CBOM_HOST_MAX_QUEUED_RUNS", 16, minimum=0),
        queue_wait_seconds=_int(env, "CBOM_HOST_QUEUE_WAIT_SECONDS", 30, minimum=0, maximum=30),
        retry_after_seconds=_int(env, "CBOM_HOST_RETRY_AFTER_SECONDS", 10, minimum=1),
        max_parallel_logins=_int(env, "CBOM_HOST_MAX_PARALLEL_LOGINS", 2, minimum=1),
        login_wait_seconds=_int(env, "CBOM_HOST_LOGIN_WAIT_SECONDS", 5, minimum=0),
        body_seconds=_int(env, "CBOM_HOST_BODY_SECONDS", 30, minimum=1),
        account_rate_per_minute=_int(env, "CBOM_HOST_ACCOUNT_RATE_PER_MINUTE", 30, minimum=1),
        max_connections=_int(env, "CBOM_HOST_MAX_CONNECTIONS", 64, minimum=2),
        shutdown_grace_seconds=_int(env, "CBOM_HOST_SHUTDOWN_GRACE_SECONDS", 8, minimum=0),
        contact_per_hour=_int(env, "CBOM_HOST_CONTACT_PER_HOUR", 20, minimum=1),
        contact_per_day=_int(env, "CBOM_HOST_CONTACT_PER_DAY", 100, minimum=1),
        billing=_flag(env, "CBOM_HOST_BILLING", False),
        beta_credits=_int(env, "CBOM_HOST_BETA_CREDITS", 1000, minimum=0),
        ledger_retention_days=_int(env, "CBOM_HOST_LEDGER_RETENTION_DAYS", 2557,
                                   minimum=MIN_LEDGER_RETENTION_DAYS),
        billing_utc_offset=_offset(env, "CBOM_HOST_BILLING_UTC_OFFSET", "+00:00"),
        idempotency_hours=_int(env, "CBOM_HOST_IDEMPOTENCY_HOURS", 24, minimum=1, maximum=168),
        webhook_bind=env.get("CBOM_HOST_WEBHOOK_BIND") or "127.0.0.1",
        webhook_port=_int(env, "CBOM_HOST_WEBHOOK_PORT", 8081),
        fastspring_secret_file=env.get("CBOM_HOST_FASTSPRING_SECRET_FILE") or "",
        fastspring_products_file=(env.get("CBOM_HOST_FASTSPRING_PRODUCTS_FILE")
                                  or os.path.join(data_dir, "fastspring-products.json")),
        fastspring_mode=_choice(env, "CBOM_HOST_FASTSPRING_MODE", "live", ("live", "test")),
        fastspring_account_tag=env.get("CBOM_HOST_FASTSPRING_ACCOUNT_TAG") or "cbomAccount",
        admin_bind=env.get("CBOM_HOST_ADMIN_BIND") or "127.0.0.1",
        admin_port=_int(env, "CBOM_HOST_ADMIN_PORT", 8099, minimum=1024),
    )
