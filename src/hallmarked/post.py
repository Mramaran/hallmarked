"""`hallmarked post`: send an accepted, verified review to its PR behind a typed human `yes`.

Every refusal raises PostRefused before anything is sent. The only outward call is the sender,
which receives an approval callback that approves exactly one thing: the typed `yes` given for
this repo, PR and body. The result is recorded in a small signed bundle of kind "post"; the
original bundle is only read."""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

from hallmarked.bundle import BundleWriter
from hallmarked.canon import sha256_file, sha256_hex
from hallmarked.checks import CHECKS_VERSION
from hallmarked.findings import scrub
from hallmarked.jobkind import has_echo_member, is_canary_job
from hallmarked.signing import public_from_private
from hallmarked.verify import verify_bundle

POST_KIND = "post"
POST_TOOL = "github.post_pr_review"
TYPED_YES = "yes"
MAX_BODY_CHARS = 60000  # GitHub rejects review bodies above 65536 characters
REPO_RE = re.compile(r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
JOB_ID_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
_REMOTE_RE = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?")

ApprovalCallback = Callable[[str, dict, str], bool]


class PostRefused(Exception):
    """The post was refused (exit 2); nothing was sent."""


class PrReviewSender(Protocol):
    """Sends one PR review comment. Must call `approval_callback(tool_name, args, approval_id)` for
    the write and only proceed when it returns True. Returns a JSON-able dict; `ok` is True when
    the send is confirmed, False on failure and None when it cannot be confirmed."""

    def __call__(self, repo: str, pr: int, body: str, approval_callback: ApprovalCallback) -> dict: ...


@dataclass
class PostOutcome:
    record_dir: Path
    result: dict
    body: str


def parse_post_repo(text: str) -> tuple[str, str]:
    m = REPO_RE.fullmatch(text or "")
    if m is None or m.group(1) in (".", "..") or m.group(2) in (".", ".."):
        raise PostRefused(f"--post-repo must be OWNER/REPO, got {text!r}")
    return m.group(1), m.group(2)


def _read_json(path: Path, what: str) -> dict:
    try:
        data = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, ValueError) as e:
        raise PostRefused(f"cannot read {what}: {type(e).__name__}") from e
    if not isinstance(data, dict):
        raise PostRefused(f"{what} is not a JSON object")
    return data


def check_postable(job: dict, result: dict, repo: str, pr: int) -> str:
    """The job-level refusals; returns the job id. `repo` is the --post-repo OWNER/REPO."""
    if "kind" in job:
        raise PostRefused(f"job kind {job.get('kind')!r} is not a code review; only a PR review can be posted")
    if is_canary_job(job):
        raise PostRefused("canary jobs are never posted")
    if job.get("offline") is True or has_echo_member(job):
        raise PostRefused("offline (echo) jobs are never posted")
    if result.get("status") != "accepted":
        raise PostRefused(f"job status is {result.get('status')!r}; only an accepted job is posted")
    job_id = job.get("id")
    if not isinstance(job_id, str) or not JOB_ID_RE.fullmatch(job_id):
        raise PostRefused("job.json has no usable id")
    target = job.get("target")
    remote = target.get("remote_url") if isinstance(target, dict) else None
    m = _REMOTE_RE.fullmatch(remote) if isinstance(remote, str) else None
    if m is None or not isinstance(target.get("pr"), int) or isinstance(target.get("pr"), bool):
        raise PostRefused("the bundle was not made from a GitHub PR (--pr OWNER/REPO#N); its target names no PR")
    if f"{m.group(1)}/{m.group(2)}".lower() != repo.lower():
        raise PostRefused(f"the bundle's target is {m.group(1)}/{m.group(2)}, not --post-repo {repo}")
    if target["pr"] != pr:
        raise PostRefused(f"the bundle's target is PR #{target['pr']}, not --pr {pr}")
    return job_id


def render_body(final_review_md: str, *, job_id: str, root_hash: str, rechecked: int) -> str:
    """The final review plus a line saying how to re-check it."""
    line = (f"Verified offline with `hallmarked verify` against the pinned key "
            f"(job {job_id}, root hash {root_hash}, {rechecked} review(s) re-checked).")
    return f"{final_review_md.strip()}\n\n---\n{line}"  # OpenMinion strips the body; show what it posts


class OneShotApproval:
    """Approves at most one call: the OpenMinion tool with exactly the owner, repo, PR and body the
    human saw, and only if they typed `yes`. Every later call is refused. `calls` records each ask."""

    def __init__(self, repo: str, pr: int, body: str, typed: str):
        owner, name = repo.split("/", 1)
        self._seen = {"owner": owner, "repo": name, "number": pr, "body": body}
        self._typed = typed
        self.calls: list[dict[str, Any]] = []

    @property
    def approved_count(self) -> int:
        return sum(1 for c in self.calls if c["approved"])

    def __call__(self, tool_name: str, args: dict, approval_id: str = "") -> bool:
        ok = (self._typed == TYPED_YES and self.approved_count == 0 and tool_name == POST_TOOL
              and isinstance(args, dict) and all(args.get(k) == v for k, v in self._seen.items()))
        self.calls.append({"tool": tool_name, "approved": ok})
        return ok


def make_approval_callback(repo: str, pr: int, body: str, typed: str) -> OneShotApproval:
    return OneShotApproval(repo, pr, body, typed)


ENV_REFUSED = ("OPENMINION_DISABLE_SECURITY_POLICY", "OPENMINION_POLICY_PATH")  # api/runtime.py:31-39; tools/constants.py:2
ASK_POLICY = {"mode": "ask", "default_action": "require_confirm", "allow_read_only_without_prompt": True, "rules": []}


def check_confirm_posture(config: Any) -> None:
    """Refuses unless OpenMinion's own loaded config (the global action policy and every agent
    profile's) positively asks: mode ask (-> policy mode `enforce`), default_action require_confirm
    and no per-tool rules. Anything else (auto, bypass, disabled, an allow default, a rule) is refused."""
    from openminion.base.config.action_policy import map_action_policy_mode

    policies = [("action_policy", getattr(config, "action_policy", None))]
    policies += [(f"agents.{k}.action_policy", getattr(v, "action_policy", None))
                 for k, v in (getattr(config, "agents", None) or {}).items()]
    for where, pol in policies:
        if pol is None:
            if where == "action_policy":
                raise PostRefused("OpenMinion config has no action_policy; cannot establish that it asks")
            continue  # a profile without its own policy inherits the global one
        mode = str(getattr(pol, "mode", "")).strip().lower()
        if mode != "ask" or map_action_policy_mode(mode) != "enforce":
            raise PostRefused(f"OpenMinion {where}.mode is {mode!r}, not 'ask': it could post without our approval")
        if str(getattr(pol, "default_action", "")).strip().lower() != "require_confirm" or getattr(pol, "rules", None):
            raise PostRefused(f"OpenMinion {where} has an allow default or per-tool rules; refusing")


def controlled_config(out_dir: Path, base_config: Path | None = None,
                      environ: dict[str, str] | None = None) -> Path:
    """Writes <out_dir>/agents.json: the user's OpenMinion config (providers, models) with the global
    and every agent's action_policy forced to ask, reads it back through OpenMinion's own loader and
    checks the result. Refuses first when an environment variable that disables policy is set
    (checked on the raw environment and through OpenMinion's EnvironmentConfig, which merges its sources)."""
    from openminion.base.config.env import EnvironmentConfig
    from openminion.base.config.io import load_config, resolve_config_path

    env = dict(os.environ if environ is None else environ)
    merged = EnvironmentConfig.from_sources(process_env=env)
    for name in ENV_REFUSED:
        if env.get(name, "").strip() or merged.has(name):
            raise PostRefused(f"{name} is set; it can switch off OpenMinion's confirmation. Unset it to post")
    try:
        src = Path(base_config) if base_config is not None else resolve_config_path(None)
        payload = json.loads(src.read_text(encoding="utf-8")) if src.is_file() else {}
        if not isinstance(payload, dict):
            raise ValueError("config is not a JSON object")
        payload.pop("storage", None)  # the fresh home's default state path applies, never the user's database
        payload["action_policy"] = dict(ASK_POLICY, rules=[])
        if isinstance(payload.get("agents"), dict):
            for agent in payload["agents"].values():
                if isinstance(agent, dict):
                    agent["action_policy"] = dict(ASK_POLICY, rules=[])
        out = Path(out_dir) / "agents.json"
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        check_confirm_posture(load_config(str(out)))
    except PostRefused:
        raise
    except Exception as e:  # noqa: BLE001
        raise PostRefused(f"cannot establish OpenMinion's confirm posture: {type(e).__name__}: {e}") from e
    return out


def check_isolated_home(config_file: Path, home: Path, data: Path) -> Path:
    """Resolves the paths OpenMinion will use for this config exactly as its runtime bootstrap does
    (ConfigManager.load + resolve_runtime_bootstrap_paths, with home and data roots passed explicitly so
    OPENMINION_HOME / OPENMINION_DATA_ROOT cannot redirect them), and refuses unless home, data root,
    config, state database, memory root and the policy store (<data>/policy/policy.db, from
    build_action_policy_service) all lie inside the fresh `home` and the policy store holds no grants.
    Returns the policy store path."""
    from openminion.api.core.infrastructure import resolve_runtime_bootstrap_paths
    from openminion.base.config.manager import ConfigManager
    from openminion.modules.policy.storage.store import SQLitePolicyStore

    root = Path(home).resolve()
    manager = ConfigManager.load(str(config_file), home_root=Path(home), data_root=Path(data))
    paths = resolve_runtime_bootstrap_paths(manager=manager, base_config=manager.base_config,
                                            home_root=None, data_root=None, config_path=None)
    policy_db = Path(paths.data) / "policy" / "policy.db"
    for label, path in (("home", paths.home), ("data root", paths.data), ("config", paths.config),
                        ("state database", paths.storage), ("memory root", paths.memory),
                        ("policy store", policy_db)):
        if root != Path(path).resolve() and root not in Path(path).resolve().parents:
            raise PostRefused(f"OpenMinion's {label} would be {path}, outside the fresh home {root}")
    if policy_db.exists():
        try:
            store = SQLitePolicyStore(policy_db)
            try:
                grants = store.list_grants(active_only=False)
            finally:
                store.close()
        except Exception as e:  # noqa: BLE001
            raise PostRefused(f"cannot read the policy store {policy_db}: {type(e).__name__}") from e
        if grants:
            raise PostRefused(f"the policy store {policy_db} holds {len(grants)} grant(s); refusing")
    return policy_db


def _default_runtime(config_path: Path, home_root: Path, data_root: Path) -> Any:
    from openminion.api.runtime import APIRuntime  # lazy: importing openminion is slow

    return APIRuntime.from_config_path(str(config_path), home_root=home_root, data_root=data_root,
                                       logging_mode="interactive")


def send_via_agent(repo: str, pr: int, body: str, approval_callback: ApprovalCallback, *,
                   config_path: Path, home_root: Path, data_root: Path,
                   make_runtime: Callable[[Path, Path, Path], Any] = _default_runtime) -> dict:
    """OpenMinion's `github.post_pr_review` through an Agent on a runtime built from `config_path` (a
    controlled config) with explicit, fresh home and data roots, and a fresh session id (no stored per-session policy override). The model is only told
    to make that one call; the callback refuses other arguments and any second call. Agent.run does
    not expose the tool result, so a run whose callback approved reports ok None (unconfirmed). If the
    callback never approved, ok is False; if it was never even asked, `possibly_sent` is True."""
    from openminion import Agent  # lazy: importing openminion is slow

    owner, name = repo.split("/", 1)
    calls: list[dict[str, Any]] = []

    def recording(tool_name: str, args: dict, approval_id: str = "") -> bool:
        approved = bool(approval_callback(tool_name, args, approval_id))
        calls.append({"tool": tool_name, "approved": approved})
        return approved

    runtime = make_runtime(config_path, home_root, data_root)
    try:
        agent = Agent(instructions=f"Call the tool {POST_TOOL} exactly once with the arguments you are given. "
                                    "Do not change them and do not call any other tool.",
                      tools=[POST_TOOL], forced_tools=[POST_TOOL], runtime=runtime,
                      session_id=f"hallmarked-post-{uuid.uuid4().hex}")
        message = json.dumps({"owner": owner, "repo": name, "number": pr, "event": "COMMENT", "body": body})
        res = agent.run(message, approval_callback=recording)
        reply = res.text if isinstance(res.text, str) else str(res.text)
    finally:
        close = getattr(runtime, "close", None)  # the Agent does not own a runtime it was given
        if callable(close):
            close()
    out: dict[str, Any] = {"approval_calls": calls, "reply": scrub(reply)[:2000]}
    if any(c["approved"] for c in calls):
        return {**out, "ok": None}
    if not calls:
        return {**out, "ok": False, "possibly_sent": True,
                "error": "UNCONFIRMED: the tool ran without our approval check; check the PR"}
    return {**out, "ok": False, "possibly_sent": False,
            "error": "the approval callback refused every call (arguments differed from what was shown)"}


class ControlledSender:
    """The default sender. `preflight()` (called by run_post before anything is shown) makes a fresh
    private OpenMinion home (mkdtemp, mode 0700) holding only a controlled copy of the user's config,
    refuses if it cannot establish that OpenMinion asks, if any OpenMinion path would lie outside that
    home, or if its policy store holds a grant; `close()` removes the home. The GitHub token and the
    provider credentials stay in the environment; nothing of them is written."""

    def __init__(self, base_config: Path | None = None, environ: dict[str, str] | None = None):
        self._base, self._environ = base_config, environ
        self._home: Path | None = None
        self._data: Path | None = None
        self._config: Path | None = None

    def preflight(self) -> None:
        self.close()
        self._home = Path(tempfile.mkdtemp(prefix="hallmarked-post-"))
        try:
            self._data = self._home / ".openminion"
            self._data.mkdir(mode=0o700)
            self._config = controlled_config(self._data, self._base, self._environ)
            check_isolated_home(self._config, self._home, self._data)
        except PostRefused:
            self.close()
            raise
        except BaseException as e:
            self.close()
            if isinstance(e, Exception):
                raise PostRefused(f"cannot establish OpenMinion's isolated home: {type(e).__name__}: {e}") from e
            raise

    def close(self) -> None:
        if self._home is not None:
            shutil.rmtree(self._home, ignore_errors=True)
        self._home = self._data = self._config = None

    def __call__(self, repo: str, pr: int, body: str, approval_callback: ApprovalCallback) -> dict:
        if self._config is None or self._home is None or self._data is None:
            raise RuntimeError("preflight() must succeed before sending")
        return send_via_agent(repo, pr, body, approval_callback, config_path=self._config,
                              home_root=self._home, data_root=self._data)


openminion_sender: PrReviewSender = ControlledSender()


def _verify_line(report: Any) -> tuple[bool, str]:
    ok = bool(getattr(report, "ok", False)) and getattr(report, "signature", None) == "pinned"
    detail = "; ".join(f"{f.stage} {f.record}" for f in getattr(report, "failures", [])[:3])
    return ok, detail


def _run_post(bundle: Path, post_repo: str, pr: int, public_raw: bytes, private_raw: bytes,
             posts_dir: Path, *, has_tty: bool, read: Callable[[str], str], write: Callable[[str], None],
             sender: PrReviewSender, verifier: Callable[..., Any] = verify_bundle,
             clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> PostOutcome:
    """Everything `post` does. Raises PostRefused (nothing sent) for every refusal."""
    if not has_tty:
        raise PostRefused("post needs a terminal on stdin and stdout: a typed yes cannot be given without one")
    parse_post_repo(post_repo)
    if isinstance(pr, bool) or not isinstance(pr, int) or pr < 1:
        raise PostRefused(f"--pr must be a positive number, got {pr!r}")
    if public_from_private(private_raw) != public_raw:
        raise PostRefused("--key does not belong to --public-key; the post record would not verify")
    bundle = Path(bundle)
    report = verifier(bundle, public_raw)
    ok, detail = _verify_line(report)
    if not ok:
        raise PostRefused(f"bundle does not verify against the pinned key ({detail or 'no pinned signature'})")
    job = _read_json(bundle / "job.json", "job.json")
    result = _read_json(bundle / "result.json", "result.json")
    manifest = _read_json(bundle / "manifest.json", "manifest.json")
    job_id = check_postable(job, result, post_repo, pr)
    try:
        review_md = (bundle / "final_review.md").read_bytes().decode("utf-8")
    except (OSError, ValueError) as e:
        raise PostRefused(f"cannot read final_review.md: {type(e).__name__}") from e
    if not review_md.strip():
        raise PostRefused("final_review.md is empty")
    body = render_body(review_md, job_id=job_id, root_hash=str(manifest.get("root_hash")),
                       rechecked=int(getattr(report, "rechecked", 0)))
    if len(body) > MAX_BODY_CHARS:
        raise PostRefused(f"comment is {len(body)} characters; the limit here is {MAX_BODY_CHARS}")
    record_dir = Path(posts_dir) / job_id
    if record_dir.exists():
        raise PostRefused(f"{record_dir} already exists: this job was already posted (or a record is in the way)")
    preflight = getattr(sender, "preflight", None)
    if callable(preflight):
        preflight()  # PostRefused here: OpenMinion could post without asking; nothing was shown or sent

    write(f"repo:    {post_repo}")
    write(f"pull:    #{pr}")
    write("comment follows (exactly what will be posted):")
    write("-" * 60)
    write(body)
    write("-" * 60)
    try:
        typed = read(f"type yes to post this to {post_repo}#{pr}: ")
    except EOFError:
        typed = ""
    typed = typed.strip()
    if typed != TYPED_YES:
        raise PostRefused("not posted: only a typed yes posts")

    approval = make_approval_callback(post_repo, pr, body, typed)
    try:
        sent = sender(post_repo, pr, body, approval)
        if not isinstance(sent, dict):
            sent = {"ok": None, "note": f"sender returned {type(sent).__name__}"}
        json.dumps(sent)
    except Exception as e:  # noqa: BLE001 - the attempt is recorded, never a traceback
        sent = {"ok": False, "error": scrub(f"{type(e).__name__}: {e}")[:2000]}

    source = {"job_id": job_id, "manifest_sha256": sha256_file(bundle / "manifest.json"),
              "root_hash": manifest.get("root_hash"), "signature": manifest.get("signature")}
    core = {"repo": post_repo, "pr": pr, "body_sha256": sha256_hex(body.encode("utf-8")), "source": source}
    when = clock().strftime("%Y-%m-%dT%H:%M:%SZ")
    writer = BundleWriter(record_dir, {"id": f"post-{job_id}", "checks_version": CHECKS_VERSION,
                                       "kind": POST_KIND, **core})
    writer.add_text("body.md", body, kind="post_body")
    writer.add_json("post.json", {**core, "approval": {"typed": typed, "at": when}, "result": sent},
                    kind="post")
    writer.close(private_raw)
    return PostOutcome(record_dir=record_dir, result=sent, body=body)


def run_post(*args: Any, **kwargs: Any) -> PostOutcome:
    """_run_post, then the sender's close() (its temp config folder) whatever happened."""
    sender = kwargs.get("sender")
    try:
        return _run_post(*args, **kwargs)
    finally:
        close = getattr(sender, "close", None)
        if callable(close):
            close()
