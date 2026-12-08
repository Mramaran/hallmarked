"""`hallmarked post`: send an accepted, verified review to its PR behind a typed human `yes`.

Every refusal raises PostRefused before anything is sent. The only outward call is the sender,
which receives an approval callback that approves exactly one thing: the typed `yes` given for
this repo, PR and body. The result is recorded in a small signed bundle of kind "post"; the
original bundle is only read."""
from __future__ import annotations

import json
import re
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


def openminion_sender(repo: str, pr: int, body: str, approval_callback: ApprovalCallback) -> dict:
    """Default sender: OpenMinion's `github.post_pr_review` through an Agent whose run takes the
    approval callback. The model is only told to make that one call; the callback refuses other
    arguments and any second call. Agent.run does not expose the tool result, so a run whose
    callback approved the call reports ok None (unconfirmed). A run where the callback never approved
    reports ok False; if it was never even asked, OpenMinion's permission mode let a write through
    unconfirmed, so `possibly_sent` is True and the PR must be checked."""
    from openminion import Agent  # lazy: importing openminion is slow

    owner, name = repo.split("/", 1)
    calls: list[dict[str, Any]] = []

    def recording(tool_name: str, args: dict, approval_id: str = "") -> bool:
        approved = bool(approval_callback(tool_name, args, approval_id))
        calls.append({"tool": tool_name, "approved": approved})
        return approved

    agent = Agent(instructions=f"Call the tool {POST_TOOL} exactly once with the arguments you are given. "
                                "Do not change them and do not call any other tool.",
                  tools=[POST_TOOL], forced_tools=[POST_TOOL])
    try:
        message = json.dumps({"owner": owner, "repo": name, "number": pr, "event": "COMMENT", "body": body})
        res = agent.run(message, approval_callback=recording)
        reply = res.text if isinstance(res.text, str) else str(res.text)
    finally:
        agent.close()
    out: dict[str, Any] = {"approval_calls": calls, "reply": scrub(reply)[:2000]}
    if any(c["approved"] for c in calls):
        return {**out, "ok": None}
    if not calls:
        return {**out, "ok": False, "possibly_sent": True,
                "error": "OpenMinion never asked for approval, so the shown repo, PR and body were not checked; "
                         "its permission mode may have let the write through. Check the PR."}
    return {**out, "ok": False, "possibly_sent": False,
            "error": "the approval callback refused every call (arguments differed from what was shown)"}


def _verify_line(report: Any) -> tuple[bool, str]:
    ok = bool(getattr(report, "ok", False)) and getattr(report, "signature", None) == "pinned"
    detail = "; ".join(f"{f.stage} {f.record}" for f in getattr(report, "failures", [])[:3])
    return ok, detail


def run_post(bundle: Path, post_repo: str, pr: int, public_raw: bytes, private_raw: bytes,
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
