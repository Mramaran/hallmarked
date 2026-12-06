"""Command line interface: keygen, check, review, verify."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer

from hallmarked.bundle import BundleWriter
from hallmarked.checks import CHECKS_VERSION, check_review
from hallmarked.github import fetch_pr, parse_target
from hallmarked.models import FindingStatus, parse_review
from hallmarked.orchestrator import Budgets, run_job
from hallmarked.roster import load_roster
from hallmarked.rubric import load_rubric, rubric_hash
from hallmarked.signing import load_key, sign, write_keypair
from hallmarked.snapshot import GitSnapshot
from hallmarked.verify import verify_bundle, verify_deep

app = typer.Typer(
    name="hallmarked",
    no_args_is_help=True,
    add_completion=False,
    help="Check a code review against a git repo, write a signed evidence bundle, verify it offline.",
)


def _die(message: str, code: int = 2) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(code)


def _one_line(text: str) -> str:
    return " ".join(text.split())


@app.command()
def keygen(
    out: Path = typer.Option(Path("keys"), "--out", help="Folder for the key pair (created if missing)."),
    name: str = typer.Option("hallmarked", "--name", help="File name stem: <name>.key and <name>.pub."),
) -> None:
    """Create an Ed25519 key pair. Never overwrites existing files."""
    try:
        key_path, pub_path = write_keypair(out, name)
    except FileExistsError as e:
        raise _die(f"refusing to overwrite existing file: {e}")
    except OSError as e:
        raise _die(f"cannot write keys: {e}")
    typer.echo(f"private key: {key_path}  (keep secret, never commit)")
    typer.echo(f"public key:  {pub_path}")


@app.command()
def check(
    repo: Path = typer.Option(..., "--repo", help="Path to a local git repository."),
    base: str = typer.Option(..., "--base", help="Base revision (the merge base with --head is used)."),
    head: str = typer.Option(..., "--head", help="Head revision."),
    review: Path = typer.Option(..., "--review", help="File holding the review JSON."),
    rubric: Path = typer.Option(Path("rubrics/code-review"), "--rubric", help="Rubric folder."),
    worker: str = typer.Option("w1", "--worker", help="Worker name recorded in the bundle."),
    out: Path = typer.Option(..., "--out", help="New bundle folder; its name becomes the job id."),
    key: Optional[Path] = typer.Option(None, "--key", help="Private key file; signs the bundle."),
) -> None:
    """Check a review against the repo and write an evidence bundle."""
    try:
        raw = review.read_bytes().decode("utf-8")
    except OSError as e:
        raise _die(f"cannot read review file: {e}")
    except UnicodeDecodeError as e:
        raise _die(f"review file {review} is not valid UTF-8: {e}")
    try:
        rub = load_rubric(rubric)
        rub_hash = rubric_hash(rubric)
    except Exception as e:
        raise _die(f"cannot load rubric {rubric}: {_one_line(str(e))}")
    private_raw = None
    if key is not None:
        try:
            private_raw = load_key(key)
            sign(private_raw, b"hallmarked key check")
        except Exception as e:
            raise _die(f"cannot read private key: {e}")
    if out.exists():
        raise _die(f"output folder already exists: {out}")
    try:
        snap = GitSnapshot(repo, base, head)
    except Exception as e:
        raise _die(f"cannot snapshot {repo} ({base}..{head}): {_one_line(str(e))}")

    job = {"id": out.resolve().name, "checks_version": CHECKS_VERSION, "rubric": rub.model_dump(),
           "rubric_hash": rub_hash, "target": {"repo": str(repo), "base": base, "head": head}}
    try:
        writer = BundleWriter(out, job)
        parsed, _ = parse_review(raw)
        writer.add_snapshot(snap)
        writer.seal_review(worker, 1, raw)
        result = check_review(raw, snap, rub)
        writer.add_check(worker, 1, result, parsed, snap)
        root_hash = writer.close(private_raw)
    except OSError as e:
        raise _die(f"cannot write bundle {out}: {e}")

    if not result.schema_valid:
        typer.echo(f"schema invalid: {_one_line(result.schema_error or '')}")
    for fc in result.findings:
        f = parsed.findings[fc.index]
        if fc.corrected_line_start is not None:
            lines = f"{fc.corrected_line_start}-{fc.corrected_line_end}"
            if (fc.corrected_line_start, fc.corrected_line_end) != (f.line_start, f.line_end):
                lines += f" (stated {f.line_start}-{f.line_end})"
        else:
            lines = f"{f.line_start}-{f.line_end}"
        typer.echo(f"finding {fc.index}  {fc.status.value}  {f.file}  {lines}")
        if fc.status is not FindingStatus.upheld:
            for o in fc.outcomes:
                if not o.passed:
                    typer.echo(f"    {o.name}: {_one_line(o.detail)}")
    typer.echo(f"passed {result.passed}  fabricated {result.fabricated}  unsupported {result.unsupported}  "
               f"acceptable {'yes' if result.mechanically_acceptable else 'no'}")
    typer.echo(f"bundle: {out}")
    typer.echo(f"root hash: {root_hash}")
    raise typer.Exit(0 if result.mechanically_acceptable else 1)


_REVIEW_EXIT = {"accepted": 0, "rejected": 1, "blocked": 3, "budget_exceeded": 4, "disputed": 5}


def _parse_message_files(values: list[str], worker_ids: set[str]) -> dict[str, list[Path]]:
    out: dict[str, list[Path]] = {}
    for item in values:
        name, sep, path = item.partition("=")
        if not sep or not name or not path:
            raise _die(f"--message-file expects WORKER=PATH, got {item!r}")
        if name not in worker_ids:
            raise _die(f"--message-file names unknown worker {name!r}")
        if name in out:
            raise _die(f"--message-file given twice for worker {name!r} (attempt 1 only)")
        if not Path(path).is_file():
            raise _die(f"--message-file {path}: not a readable file")
        out[name] = [Path(path)]
    return out


@app.command()
def review(
    pr: Optional[str] = typer.Option(None, "--pr", help="GitHub pull request as OWNER/REPO#N (fetched with git only)."),
    repo: Optional[Path] = typer.Option(None, "--repo", help="Path to a local git repository (with --base and --head)."),
    base: Optional[str] = typer.Option(None, "--base", help="Base revision (merge base with --head is used)."),
    head: Optional[str] = typer.Option(None, "--head", help="Head revision."),
    base_branch: Optional[str] = typer.Option(
        None, "--base-branch",
        help="Only with --pr: the branch the PR targets. Without it the remote's default branch is assumed "
             "to be the base, which is wrong for PRs into release or stacked branches."),
    cache: Optional[Path] = typer.Option(
        None, "--cache", help="Only with --pr: clone cache folder (default ~/.cache/hallmarked/repos/OWNER__REPO)."),
    roster: Path = typer.Option(..., "--roster", help="Roster YAML file (see rosters/example.yaml)."),
    rubric: Path = typer.Option(Path("rubrics/code-review"), "--rubric", help="Rubric folder."),
    out: Path = typer.Option(..., "--out", help="New job folder (must not exist); the bundle is written to OUT/bundle."),
    key: Optional[Path] = typer.Option(None, "--key", help="Private key file; signs the bundle."),
    allow_echo: bool = typer.Option(False, "--allow-echo", help="Allow the offline echo provider (marks the job offline)."),
    message_file: list[str] = typer.Option(
        [], "--message-file", help="With --allow-echo: WORKER=PATH, the text an echo worker sends on attempt 1 (repeatable)."),
    max_model_calls: int = typer.Option(60, "--max-model-calls", min=1, help="Budget: model calls."),
    max_tokens: int = typer.Option(400_000, "--max-tokens", min=1, help="Budget: tokens."),
    wall_clock_s: float = typer.Option(1800, "--wall-clock-s", min=1, help="Budget: seconds."),
    worker_timeout_s: float = typer.Option(
        900, "--worker-timeout-s", min=60,
        help="Seconds before one worker attempt is killed; its model turn gets this minus 30 (at least 30)."),
    preflight_timeout_s: float = typer.Option(
        600, "--preflight-timeout-s", min=1,
        help="Seconds for each worker's `openminion doctor --check-turn` (one paid turn, not counted in budgets)."),
) -> None:
    """Run reviewer workers on a pinned snapshot, check their reviews, write a signed bundle.

    Exit codes: 0 accepted, 1 rejected, 3 blocked, 4 budget exceeded, 2 usage or setup error."""
    if pr is not None and (repo is not None or base is not None or head is not None):
        raise _die("use either --pr or --repo/--base/--head, not both")
    if pr is None and (repo is None or base is None or head is None):
        raise _die("give --pr OWNER/REPO#N, or all of --repo, --base and --head")
    if pr is None and (base_branch is not None or cache is not None):
        raise _die("--base-branch and --cache are only valid with --pr")
    if message_file and not allow_echo:
        raise _die("--message-file needs --allow-echo")
    if out.exists():
        raise _die(f"output folder already exists: {out}")
    try:
        ros = load_roster(roster)
    except Exception as e:
        raise _die(f"cannot load roster {roster}: {_one_line(str(e))}")
    messages = _parse_message_files(message_file, {w.id for w in ros.workers})
    try:
        load_rubric(rubric)
    except Exception as e:
        raise _die(f"cannot load rubric {rubric}: {_one_line(str(e))}")
    private_raw = None
    if key is not None:
        try:
            private_raw = load_key(key)
            sign(private_raw, b"hallmarked key check")
        except Exception as e:
            raise _die(f"cannot read private key: {e}")

    target: dict
    if pr is not None:
        try:
            remote_url, number = parse_target(pr)
        except ValueError as e:
            raise _die(str(e))
        cache_dir = cache if cache is not None else (
            Path.home() / ".cache" / "hallmarked" / "repos" / "__".join(remote_url.split("/")[-2:]))
        try:
            repo, base, head = fetch_pr(remote_url, number, cache_dir, base_branch)
        except Exception as e:
            raise _die(f"cannot fetch {pr}: {_one_line(str(e))}")
    try:
        snap = GitSnapshot(repo, base, head)
    except Exception as e:
        raise _die(f"cannot snapshot {repo} ({base}..{head}): {_one_line(str(e))}")
    if pr is not None:
        target = {"remote_url": remote_url, "pr": number, "base_branch": base_branch,
                  "base_sha": snap.base_sha, "head_sha": snap.head_sha}
    else:  # folder name only: job.json never records a local path
        target = {"repo": Path(repo).resolve().name, "base": base, "head": head,
                  "base_sha": snap.base_sha, "head_sha": snap.head_sha}

    budgets = Budgets(max_model_calls=max_model_calls, max_tokens=max_tokens, wall_clock_s=wall_clock_s,
                      worker_timeout_s=worker_timeout_s, preflight_timeout_s=preflight_timeout_s)
    try:
        result = run_job(out, snap, ros, rubric, budgets, allow_echo=allow_echo,
                         private_key=private_raw, message_files=messages, target=target)
    except Exception as e:  # noqa: BLE001 - the bundle is left unclosed; report it, never a traceback
        where = (f"bundle at {out / 'bundle'} is incomplete and will not verify"
                 if (out / "bundle" / "job.json").exists() else "job failed before the bundle was created")
        raise _die(f"job failed: {type(e).__name__}: {_one_line(str(e))} ({where})")

    try:
        meta = json.loads((result.bundle_root / "job.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        meta = {}
    labels = "".join(f" [{k}]" for k in ("offline", "reduced") if isinstance(meta, dict) and meta.get(k) is True)

    for r in result.reviews:
        if r.error:
            state = "error"
        elif not r.schema_valid:
            state = "schema_invalid"
        else:
            state = "acceptable" if r.mechanically_acceptable else "not_acceptable"
        line = f"{r.worker} {r.attempt} {state}  passed {r.passed}  fabricated {r.fabricated}  unsupported {r.unsupported}"
        if r.error:
            line += f"  ({_one_line(r.error)[:200]})"
        typer.echo(line + labels)
    typer.echo(f"job status: {result.status}{labels}")
    typer.echo(f"bundle: {result.bundle_root}")
    typer.echo(f"root hash: {result.root_hash}")
    raise typer.Exit(_REVIEW_EXIT[result.status])


@app.command()
def verify(
    bundle: Path = typer.Argument(..., help="Bundle folder."),
    public_key: Optional[Path] = typer.Option(None, "--public-key", help="Pinned public key file."),
    allow_unpinned: bool = typer.Option(False, "--allow-unpinned",
                                        help="Accept a signature checked only against the bundle's own key."),
    deep: bool = typer.Option(False, "--deep", help="Also compare the snapshot with a local repo (needs --repo)."),
    repo: Optional[Path] = typer.Option(None, "--repo", help="Local git repository for --deep."),
    as_json: bool = typer.Option(False, "--json", help="Print the report as JSON."),
) -> None:
    """Verify a bundle offline: manifest, hash chain, signature, and a re-run of every check."""
    if deep and repo is None:
        raise _die("--deep needs --repo PATH")
    public_raw = None
    if public_key is not None:
        try:
            public_raw = load_key(public_key)
        except (OSError, ValueError) as e:
            raise _die(f"cannot read public key: {e}")
    report = verify_bundle(bundle, public_raw, allow_unpinned)
    if deep:
        report.failures.extend(verify_deep(bundle, repo))
        report.ok = not report.failures
    if as_json:
        typer.echo(report.model_dump_json(indent=2))
    elif report.ok:
        typer.echo(f"OK  signature={report.signature}  reviews rechecked={report.rechecked}"
                   + ("  deep=ok" if deep else ""))
    else:
        for fl in report.failures:
            typer.echo(f"{fl.stage}  {fl.record}  {_one_line(fl.detail)}")
    raise typer.Exit(0 if report.ok else 1)


if __name__ == "__main__":
    app()
