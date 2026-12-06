"""Command line interface: keygen, check, verify."""
from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from hallmarked.bundle import BundleWriter
from hallmarked.checks import CHECKS_VERSION, check_review
from hallmarked.models import FindingStatus, parse_review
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
