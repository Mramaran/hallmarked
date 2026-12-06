"""Offline verification of an evidence bundle, and deep comparison against the git repository.

Stages run in a fixed order (manifest, ledger, signature, recheck); every stage runs even
after an earlier failure. No bundle content can make verify_bundle raise: anything that goes
wrong inside a stage becomes a VerifyFailure carrying the exception type and message.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from hallmarked.bundle import BundleSnapshot
from hallmarked.canon import canonical_json, sha256_file, sha256_hex
from hallmarked.checks import SUPPORTED_CHECKS_VERSIONS, check_review
from hallmarked.ledger import check_chain, read_ledger
from hallmarked.rubric import Rubric
from hallmarked.signing import verify_signature
from hallmarked.snapshot import GitSnapshot, is_safe_path, normalized_bytes

_REVIEW_RE = re.compile(r"reviews/([A-Za-z0-9_-]+)\.attempt([0-9]+)\.json")
_CHECK_RE = re.compile(r"checks/([A-Za-z0-9_-]+)\.attempt([0-9]+)\.json")
_UNLEDGERED = frozenset({"ledger.jsonl", "manifest.json"})


class VerifyFailure(BaseModel):
    stage: str
    record: str
    detail: str


class VerifyReport(BaseModel):
    ok: bool
    failures: list[VerifyFailure]
    signature: Literal["pinned", "self_attested", "unsigned"]
    rechecked: int  # number of reviews whose checks were re-run


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"


@dataclass
class _Walk:
    """Regular files under the bundle root, found without following any symlink."""
    files: set[str] = field(default_factory=set)
    bad: dict[str, str] = field(default_factory=dict)  # relpath -> why it is not acceptable


def _walk(root: Path) -> _Walk:
    w = _Walk()

    def onerror(e: OSError) -> None:
        name = e.filename
        try:
            rel = Path(name).relative_to(root).as_posix() if name else "."
        except ValueError:
            rel = str(name)
        w.bad[rel] = f"cannot read: {_exc(e)}"

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=onerror):
        base = Path(dirpath)
        for name in sorted(dirnames):
            p = base / name
            if p.is_symlink():
                w.bad[p.relative_to(root).as_posix()] = "symlink in bundle"
        for name in filenames:
            p = base / name
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                w.bad[rel] = "symlink in bundle"
            elif not p.is_file():
                w.bad[rel] = "not a regular file"
            else:
                w.files.add(rel)
    return w


def _read_json(root: Path, walk: _Walk, rel: str) -> object:
    """Parse a bundle file as JSON; only regular, non-symlinked files found by the walk are read."""
    if rel not in walk.files:
        raise FileNotFoundError(f"{rel} is missing from the bundle")
    return json.loads((root / rel).read_bytes().decode("utf-8"))


@dataclass
class _Ctx:
    root: Path
    walk: _Walk
    failures: list[VerifyFailure] = field(default_factory=list)
    manifest: dict | None = None

    def fail(self, stage: str, record: str, detail: str) -> None:
        self.failures.append(VerifyFailure(stage=stage, record=record, detail=detail))


# -- stage: manifest ---------------------------------------------------------

def _load_manifest(ctx: _Ctx) -> dict:
    data = _read_json(ctx.root, ctx.walk, "manifest.json")
    if not isinstance(data, dict):
        raise ValueError("manifest.json is not a JSON object")
    files = data.get("files")
    if not isinstance(files, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                              for k, v in files.items()):
        raise ValueError("manifest 'files' is not an object of path -> sha256 strings")
    for key in ("ledger_head", "root_hash"):
        if not isinstance(data.get(key), str):
            raise ValueError(f"manifest {key!r} is not a string")
    return data


def _stage_manifest(ctx: _Ctx) -> None:
    per_path: dict[str, list[str]] = {}
    for rel, why in ctx.walk.bad.items():
        per_path.setdefault(rel, []).append(why)
    try:
        ctx.manifest = _load_manifest(ctx)
    except Exception as e:
        for rel in sorted(per_path):
            for why in per_path[rel]:
                ctx.fail("manifest", rel, why)
        ctx.fail("manifest", "manifest.json", f"manifest unreadable: {_exc(e)}")
        return
    listed: dict[str, str] = ctx.manifest["files"]
    on_disk = ctx.walk.files - {"manifest.json"}
    for rel in sorted(set(listed) | on_disk):
        if rel in listed:
            if rel == "manifest.json" or not is_safe_path(rel):
                per_path.setdefault(rel, []).append("listed path is unsafe or reserved")
            elif rel not in on_disk:
                if rel not in ctx.walk.bad:
                    per_path.setdefault(rel, []).append("listed file is missing")
            else:
                actual = sha256_file(ctx.root / rel)
                if actual != listed[rel]:
                    per_path.setdefault(rel, []).append(
                        f"sha256 {actual} does not match listed {listed[rel]}")
        else:
            per_path.setdefault(rel, []).append("file on disk is not listed in the manifest")
    for rel in sorted(per_path):
        for why in per_path[rel]:
            ctx.fail("manifest", rel, why)
    recomputed = sha256_hex(canonical_json({"files": listed, "ledger_head": ctx.manifest["ledger_head"]}))
    if recomputed != ctx.manifest["root_hash"]:
        ctx.fail("manifest", "manifest.json", f"root_hash does not recompute (got {recomputed})")


# -- stage: ledger -----------------------------------------------------------

def _stage_ledger(ctx: _Ctx) -> None:
    if "ledger.jsonl" not in ctx.walk.files:
        ctx.fail("ledger", "ledger.jsonl", "ledger.jsonl is missing from the bundle")
        return
    try:
        records = read_ledger(ctx.root / "ledger.jsonl")
    except Exception as e:
        ctx.fail("ledger", "ledger.jsonl", f"ledger unreadable: {_exc(e)}")
        return
    for p in check_chain(records):
        ctx.fail("ledger", f"ledger#{p.seq}", p.detail)
    if ctx.manifest is not None:
        last = records[-1].get("hash") if records else None
        if ctx.manifest["ledger_head"] != last:
            ctx.fail("ledger", "ledger.jsonl",
                     f"manifest ledger_head {ctx.manifest['ledger_head']!r} != last record hash {last!r}")
    counts: dict[str, int] = {}
    for i, rec in enumerate(records):
        path = rec.get("path")
        if path is None:
            continue
        tag = f"ledger#{i}"
        if not isinstance(path, str) or not is_safe_path(path) or path in _UNLEDGERED:
            ctx.fail("ledger", tag, f"record path {path!r} is unsafe or reserved")
            continue
        counts[path] = counts.get(path, 0) + 1
        if path not in ctx.walk.files:
            ctx.fail("ledger", tag, f"record points to missing file {path}")
        elif sha256_file(ctx.root / path) != rec.get("sha256"):
            ctx.fail("ledger", tag, f"{path} hash does not match the record's sha256")
    for rel in sorted((ctx.walk.files - _UNLEDGERED) | set(counts)):
        n = counts.get(rel, 0)
        if n != 1:
            ctx.fail("ledger", rel, f"file has {n} ledger records, expected exactly 1")


# -- stage: signature --------------------------------------------------------

def _b64(value: object, what: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{what} is not a base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except binascii.Error as e:
        raise ValueError(f"{what} is not valid base64: {e}") from e


def _stage_signature(ctx: _Ctx, public_raw: bytes | None, allow_unpinned: bool) -> str:
    """Return the signature mode. 'pinned' whenever a key is given (even if verification fails);
    'self_attested' when an embedded signature was checked against the embedded key; else 'unsigned'."""
    rec = "manifest.json"
    if public_raw is None and not allow_unpinned:
        ctx.fail("signature", rec, "no pinned public key")
        return "unsigned"
    mode = "pinned" if public_raw is not None else "unsigned"
    m = ctx.manifest
    if m is None:
        ctx.fail("signature", rec, "manifest unavailable, signature not checked")
        return mode
    message = m["root_hash"].encode("utf-8")
    sig_field, key_field = m.get("signature"), m.get("public_key")
    if public_raw is not None:
        if sig_field is None:
            ctx.fail("signature", rec, "manifest is not signed")
            return mode
        if not verify_signature(public_raw, message, _b64(sig_field, "signature")):
            ctx.fail("signature", rec, "signature does not verify against the pinned public key")
        elif key_field is not None and _b64(key_field, "public_key") != public_raw:
            ctx.fail("signature", rec, "embedded public_key differs from the pinned key")
        return mode
    if sig_field is None and key_field is None:
        return "unsigned"
    if sig_field is None or key_field is None:
        ctx.fail("signature", rec, "manifest has only one of signature and public_key")
        return "self_attested"
    if not verify_signature(_b64(key_field, "public_key"), message, _b64(sig_field, "signature")):
        ctx.fail("signature", rec, "signature does not verify against the embedded public key")
    return "self_attested"


# -- stage: recheck ----------------------------------------------------------

def _stage_recheck(ctx: _Ctx) -> int:
    """Re-run check_review for every sealed review.

    Equality is byte-exact: canonical_json(recomputed.model_dump(mode="json")) must equal the
    stored checks/<w>.attempt<n>.json bytes. Unsupported checks_version rules are never run.
    """
    try:
        job = _read_json(ctx.root, ctx.walk, "job.json")
        if not isinstance(job, dict):
            raise ValueError("job.json is not a JSON object")
    except Exception as e:
        ctx.fail("recheck", "job.json", f"job unreadable: {_exc(e)}")
        return 0
    version = job.get("checks_version")
    if not isinstance(version, str) or version not in SUPPORTED_CHECKS_VERSIONS:
        ctx.fail("recheck", "job.json", f"checks_version {version!r} is not supported "
                                        f"(supported: {sorted(SUPPORTED_CHECKS_VERSIONS)})")
        return 0
    try:
        rubric = Rubric.model_validate(job.get("rubric"))
    except Exception as e:
        ctx.fail("recheck", "job.json", f"job rubric invalid: {_exc(e)}")
        return 0

    pairs: dict[str, tuple[str | None, str | None]] = {}  # checks path -> (review path, checks path)
    for rel in ctx.walk.files:
        if (m := _REVIEW_RE.fullmatch(rel)) is not None:
            key = f"checks/{m[1]}.attempt{m[2]}.json"
            pairs[key] = (rel, pairs.get(key, (None, None))[1])
        elif _CHECK_RE.fullmatch(rel) is not None:
            pairs[rel] = (pairs.get(rel, (None, None))[0], rel)
    if not pairs:
        return 0

    symlinks = sorted(r for r, why in ctx.walk.bad.items() if why == "symlink in bundle")
    snapshot: BundleSnapshot | None = None
    snap_err = None
    if symlinks:
        snap_err = f"not re-run: bundle contains symlinks ({', '.join(symlinks)})"
    else:
        try:
            snapshot = BundleSnapshot(ctx.root)
        except Exception as e:
            snap_err = f"bundle snapshot unreadable: {_exc(e)}"

    rechecked = 0
    for check_path in sorted(pairs):
        review_path, stored_path = pairs[check_path]
        if review_path is None:
            ctx.fail("recheck", check_path, "check file has no sealed review")
            continue
        if stored_path is None:
            ctx.fail("recheck", check_path, f"{review_path} has no check file")
            continue
        if snapshot is None:
            ctx.fail("recheck", check_path, snap_err or "bundle snapshot unavailable")
            continue
        try:
            raw = (ctx.root / review_path).read_bytes().decode("utf-8")
            recomputed = canonical_json(check_review(raw, snapshot, rubric).model_dump(mode="json"))
        except Exception as e:
            ctx.fail("recheck", check_path, f"re-run failed: {_exc(e)}")
            continue
        rechecked += 1
        if recomputed != (ctx.root / stored_path).read_bytes():
            ctx.fail("recheck", check_path, "stored check differs from the re-run result")
    return rechecked


# -- public API --------------------------------------------------------------

def verify_bundle(root: Path, public_raw: bytes | None = None,
                  allow_unpinned: bool = False) -> VerifyReport:
    root = Path(root)
    ctx = _Ctx(root=root, walk=_walk(root))
    if not root.is_dir():
        ctx.fail("manifest", ".", "bundle root is not a directory")
    signature: str = "pinned" if public_raw is not None else "unsigned"
    rechecked = 0
    stage_records = {"manifest": "manifest.json", "ledger": "ledger.jsonl",
                     "signature": "manifest.json", "recheck": "job.json"}
    for stage in ("manifest", "ledger", "signature", "recheck"):
        try:
            if stage == "manifest":
                _stage_manifest(ctx)
            elif stage == "ledger":
                _stage_ledger(ctx)
            elif stage == "signature":
                signature = _stage_signature(ctx, public_raw, allow_unpinned)
            else:
                rechecked = _stage_recheck(ctx)
        except Exception as e:
            ctx.fail(stage, stage_records[stage], f"stage error: {_exc(e)}")
    return VerifyReport(ok=not ctx.failures, failures=ctx.failures,
                        signature=signature, rechecked=rechecked)


def _set_diff(name: str, bundle: frozenset[str], git: frozenset[str]) -> str | None:
    if bundle == git:
        return None
    extra, missing = sorted(bundle - git), sorted(git - bundle)
    return (f"{name} differs: {len(extra)} only in bundle {extra[:5]}, "
            f"{len(missing)} only in git {missing[:5]}")


def verify_deep(root: Path, repo_dir: Path) -> list[VerifyFailure]:
    """Compare the bundle's snapshot with GitSnapshot(repo_dir, base_sha, head_sha).

    The git tree is filtered by is_safe_path before comparison, because tree.txt stores only
    safe paths. Every problem, including git errors, is returned as a stage 'deep' failure.
    """
    root = Path(root)
    out: list[VerifyFailure] = []

    def fail(record: str, detail: str) -> None:
        out.append(VerifyFailure(stage="deep", record=record, detail=detail))

    walk = _walk(root)
    snap_bad = sorted(r for r in walk.bad if r == "snapshot" or r.startswith("snapshot/"))
    if snap_bad:
        for r in snap_bad:
            fail(r, walk.bad[r])
        return out
    try:
        bs = BundleSnapshot(root)
    except Exception as e:
        fail("snapshot/meta.json", f"bundle snapshot unreadable: {_exc(e)}")
        return out
    try:
        git = GitSnapshot(Path(repo_dir), bs.base_sha, bs.head_sha)
    except Exception as e:
        fail("snapshot/meta.json", f"git snapshot failed: {_exc(e)}")
        return out

    try:
        if (git.base_sha, git.head_sha) != (bs.base_sha, bs.head_sha):
            fail("snapshot/meta.json", f"git resolves to base {git.base_sha} head {git.head_sha}, "
                                       f"bundle has base {bs.base_sha} head {bs.head_sha}")
        git_tree = frozenset(p for p in git.tree() if is_safe_path(p))
        if (d := _set_diff("tree", bs.tree(), git_tree)) is not None:
            fail("snapshot/tree.txt", d)
        if (d := _set_diff("identifiers", bs.identifiers(), git.identifiers())) is not None:
            fail("snapshot/identifiers.txt.gz", d)
        if bs.changed() != git.changed():
            fail("snapshot/meta.json", "changed ranges differ from git")
        if bs.diff != git.diff:
            fail("snapshot/pr.diff", "diff text differs from git")
        prefix = "snapshot/files/"
        for rel in sorted(f for f in walk.files if f.startswith(prefix)):
            path = rel[len(prefix):]
            try:
                lines = git.read_lines(path) if path in git_tree else None
            except Exception as e:
                fail(rel, f"git read failed: {_exc(e)}")
                continue
            if lines is None:
                fail(rel, f"{path} is not a readable file in the git tree")
            elif (root / rel).read_bytes() != normalized_bytes(lines):
                fail(rel, f"stored text of {path} differs from git")
    except Exception as e:
        fail("snapshot", f"deep comparison failed: {_exc(e)}")
    return out
