"""Dummy probes for tests/test_probes_base.py; imported by the probe subprocess through sys_path."""
import os
import time

from hallmarked.probes.base import ProbeContext, ProbeResult

FAKE_KEY = "sk-abcdefghijklmnopqrstuvwxyz0123"


def _ok(ctx: ProbeContext, name: str, **kw) -> ProbeResult:
    return ProbeResult(block="dummy", name=name, status=kw.pop("status", "worked"), reason=kw.pop("reason", ""),
                       provider=ctx.provider, model=ctx.model, duration_ms=None, details=kw.pop("details", {}))


class Succeeds:
    block, name, needs_live = "dummy", "succeeds", False

    def run(self, ctx):
        with ctx.log.call("dummy", "op", ctx.provider, ctx.model):
            pass
        return _ok(ctx, self.name, details={"home_exists": ctx.home.is_dir()})


class Raises:
    block, name, needs_live = "dummy", "raises", False

    def run(self, ctx):
        raise RuntimeError(f"boom\nsecond line with {FAKE_KEY}")


class Sleeps:
    block, name, needs_live = "dummy", "sleeps", False

    def run(self, ctx):
        time.sleep(60)
        return _ok(ctx, self.name)


class PrintsKey:
    block, name, needs_live = "dummy", "prints_key", False

    def run(self, ctx):
        print(f"my key is {FAKE_KEY}")
        with ctx.log.call("dummy", "op", ctx.provider, ctx.model) as rec:
            rec["message"] = f"used {FAKE_KEY}"
        return _ok(ctx, self.name, status="worked_with_workaround", reason=f"retried with {FAKE_KEY}",
                   details={"echoed": FAKE_KEY, "nested": [{"k": f"Bearer {FAKE_KEY}"}]})


class NeedsLive:
    block, name, needs_live = "dummy", "needs_live", True

    def run(self, ctx):
        return _ok(ctx, self.name)


class Garbage:
    block, name, needs_live = "dummy", "garbage", False

    def run(self, ctx):
        return {"status": "great", "reason": "x"}


DUMMIES = [f"probe_dummies:{n}" for n in ("Succeeds", "Raises", "Sleeps", "PrintsKey")]


class PrintsEnvKey:
    block, name, needs_live = "dummy", "prints_env_key", False

    def run(self, ctx):
        return _ok(ctx, self.name, details={"v": os.environ.get("FAKE_PROVIDER_API_KEY")})
