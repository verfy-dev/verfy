"""`verfy bench speed` measures with a rule and a payment of its own. 0.84.0 was tagged with the old kind of limit in it
(no currency), and the command stopped; the package was never published. Each measurement runs here, briefly."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from verfy import cli, speed  # noqa: E402


class SpeedCommand(unittest.TestCase):
    def test_the_recorder_part_is_allowed_to_pay(self):
        from verfy.recorder import Recorder
        said, real = [], Recorder.guard

        def guard(rec, *a, **kw):
            d = real(rec, *a, **kw)
            said.append((kw.get("kind"), d.verdict if hasattr(d, "verdict") else d["verdict"]))
            return d
        with mock.patch.object(Recorder, "guard", guard):
            self.assertGreater(speed.recorder(24)["p50"], 0)
        self.assertEqual(set(said), {("other", "allow"), ("payment", "allow"), ("file_read", "allow")})

    def test_the_command_prints_json(self):
        old = {k: os.environ.get(k) for k in ("VERFY_HOME", "VERFY_PURE_PYTHON")}
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as home:
            os.environ["VERFY_HOME"] = home
            try:
                once, cold, many = speed.in_process, speed.hook_process, speed.parallel  # the same work, less of it
                with contextlib.redirect_stdout(out), mock.patch.object(speed, "in_process", lambda: once(1)), \
                        mock.patch.object(speed, "hook_process", lambda: cold(4)), mock.patch.object(speed, "parallel", lambda: many(8, 5)), \
                        mock.patch.object(speed, "hook_daemon", lambda: None):
                    code = cli.main(["bench", "speed", "--json"])
            finally:
                for k, v in old.items():
                    os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        d = json.loads(out.getvalue())
        self.assertIn(code, (0, 1))  # 1 is "slower than promised", which a busy computer may be
        for part in ("in_process", "recorder", "hook_process"):
            self.assertGreater(d[part]["p50"], 0, part)


if __name__ == "__main__":
    unittest.main()
