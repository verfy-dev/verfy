"""Another program's output may hold bytes that are not UTF-8: Windows' own tools write in the console's code page, and
Python reads UTF-8 when PYTHONUTF8 is set (the default from Python 3.15). Found on a Windows whose icacls says more than
ASCII: its output came back as None and no sandbox started (0.84.0)."""

import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

SRC = Path(__file__).resolve().parent.parent / "src" / "verfy"


class OddBytes(unittest.TestCase):
    def test_every_read_of_another_program_survives_them(self):
        bad = []
        for p in sorted(SRC.glob("*.py")):
            for n, line in enumerate(p.read_text("utf-8").splitlines(), 1):
                if re.search(r"(?<![a-z_])text=True", line) and ("subprocess." in line or "capture_output" in line) and "errors=" not in line and "encoding=" not in line:
                    bad.append(f"{p.name}:{n}")
        self.assertEqual(bad, [], 'say errors="replace" where the output is another program\'s')

    def test_icacls_in_another_code_page(self):
        from verfy import appcontainer
        real = subprocess.run
        says = "import sys; sys.stdout.buffer.write(b'C:\\\\x \\x91\\x92\\x81 BUILTIN\\\\Users:(RX) APPLICATION PACKAGES:(RX)')"

        def run(cmd, **kw):
            self.assertEqual(cmd[0], "icacls")
            return real([sys.executable, "-X", "utf8", "-c", says], **{**kw, "encoding": "utf-8"})
        with mock.patch("verfy.appcontainer.subprocess.run", run):
            self.assertTrue(appcontainer.readable_by_containers(Path("x")))


if __name__ == "__main__":
    unittest.main()
