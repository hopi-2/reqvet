import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from reqvet.cli import audit_requirements, main


class ReqVetTests(unittest.TestCase):
    def test_clean_file_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("fastapi==0.110.0\nuvicorn>=0.28.0,<1.0.0\n", encoding="utf-8")
            errors, warnings = audit_requirements(req, require_pinned=True)
            self.assertEqual(errors, [])
            self.assertEqual(warnings, [])

    def test_inline_comments_stripped_correctly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("requests==2.31.0 # core http library\n", encoding="utf-8")
            errors, warnings = audit_requirements(req, require_pinned=True)
            self.assertEqual(errors, [])
            self.assertEqual(warnings, [])

    def test_unpinned_fails_when_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("requests\n", encoding="utf-8")
            errors, _ = audit_requirements(req, require_pinned=True)
            self.assertEqual(len(errors), 1)

    def test_duplicate_conflicting_package_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("pydantic==1.10.0\npydantic==2.5.0\n", encoding="utf-8")
            errors, _ = audit_requirements(req)
            self.assertEqual(len(errors), 1)

    def test_summary_counts_unique_packages_separately_from_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text(
                "clean==1\nbad_pkg\nBad-Pkg==2\nloose>=1\n???\n", encoding="utf-8"
            )
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = main([str(req), "--require-pinned", "--disallow-loose-gte"])
            self.assertEqual(code, 1)
            self.assertEqual(out.getvalue().splitlines()[-1],
                             "Packages: 3, passed: 1, warnings: 1, errors: 3")

    def test_summary_distinguishes_package_and_index_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text(
                "-i http://example.org/simple\nclean==1\nother @ http://example.org/file.whl\n",
                encoding="utf-8",
            )
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main([str(req)]), 0)
            self.assertEqual(out.getvalue().splitlines()[-1],
                             "Packages: 2, passed: 1, warnings: 2, errors: 0")

    def test_json_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("flask==3.0.0\n", encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                exit_code = main([str(req), "--json"])
            self.assertEqual(exit_code, 0)
            data = json.loads(buf.getvalue())
            self.assertTrue(data["ok"])


if __name__ == "__main__":
    unittest.main()
