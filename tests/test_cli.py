import base64
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harshave.cli import publish
from harshave.policy import LIMIT

DEMO = Path(__file__).resolve().parents[1] / "examples/demo.har"


class TestCLI(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.source = Path(folder.name) / "input.har"
        self.out = self.source.with_name("out.har")
        self.source.write_bytes(DEMO.read_bytes())

    def safe(self, data):
        for marker in (b"MARK-", base64.b64encode(b"MARK-base64!!"), b"192.0.2.1",
                       b"2025-01-01", b"Traceback"):
            self.assertNotIn(marker, data)

    def invoke(self, command="scrub", code=0):
        before = self.source.read_bytes()
        args = ["harshave", command, self.source]
        if command == "scrub":
            args.extend(["-o", self.out])
        result = subprocess.run(args, capture_output=True)
        self.safe(result.stdout + result.stderr)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertFalse(result.stdout if code else result.stderr)
        return result.stdout

    def test_preview_and_exact_output(self):
        summary = self.invoke("check")
        self.assertEqual(list(self.source.parent.iterdir()), [self.source])
        self.assertIn(b"4 headers dropped, 3 bodies dropped, 1 host replaced", summary)
        self.assertEqual(summary, self.invoke())
        data = self.out.read_bytes()
        self.safe(data)
        expected = []
        for i, (method, status) in enumerate([("POST", 302), ("GET", 200)]):
            blank = dict(headers=[], cookies=[], httpVersion="", headersSize=-1, bodySize=-1)
            expected.append(dict(
                startedDateTime=f"2000-01-01T00:00:0{i}Z", time=10.5+i,
                request=dict(blank, url=f"https://host-01.invalid/path-000{i+1}",
                             method=method, queryString=[]),
                response=dict(blank, status=status, statusText="", redirectURL="",
                              content=dict(size=0, mimeType="application/octet-stream")),
                timings=dict(dns=-1, send=1, wait=7.5+i, receive=2), cache={}))
        self.assertEqual(json.loads(data), dict(log=dict(
            creator=dict(name="harshave", version="0.1.0"), version="1.2", entries=expected)))
        self.out.unlink()
        self.invoke()
        self.assertEqual(data, self.out.read_bytes())

    def reject(self, data):
        self.source.write_bytes(data)
        for command in ("check", "scrub"):
            self.invoke(command, 1)
            self.assertFalse(self.out.exists())

    def test_bad_json_and_limit(self):
        for data in (b'{"MARK-broken":', b'\xff', b'[]', b'['*2000+b']'*2000,
                     DEMO.read_bytes().replace(b'"dns":', b'"dns":0,"dns":'),
                     DEMO.read_bytes().replace(b'10.5', b'1e999'),
                     DEMO.read_bytes().ljust(LIMIT+1)):
            self.reject(data)

    def test_bad_fields(self):
        for key, value in [
            ("request.url", "MARK-relative"), ("request.url", "file:///MARK-file"),
            ("request.url", "https://MARK-host:99999/"), ("request.method", "MARK-method"),
            ("response.status", 0), ("response.status", 200.0), ("request.headers", {}),
            ("time", True), ("time", float("nan")), ("timings.wait", "MARK-value"),
            ("timings.receive", -1), ("startedDateTime", "MARK-date"),
        ]:
            with self.subTest(key=key, value=value):
                doc = json.loads(DEMO.read_bytes())
                obj = doc["log"]["entries"][1]
                if "." in key:
                    parent, key = key.split(".")
                    obj = obj[parent]
                obj[key] = value
                self.reject(json.dumps(doc).encode())

    def test_no_overwrite(self):
        self.out.write_bytes(b"existing")
        self.invoke(code=1)
        self.assertEqual(self.out.read_bytes(), b"existing")
        self.out = self.source
        self.invoke(code=1)

    def test_failed_write(self):
        with patch("os.fsync", side_effect=OSError), self.assertRaises(OSError):
            publish(self.out, b"partial")
        self.assertEqual(list(self.source.parent.iterdir()), [self.source])
