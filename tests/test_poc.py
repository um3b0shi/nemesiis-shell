"""Offline tests for Test-NemesIIS-PoC.py.

These tests build requests and parse synthetic responses only. They do not open
network connections.
"""

from __future__ import annotations

import base64
import contextlib
import importlib.util
import io
import pathlib
import sys
import types
import unittest
from unittest import mock
from urllib.parse import unquote


ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "Test-NemesIIS-PoC.py"
SPEC = importlib.util.spec_from_file_location("nemesiis_poc", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"could not load {SCRIPT}")
POC = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = POC
SPEC.loader.exec_module(POC)


class RequestConstructionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target = POC.parse_target("https://iis-lab.example", None)
        self.component = POC.SERVER_2022_COMPONENT
        self.nonce = "0123456789ab"

    def test_target_rejects_credentials_query_and_fragment(self) -> None:
        invalid = (
            "https://user:pass@example.test",
            "https://example.test/?query=1",
            "https://example.test/#fragment",
        )
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(POC.ProbeError):
                POC.parse_target(value, None)

    def test_dual_mode_contains_nonce_header_and_body(self) -> None:
        material = POC.build_probe_material(self.target, self.component, "dual")
        request = material.request.decode("ascii")
        self.assertIn(POC.MARKER_HEADER, request)
        self.assertIn(POC.MARKER_BODY_PREFIX, request)
        self.assertIn(material.nonce, request)
        self.assertEqual(
            material.expected_body,
            f"{POC.MARKER_BODY_PREFIX}{material.nonce}".encode("ascii"),
        )

    def test_identity_mode_is_fixed_and_within_segment_limit(self) -> None:
        path = POC.build_probe_path(
            self.target, self.nonce, self.component, "whoami-hostname"
        )
        injected_segment = path.split("/(X(A))/", 1)[1].split("/...", 1)[0]
        decoded_segment = unquote(injected_segment)
        self.assertIn("whoami.exe", decoded_segment)
        self.assertIn("Environment.MachineName", decoded_segment)
        self.assertNotIn("cmd.exe", decoded_segment.lower())
        self.assertNotIn("powershell", decoded_segment.lower())
        self.assertNotIn("+", path)
        self.assertLessEqual(len(decoded_segment), 260)

    def test_command_delivered_in_header_not_path(self) -> None:
        material = POC.build_probe_material(
            self.target, self.component, "command", "cmd.exe /c dir C:\\inetpub"
        )
        request_text = material.request.decode("ascii")
        # Command is in the X-C header, not the URL path
        request_line = request_text.split("\r\n", 1)[0]
        self.assertNotIn("cmd.exe", request_line)
        self.assertNotIn("/c", request_line)
        self.assertIn(f"{POC.COMMAND_HEADER}: cmd.exe /c dir C:\\inetpub", request_text)

    def test_command_path_within_segment_limit(self) -> None:
        path = POC.build_probe_path(
            self.target, self.nonce, self.component, "command"
        )
        injected_segment = path.split("/(X(A))/", 1)[1].split("/...", 1)[0]
        decoded_segment = unquote(injected_segment)
        self.assertIn(f"CMD:{self.nonce}:", decoded_segment)
        self.assertIn("Request.Headers", decoded_segment)
        self.assertLessEqual(len(decoded_segment), 260)

    def test_command_allows_slashes_and_backslashes(self) -> None:
        # These characters were previously rejected; now they go in the header
        for cmd in ("cmd.exe /c dir", "dir C:\\Windows", "whoami /priv"):
            with self.subTest(cmd=cmd):
                material = POC.build_probe_material(
                    self.target, self.component, "command", cmd
                )
                self.assertIn(
                    f"{POC.COMMAND_HEADER}: {cmd}",
                    material.request.decode("ascii"),
                )

    def test_path_has_expected_traversal_counts(self) -> None:
        path = POC.build_probe_path(
            self.target, self.nonce, self.component, "dual"
        )
        before_query, query = path.split("?", 1)
        self.assertEqual(before_query.count("/..."), 8)
        self.assertTrue(query.startswith(r"\.." * 14))

    def test_component_name_is_restricted(self) -> None:
        with self.assertRaises(POC.ProbeError):
            POC.build_probe_path(
                self.target, self.nonce, "../unsafe component", "dual"
            )


class ResponseParsingTests(unittest.TestCase):
    def test_content_length_response(self) -> None:
        response = (
            b"HTTP/1.1 200 OK\r\n"
            b"X-NemesIIS-Probe: abc123\r\n"
            b"Content-Length: 4\r\n\r\n"
            b"bodyignored"
        )
        status, headers, body = POC.parse_response(response)
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertEqual(headers["x-nemesiis-probe"], ["abc123"])
        self.assertEqual(body, b"body")

    def test_chunked_response(self) -> None:
        response = (
            b"HTTP/1.1 200 OK\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"4\r\nbody\r\n0\r\n\r\n"
        )
        _, _, body = POC.parse_response(response)
        self.assertEqual(body, b"body")

    def test_incomplete_chunk_is_rejected(self) -> None:
        with self.assertRaises(POC.ProbeError):
            POC.parse_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                b"8\r\nshort"
            )

    def test_raw_response_escapes_terminal_control_bytes(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            POC.print_raw_response(b"HTTP/1.1 200 OK\r\n\r\n\x1b[31m")
        self.assertIn(r"\x1b[31m", output.getvalue())
        self.assertNotIn("\x1b[31m", output.getvalue())


class CommandLineTests(unittest.TestCase):
    def test_sending_requires_authorization_flag(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
            POC.main(["https://example.invalid"])
        self.assertEqual(error.exception.code, 2)
        self.assertIn("sending requires --confirm-authorized", stderr.getvalue())

    def test_base64_mode_never_calls_transport(self) -> None:
        stdout = io.StringIO()
        with mock.patch.object(
            POC, "receive_response", side_effect=AssertionError("network called")
        ), contextlib.redirect_stdout(stdout):
            result = POC.main(
                [
                    "--request-base64",
                    "--winsxs-component",
                    POC.SERVER_2022_COMPONENT,
                    "https://example.invalid",
                ]
            )
        self.assertEqual(result, 0)
        decoded = base64.b64decode(stdout.getvalue().strip(), validate=True)
        self.assertTrue(decoded.startswith(b"GET /"))

    def test_known_components_stop_after_confirmation(self) -> None:
        calls: list[str] = []

        def fake_probe(
            args: types.SimpleNamespace,
            target: object,
            component: str,
            attempt: int,
            total: int,
        ) -> int:
            del args, target, attempt, total
            calls.append(component)
            return 0

        stdout = io.StringIO()
        with mock.patch.object(
            POC, "run_component_probe", side_effect=fake_probe
        ), contextlib.redirect_stdout(stdout):
            result = POC.main(
                [
                    "--confirm-authorized",
                    "--try-known-components",
                    "https://example.invalid",
                ]
            )
        self.assertEqual(result, 0)
        self.assertEqual(calls, [POC.KNOWN_COMPONENTS[0]])

    def test_command_option_requires_command_mode(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
            POC.main(
                [
                    "--command",
                    "whoami",
                    "--dry-run",
                    "https://example.invalid",
                ]
            )
        self.assertEqual(error.exception.code, 2)
        self.assertIn(
            "--command requires --signal-mode command", stderr.getvalue()
        )

    def test_live_command_requires_second_confirmation(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
            POC.main(
                [
                    "--confirm-authorized",
                    "--signal-mode",
                    "command",
                    "https://example.invalid",
                ]
            )
        self.assertEqual(error.exception.code, 2)
        self.assertIn("requires --confirm-command-execution", stderr.getvalue())

    def test_command_mode_rejects_component_iteration(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
            POC.main(
                [
                    "--dry-run",
                    "--signal-mode",
                    "command",
                    "--try-known-components",
                    "https://example.invalid",
                ]
            )
        self.assertEqual(error.exception.code, 2)
        self.assertIn("requires exactly one WinSxS component", stderr.getvalue())

    def test_command_dry_run_never_calls_transport(self) -> None:
        stdout = io.StringIO()
        with mock.patch.object(
            POC, "receive_response", side_effect=AssertionError("network called")
        ), contextlib.redirect_stdout(stdout):
            result = POC.main(
                [
                    "--dry-run",
                    "--signal-mode",
                    "command",
                    "--command",
                    "whoami.exe",
                    "--winsxs-component",
                    POC.SERVER_2022_COMPONENT,
                    "https://example.invalid",
                ]
            )
        self.assertEqual(result, 0)
        self.assertIn("Expected success body: CMD:", stdout.getvalue())

    def test_interactive_requires_command_mode(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
            POC.main(
                [
                    "--confirm-authorized",
                    "--interactive",
                    "https://example.invalid",
                ]
            )
        self.assertEqual(error.exception.code, 2)
        self.assertIn(
            "--interactive requires --signal-mode command", stderr.getvalue()
        )

    def test_interactive_rejects_explicit_command(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
            POC.main(
                [
                    "--confirm-authorized",
                    "--confirm-command-execution",
                    "--signal-mode",
                    "command",
                    "--interactive",
                    "--command",
                    "dir",
                    "--winsxs-component",
                    POC.SERVER_2022_COMPONENT,
                    "https://example.invalid",
                ]
            )
        self.assertEqual(error.exception.code, 2)
        self.assertIn("omit --command", stderr.getvalue())

    def test_interactive_rejects_dry_run(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
            POC.main(
                [
                    "--signal-mode",
                    "command",
                    "--interactive",
                    "--dry-run",
                    "--winsxs-component",
                    POC.SERVER_2022_COMPONENT,
                    "https://example.invalid",
                ]
            )
        self.assertEqual(error.exception.code, 2)
        self.assertIn("cannot be combined with --dry-run", stderr.getvalue())

    def test_component_attempt_cap(self) -> None:
        argv = ["--confirm-authorized", "https://example.invalid"]
        for index in range(POC.MAX_COMPONENT_ATTEMPTS + 1):
            argv[0:0] = ["--winsxs-component", f"component-{index}"]
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
            POC.main(argv)
        self.assertEqual(error.exception.code, 2)
        self.assertIn("no more than 26 unique", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
