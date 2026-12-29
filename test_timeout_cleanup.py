import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from interop import InteropRunner
from result import TestResult
from testcase import TestCase


class TimeoutCleanupTest(unittest.TestCase):
    def setUp(self):
        logs = tempfile.TemporaryDirectory()
        self.addCleanup(logs.cleanup)
        # Avoid installing a global console handler in InteropRunner.__init__.
        self.runner = InteropRunner.__new__(InteropRunner)
        self.runner._log_dir = logs.name
        self.runner._implementations = {"example": {"image": "example"}}
        self.runner._copy_logs = Mock()
        self.case = MagicMock(spec=TestCase)
        self.case.__str__.return_value = "crosstraffic"
        self.case.testname.return_value = "transfer"
        self.case.scenario.return_value = "simple-p2p --delay=15ms"
        self.case.timeout.return_value = 180
        self.case.get_paths.return_value = ["https://server4:443/file"]
        self.case.get_paths_server.return_value = []
        self.case.additional_envs.return_value = ["IPERF_CONGESTION=cubic"]
        self.case.additional_containers.return_value = ["iperf_server", "iperf_client"]
        self.case.certs_dir.return_value = "/certs"
        self.case.client_www_dir.return_value = "/client_www"
        self.case.client_download_dir.return_value = "/client_downloads"
        self.case.server_www_dir.return_value = "/server_www"
        self.case.server_download_dir.return_value = "/server_downloads"

    def run_case(self):
        return self.runner._run_testcase(
            "example", "example", Mock(return_value=self.case)
        )

    @patch("interop.subprocess.run")
    def test_timeout_without_output(self, run):
        run.side_effect = [
            subprocess.TimeoutExpired("up", 180),
            subprocess.CompletedProcess("stop", 0, b"stopped"),
        ]
        self.assertEqual(self.run_case(), TestResult.FAILED)
        self.assertEqual(run.call_count, 2)

    @patch("interop.subprocess.run")
    def test_stop_reuses_launch_settings(self, run):
        run.side_effect = [
            subprocess.TimeoutExpired("up", 180, output=b"partial output"),
            subprocess.CompletedProcess("stop", 0, b"stopped"),
        ]
        self.assertEqual(self.run_case(), TestResult.FAILED)
        launch, stop = run.call_args_list
        expected = launch.args[0].replace(" up --abort-on-container-exit ", " stop ")
        self.assertIn("SERVER_WWW=/server_www ", expected)
        self.assertIn("CLIENT_WWW=/client_www ", expected)
        self.assertIn("IPERF_CONGESTION=cubic ", expected)
        self.assertTrue(
            expected.endswith("stop sim client server iperf_server iperf_client")
        )
        self.assertEqual(stop.args[0], expected)
        self.assertEqual(stop.kwargs["timeout"], 60)

    @patch("interop.subprocess.run")
    def test_failed_stop_aborts_after_saving_logs(self, run):
        run.side_effect = [
            subprocess.TimeoutExpired("up", 180, output=b"partial output"),
            subprocess.CompletedProcess("stop", 1, b"invalid mount"),
        ]
        with self.assertLogs(level="DEBUG"), self.assertRaisesRegex(
            RuntimeError, "stop"
        ):
            self.run_case()
        self.case.cleanup.assert_called_once()
        output = Path(self.runner._log_dir) / "example_example/crosstraffic/output.txt"
        self.assertIn("partial output", output.read_text())
        self.assertIn("invalid mount", output.read_text())

    @patch("interop.subprocess.run")
    def test_normal_exit_does_not_stop_again(self, run):
        run.return_value = subprocess.CompletedProcess(
            "up", 0, b"client exited with code 0"
        )
        self.case.check.return_value = TestResult.SUCCEEDED
        self.assertEqual(self.run_case(), TestResult.SUCCEEDED)
        run.assert_called_once()
