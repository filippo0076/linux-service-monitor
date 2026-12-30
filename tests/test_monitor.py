import socket
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from monitor import check_disk_usage, check_tcp_endpoint, summarize_failed_ssh  # noqa: E402


class MonitorTests(unittest.TestCase):
    def test_tcp_probe_up_and_down(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def accept_once() -> None:
            conn, _ = server.accept()
            conn.close()

        t = threading.Thread(target=accept_once, daemon=True)
        t.start()

        up_res = check_tcp_endpoint("127.0.0.1", port, timeout_s=1.0)
        server.close()
        t.join(timeout=1.0)

        self.assertTrue(up_res.reachable)
        self.assertIsNotNone(up_res.latency_ms)

        # Port is now closed
        down_res = check_tcp_endpoint("127.0.0.1", port, timeout_s=0.3)
        self.assertFalse(down_res.reachable)

    def test_ssh_failed_login_summary(self) -> None:
        sample_log = ROOT / "sample_auth.log"
        with sample_log.open("r", encoding="utf-8") as fh:
            flagged = summarize_failed_ssh(fh, alert_threshold=3)
        self.assertEqual(flagged, {"203.0.113.45": 4})

    def test_disk_usage_returns_valid_percentage(self) -> None:
        status = check_disk_usage(".", warn_percent=99.9)
        self.assertGreater(status.used_percent, 0.0)
        self.assertLessEqual(status.used_percent, 100.0)


if __name__ == "__main__":
    unittest.main()
