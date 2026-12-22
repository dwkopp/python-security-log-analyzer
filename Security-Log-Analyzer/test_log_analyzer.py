
import unittest
import tempfile

from log_analyzer import analyze_logs, detect_alerts


class TestLogAnalyzer(unittest.TestCase):

    # Test 1: Successful login
    def test_successful_login(self):

        with tempfile.TemporaryDirectory() as folder:
            filename = folder + "/test_logs.txt"

            with open(filename, "w") as file:
                file.write("192.168.1.10 success\n")

            total, success, failed, invalid, failed_ips = analyze_logs(filename)

            self.assertEqual(total, 1)
            self.assertEqual(success, 1)
            self.assertEqual(failed, 0)
            self.assertEqual(invalid, 0)
            self.assertEqual(failed_ips, {})


    # Test 2: Failed logins
    def test_failed_logins(self):

        with tempfile.TemporaryDirectory() as folder:
            filename = folder + "/test_logs.txt"

            with open(filename, "w") as file:
                file.write("192.168.1.10 failed\n")
                file.write("192.168.1.10 failed\n")
                file.write("192.168.1.20 failed\n")

            total, success, failed, invalid, failed_ips = analyze_logs(filename)

            self.assertEqual(total, 3)
            self.assertEqual(success, 0)
            self.assertEqual(failed, 3)
            self.assertEqual(invalid, 0)
            self.assertEqual(failed_ips["192.168.1.10"], 2)
            self.assertEqual(failed_ips["192.168.1.20"], 1)


    # Test 3: Invalid log entries
    def test_invalid_entries(self):

        with tempfile.TemporaryDirectory() as folder:
            filename = folder + "/test_logs.txt"

            with open(filename, "w") as file:
                file.write("invalid_log\n")
                file.write("999.168.1.10 failed\n")
                file.write("192.168.1.10 unknown\n")

            total, success, failed, invalid, failed_ips = analyze_logs(filename)

            self.assertEqual(total, 0)
            self.assertEqual(success, 0)
            self.assertEqual(failed, 0)
            self.assertEqual(invalid, 3)
            self.assertEqual(failed_ips, {})


    # Test 4: Empty log file
    def test_empty_file(self):

        with tempfile.TemporaryDirectory() as folder:
            filename = folder + "/test_logs.txt"

            with open(filename, "w") as file:
                file.write("")

            total, success, failed, invalid, failed_ips = analyze_logs(filename)

            self.assertEqual(total, 0)
            self.assertEqual(success, 0)
            self.assertEqual(failed, 0)
            self.assertEqual(invalid, 0)
            self.assertEqual(failed_ips, {})


    # Test 5: Above alert threshold
    def test_above_threshold(self):

        failed_logins = {"192.168.1.10": 8}

        alerts = detect_alerts(failed_logins, 5)

        self.assertEqual(alerts, {"192.168.1.10": 8})


    # Test 6: Exactly at alert threshold
    def test_exact_threshold(self):

        failed_logins = {"192.168.1.10": 5}

        alerts = detect_alerts(failed_logins, 5)

        self.assertEqual(alerts, {"192.168.1.10": 5})


    # Test 7: Below alert threshold
    def test_below_threshold(self):

        failed_logins = {"192.168.1.10": 3}

        alerts = detect_alerts(failed_logins, 5)

        self.assertEqual(alerts, {})


# Run all automated tests
if __name__ == "__main__":
    unittest.main()
