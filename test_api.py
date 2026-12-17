"""Проверки реальных HTTP-запросов к локальному mock-серверу."""

import unittest
from threading import Thread

import requests

from main import get_file_report
from mock_server import FILE_PATH, SAMPLE_HASH, create_server


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = create_server("test-only-key")
        cls.thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = (
            f"http://127.0.0.1:{cls.server.server_port}" + FILE_PATH
        )

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def test_correct_key_returns_json(self):
        payload = get_file_report(
            self.base_url, SAMPLE_HASH, "test-only-key"
        )
        self.assertEqual(payload["data"]["id"], SAMPLE_HASH)
        self.assertEqual(payload["meta"]["mode"], "mock")
        stats = payload["data"]["attributes"]["last_analysis_stats"]
        self.assertEqual(stats["malicious"], 0)

    def test_wrong_key_returns_401(self):
        with self.assertRaises(requests.HTTPError) as error:
            get_file_report(self.base_url, SAMPLE_HASH, "wrong-key")
        self.assertEqual(error.exception.response.status_code, 401)

    def test_missing_key_returns_401(self):
        response = requests.get(self.base_url + SAMPLE_HASH, timeout=5)
        self.assertEqual(response.status_code, 401)
        self.assertIn("error", response.json())

    def test_unknown_hash_returns_404(self):
        with self.assertRaises(requests.HTTPError) as error:
            get_file_report(self.base_url, "0" * 64, "test-only-key")
        self.assertEqual(error.exception.response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
