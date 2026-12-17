"""Локальная имитация VirusTotal API v3 для лабораторной работы."""

import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


# SHA-256 пустого файла. Никаких вредоносных файлов не используется.
SAMPLE_HASH = hashlib.sha256(b"").hexdigest()
FILE_PATH = "/api/v3/files/"


class MockHandler(BaseHTTPRequestHandler):
    """Проверяет ключ API и возвращает учебный JSON-ответ."""

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # Без правильного ключа получить отчет нельзя.
        if self.headers.get("x-apikey") != self.server.api_key:
            self.send_json(401, {
                "error": {"code": "AuthenticationRequiredError",
                          "message": "Invalid or missing API key"}
            })
            return

        if self.path != FILE_PATH + SAMPLE_HASH:
            self.send_json(404, {
                "error": {"code": "NotFoundError",
                          "message": "File report not found"}
            })
            return

        # Вымышленные показатели в формате ответа VirusTotal API v3.
        self.send_json(200, {
            "data": {
                "type": "file",
                "id": SAMPLE_HASH,
                "attributes": {
                    "sha256": SAMPLE_HASH,
                    "size": 0,
                    "last_analysis_stats": {
                        "harmless": 60,
                        "malicious": 0,
                        "suspicious": 0,
                        "undetected": 10,
                        "timeout": 1,
                        "confirmed-timeout": 0,
                        "failure": 0,
                        "type-unsupported": 0
                    }
                }
            },
            "meta": {
                "mode": "mock",
                "description": "Synthetic response; not real scan data"
            }
        })

    def log_message(self, format, *args):
        # Не записываем содержимое HTTP-запросов в отдельный журнал.
        pass


def create_server(api_key):
    """Создает HTTP-сервер только на loopback со свободным портом."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    server.api_key = api_key
    return server
