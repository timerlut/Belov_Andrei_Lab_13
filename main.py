"""Лабораторная работа 13: получение отчета через VirusTotal API."""

import argparse
import json
import os
import re
import secrets
from pathlib import Path
from threading import Thread

import requests

from mock_server import FILE_PATH, SAMPLE_HASH, create_server


BASE_DIR = Path(__file__).resolve().parent
VT_URL = "https://www.virustotal.com/api/v3/files/"

# Запуск в учебном режиме (ключ и интернет не нужны):
#   python -m pip install -r requirements.txt
#   python main.py
#
# Для реального VirusTotal API в PowerShell нужно задать свой ключ:
#   $env:VT_API_KEY = "ВАШ_КЛЮЧ"
#   python main.py --live --sha256 ПУБЛИЧНЫЙ_SHA256
#
# Переменная VT_API_KEY читается из окружения и не сохраняется в файлы.


def get_file_report(base_url, sha256, api_key):
    """Выполняет GET-запрос с авторизацией и читает JSON."""
    response = requests.get(
        base_url + sha256,
        headers={"x-apikey": api_key, "Accept": "application/json"},
        timeout=10,
        allow_redirects=False
    )
    print(f"HTTP-статус ответа: {response.status_code}")
    response.raise_for_status()
    if response.status_code != 200:
        raise ValueError("Ожидался HTTP 200.")
    payload = response.json()
    if not isinstance(payload, dict) or "data" not in payload:
        raise ValueError("Неожиданный формат JSON.")
    return payload


def run_mock(sha256):
    """Запускает локальный сервер, делает запрос и завершает сервер."""
    # Одноразовый ключ используется только внутри учебного запуска.
    api_key = secrets.token_urlsafe(24)
    with create_server(api_key) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}" + FILE_PATH
            return get_file_report(url, sha256, api_key)
        finally:
            server.shutdown()
            thread.join()


def save_result(payload, path):
    """Печатает исходный JSON и сохраняет его без изменения данных."""
    formatted = json.dumps(payload, ensure_ascii=False, indent=2)
    print(formatted)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(formatted + "\n", encoding="utf-8")
    print(f"JSON сохранен: {path.name}")


def main():
    parser = argparse.ArgumentParser(
        description="Получение отчета VirusTotal по SHA-256"
    )
    parser.add_argument("--live", action="store_true",
                        help="Обратиться к реальному VirusTotal API")
    parser.add_argument("--sha256", default=SAMPLE_HASH,
                        help="SHA-256 файла (64 шестнадцатеричных символа)")
    args = parser.parse_args()
    sha256 = args.sha256.lower()

    if not re.fullmatch(r"[a-f0-9]{64}", sha256):
        parser.error("Нужен корректный SHA-256 из 64 символов.")

    try:
        if args.live:
            api_key = os.getenv("VT_API_KEY")
            if not api_key or not api_key.strip():
                print("Ошибка: задайте переменную VT_API_KEY.")
                return 1
            print("Режим: реальный VirusTotal API")
            payload = get_file_report(VT_URL, sha256, api_key.strip())
            path = BASE_DIR / "private" / "live_response.json"
        else:
            print("Режим: локальный mock-сервер (учебные данные)")
            payload = run_mock(sha256)
            path = BASE_DIR / "response.json"
        save_result(payload, path)
    except requests.Timeout:
        print("Ошибка: превышено время ожидания ответа.")
        return 1
    except requests.HTTPError as error:
        # Не выводим ключ, заголовки запроса или тело запроса.
        code = error.response.status_code
        print(f"Ошибка HTTP {code}. Проверьте ключ, хеш или лимит API.")
        return 1
    except requests.RequestException:
        print("Ошибка соединения или получения JSON.")
        return 1
    except (ValueError, OSError):
        print("Ошибка формата ответа, запуска сервера или записи файла.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
