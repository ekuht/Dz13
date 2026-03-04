import argparse
import base64
import json
import os
import sys
import time
from typing import Any, Dict, Optional

import requests

VT_BASE = "https://www.virustotal.com/api/v3"


def die(msg: str, code: int = 1) -> None:
    print(f"[ERROR] {msg}", file=sys.stderr)
    raise SystemExit(code)


def get_api_key() -> str:
    key = os.getenv("VT_API_KEY", "").strip()
    if not key:
        die("Не найден VT_API_KEY. Задайте переменную окружения VT_API_KEY.")
    return key


def vt_headers(api_key: str) -> Dict[str, str]:
    return {
        "accept": "application/json",
        "x-apikey": api_key,
    }


def request_json(
    method: str,
    url: str,
    headers: Dict[str, str],
    *,
    params: Optional[Dict[str, Any]] = None,
    data: Optional[Dict[str, Any]] = None,
    timeout: int = 30,
) -> Dict[str, Any]:
    try:
        resp = requests.request(
            method=method,
            url=url,
            headers=headers,
            params=params,
            data=data,  # для POST /urls нужно application/x-www-form-urlencoded
            timeout=timeout,
        )
    except requests.RequestException as e:
        die(f"Сетевая ошибка: {e}")

    # Частая причина ошибок на public API — лимит 4 req/min.
    if resp.status_code == 429:
        die("VirusTotal вернул 429 (rate limit). Подождите ~20-30 сек и повторите запрос.")

    if not resp.ok:
        # Попытаемся красиво показать ошибку VT (обычно это JSON)
        try:
            err = resp.json()
            die(f"HTTP {resp.status_code}: {json.dumps(err, ensure_ascii=False, indent=2)}")
        except Exception:
            die(f"HTTP {resp.status_code}: {resp.text}")

    try:
        return resp.json()
    except ValueError:
        die("Ответ не JSON (неожиданно).")


def save_json(path: str, obj: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)


def print_summary(obj: Dict[str, Any]) -> None:
    """
    Не обязательно по ТЗ, но удобно для самопроверки.
    Полный JSON всё равно печатаем/сохраняем.
    """
    try:
        attrs = obj["data"]["attributes"]
        stats = attrs.get("last_analysis_stats")
        if isinstance(stats, dict):
            print("\n[SUMMARY] last_analysis_stats:", stats)
    except Exception:
        pass


def url_to_vt_id(raw_url: str) -> str:
    """
    VirusTotal разрешает URL ID как base64url без '=' padding. :contentReference[oaicite:2]{index=2}
    """
    return base64.urlsafe_b64encode(raw_url.encode("utf-8")).decode("utf-8").strip("=")


def cmd_file(api_key: str, file_hash: str) -> Dict[str, Any]:
    # GET /files/{id} :contentReference[oaicite:3]{index=3}
    return request_json("GET", f"{VT_BASE}/files/{file_hash}", vt_headers(api_key))


def cmd_domain(api_key: str, domain: str) -> Dict[str, Any]:
    return request_json("GET", f"{VT_BASE}/domains/{domain}", vt_headers(api_key))


def cmd_ip(api_key: str, ip: str) -> Dict[str, Any]:
    return request_json("GET", f"{VT_BASE}/ip_addresses/{ip}", vt_headers(api_key))


def cmd_url_info(api_key: str, raw_url: str) -> Dict[str, Any]:
    url_id = url_to_vt_id(raw_url)
    # GET /urls/{id}
    return request_json("GET", f"{VT_BASE}/urls/{url_id}", vt_headers(api_key))


def cmd_url_submit_and_poll(api_key: str, raw_url: str, poll_secs: int, max_tries: int) -> Dict[str, Any]:
    """
    1) POST /urls -> возвращает Analysis ID :contentReference[oaicite:4]{index=4}
    2) GET /analyses/{id} пока не completed
    3) Затем GET /urls/{id} (итоговый отчёт по URL)
    """
    headers = vt_headers(api_key).copy()
    headers["content-type"] = "application/x-www-form-urlencoded"

    submit = request_json("POST", f"{VT_BASE}/urls", headers, data={"url": raw_url})
    analysis_id = submit.get("data", {}).get("id")
    if not analysis_id:
        die("Не удалось получить analysis_id из ответа POST /urls.")

    # Поллинг анализа
    for i in range(1, max_tries + 1):
        analysis = request_json("GET", f"{VT_BASE}/analyses/{analysis_id}", vt_headers(api_key))
        status = analysis.get("data", {}).get("attributes", {}).get("status")
        print(f"[POLL] try {i}/{max_tries}: status={status}")
        if status == "completed":
            break
        time.sleep(poll_secs)

    # Итоговый объект URL (уже с last_analysis_stats)
    return cmd_url_info(api_key, raw_url)


def main() -> None:
    parser = argparse.ArgumentParser(description="VirusTotal API v3 lab client (JSON output)")
    parser.add_argument("--out", default="vt_response.json", help="Файл для сохранения JSON (default: vt_response.json)")
    sub = parser.add_subparsers(dest="mode", required=True)

    p_file = sub.add_parser("file", help="Отчёт по файлу по хэшу (md5/sha1/sha256)")
    p_file.add_argument("--hash", required=True, help="Хэш файла (md5/sha1/sha256)")

    p_url = sub.add_parser("url", help="Отчёт по URL (опционально отправить на анализ)")
    p_url.add_argument("--url", required=True, help="URL, например https://example.com")
    p_url.add_argument("--submit", action="store_true", help="Сначала отправить URL на анализ (POST /urls), затем получить отчёт")
    p_url.add_argument("--poll-secs", type=int, default=20, help="Пауза между запросами при ожидании анализа (default: 20)")
    p_url.add_argument("--max-tries", type=int, default=6, help="Сколько раз проверять статус анализа (default: 6)")

    p_domain = sub.add_parser("domain", help="Отчёт по домену")
    p_domain.add_argument("--domain", required=True, help="Домен, например example.com")

    p_ip = sub.add_parser("ip", help="Отчёт по IP")
    p_ip.add_argument("--ip", required=True, help="IP, например 8.8.8.8")

    args = parser.parse_args()
    api_key = get_api_key()

    if args.mode == "file":
        result = cmd_file(api_key, args.hash)
    elif args.mode == "url":
        if args.submit:
            result = cmd_url_submit_and_poll(api_key, args.url, args.poll_secs, args.max_tries)
        else:
            result = cmd_url_info(api_key, args.url)
    elif args.mode == "domain":
        result = cmd_domain(api_key, args.domain)
    elif args.mode == "ip":
        result = cmd_ip(api_key, args.ip)
    else:
        die("Неизвестный режим.")

    print_summary(result)
    print("\n[JSON]")
    print(json.dumps(result, ensure_ascii=False, indent=2))

    save_json(args.out, result)
    print(f"\n[OK] JSON сохранён в: {args.out}")


if __name__ == "__main__":
    main()
