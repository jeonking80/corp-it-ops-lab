"""Build print-ready A4 PDF deliverables from HTML sources using Chromium headless."""

from __future__ import annotations

import pathlib
import re
import sys
import zlib

from playwright.sync_api import sync_playwright

DELIVERABLES_DIR = pathlib.Path(__file__).resolve().parent
DEMO_PLAYER_URL = "https://jeonking80.github.io/corp-it-ops-lab/"
TARGETS = [
    {
        "html": DELIVERABLES_DIR / "summary_2page.html",
        "pdf": DELIVERABLES_DIR / "corp-it-ops-lab-summary-2page.pdf",
        "min_pages": 2,
        "max_pages": 2,
    },
    {
        "html": DELIVERABLES_DIR / "technical_guide.html",
        "pdf": DELIVERABLES_DIR / "corp-it-ops-lab-technical-guide.pdf",
        "min_pages": 6,
        "max_pages": 8,
    },
]


def count_pdf_pages(pdf_path: pathlib.Path) -> int:
    data = pdf_path.read_bytes()
    return len(re.findall(rb"/Type\s*/Page\b", data))


def verify_pdf_uri(pdf_path: pathlib.Path, target_url: str) -> bool:
    raw = pdf_path.read_bytes()
    needle = target_url.encode("utf-8")
    if needle in raw:
        return True
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, flags=re.DOTALL):
        try:
            if needle in zlib.decompress(m.group(1)):
                return True
        except zlib.error:
            pass
    return False


def build_all() -> int:
    chrome_bin = pathlib.Path("/usr/bin/google-chrome")
    launch_kwargs: dict[str, object] = {"headless": True}
    if chrome_bin.exists():
        launch_kwargs["executable_path"] = str(chrome_bin)
        launch_kwargs["args"] = ["--no-sandbox"]

    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)
        try:
            for item in TARGETS:
                html_path = item["html"]
                pdf_path = item["pdf"]
                if not html_path.is_file():
                    raise FileNotFoundError(f"Missing HTML input: {html_path}")

                page = browser.new_page()
                console_errors: list[str] = []
                page.on(
                    "console",
                    lambda m: console_errors.append(m.text) if m.type == "error" else None,
                )
                page.goto(html_path.as_uri(), wait_until="networkidle")
                page.wait_for_timeout(400)

                images = page.evaluate(
                    """() => Array.from(document.querySelectorAll('img')).map(i => ({
                        src: i.getAttribute('src'),
                        complete: i.complete,
                        width: i.naturalWidth,
                        height: i.naturalHeight
                    }))"""
                )
                broken = [img for img in images if (not img["complete"]) or img["width"] == 0]
                if broken:
                    raise RuntimeError(f"Broken images in {html_path.name}: {broken}")
                if console_errors:
                    raise RuntimeError(f"Console errors in {html_path.name}: {console_errors}")

                page.pdf(
                    path=str(pdf_path),
                    format="A4",
                    print_background=True,
                    prefer_css_page_size=True,
                )
                page.close()

                pages = count_pdf_pages(pdf_path)
                uri_ok = verify_pdf_uri(pdf_path, DEMO_PLAYER_URL)
                size_kb = pdf_path.stat().st_size / 1024.0
                print(
                    f"[OK] {pdf_path.name}: pages={pages} imgs={len(images)} "
                    f"broken=0 uri_ok={uri_ok} size={size_kb:.1f}KB"
                )
                if pages < item["min_pages"] or pages > item["max_pages"]:
                    raise RuntimeError(
                        f"Page count out of bounds for {pdf_path.name}: "
                        f"got {pages}, expected [{item['min_pages']}..{item['max_pages']}]"
                    )
                if not uri_ok:
                    raise RuntimeError(
                        f"Missing clickable URI link {DEMO_PLAYER_URL} in {pdf_path.name}"
                    )
        finally:
            browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(build_all())
