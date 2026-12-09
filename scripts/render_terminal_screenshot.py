#!/usr/bin/env python3
"""Render real command output as a browser-captured terminal screenshot."""
from __future__ import annotations

import html
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit("usage: render_terminal_screenshot.py TITLE OUTPUT_TEXT OUTPUT_PNG")

    title, text_path, image_path = sys.argv[1:]
    terminal_output = Path(text_path).read_text(encoding="utf-8").strip()
    document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 42px; background: #f4f6fa; color: #e5e7eb;
         font-family: Inter, ui-sans-serif, system-ui, -apple-system, sans-serif; }}
  .frame {{ max-width: 1240px; margin: 0 auto; overflow: hidden; border-radius: 14px;
            border: 1px solid #303746; background: #111827;
            box-shadow: 0 28px 80px rgba(15,23,42,.22); }}
  .bar {{ height: 54px; display: flex; align-items: center; gap: 9px;
          padding: 0 19px; background: #1f2937; border-bottom: 1px solid #374151; }}
  .dot {{ width: 11px; height: 11px; border-radius: 50%; background: #64748b; }}
  .caption {{ margin-left: 10px; color: #cbd5e1; font-size: 14px; }}
  .content {{ padding: 28px 32px 34px; }}
  .prompt {{ color: #93c5fd; font: 600 15px ui-monospace, SFMono-Regular, Menlo, monospace;
             margin-bottom: 17px; }}
  pre {{ margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; color: #e5e7eb;
         font: 15px/1.72 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  .footer {{ margin-top: 24px; color: #9ca3af; font-size: 12px; }}
</style>
</head>
<body>
  <main class="frame">
    <header class="bar"><span class="dot"></span><span class="dot"></span><span class="dot"></span>
      <span class="caption">{html.escape(title)}</span></header>
    <section class="content">
      <div class="prompt">$ ./vpnctl help</div>
      <pre>{html.escape(terminal_output)}</pre>
      <div class="footer">Captured from the project CLI during the repository screenshot workflow.</div>
    </section>
  </main>
</body>
</html>"""

    output = Path(image_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 1000}, device_scale_factor=1)
        page.set_content(document, wait_until="load")
        page.screenshot(path=str(output), full_page=True)
        browser.close()


if __name__ == "__main__":
    main()
