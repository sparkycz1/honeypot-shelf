"""Pictures of Honeypot Shelf's web skins for the skins page.

    python -m e2e.skin_previews

Run it after changing a page in `app/opencanary_skins`;
`tests/test_opencanary_skins.py` fails until then. `CHROMIUM_PATH` picks
the browser, as in `e2e.screenshots`.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from playwright.sync_api import sync_playwright

from app.ssh.opencanary_skins import WEB_PAGES, preview

TARGET = Path(__file__).resolve().parent.parent / "app" / "web" / "static" / "img" / "skins"


def main() -> None:
    TARGET.mkdir(parents=True, exist_ok=True)
    pages = {}
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
        # Shown at about 400 pixels wide: half of what a page is laid out in.
        page = browser.new_page(
            viewport={"width": 960, "height": 600}, device_scale_factor=0.75
        )
        for skin in WEB_PAGES:
            if not skin.has_files:
                continue
            html, _policy = preview(skin)
            page.set_content(html)
            page.screenshot(path=str(TARGET / f"{skin.key}.png"))
            pages[skin.key] = hashlib.sha256(html.encode()).hexdigest()
        browser.close()
    (TARGET / "pages.json").write_text(json.dumps(pages, indent=2) + "\n", encoding="ascii")


if __name__ == "__main__":
    main()
