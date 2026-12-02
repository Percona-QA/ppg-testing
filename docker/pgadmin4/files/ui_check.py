"""Open pgAdmin in headless Chromium the way a user does: the login page must
show its form, and after logging in the main window must show the Object
Explorer with the "Servers" group. Prints one JSON line with what it saw.

The API tests cannot see a page that the browser fails to render (a blank page
after a JavaScript error, as with the development-mode React bundle of the
first 9.17 build), so this runs in a Playwright container next to pgAdmin
(test_docker.py: test_ui_loads_in_a_browser).

Usage: python3 ui_check.py URL EMAIL PASSWORD
"""

import json
import sys

from playwright.sync_api import Error, sync_playwright

url, email, password = sys.argv[1:4]
seen = {
    "login_form": False,
    "object_explorer": False,
    "page_errors": [],  # uncaught JavaScript errors
    "console_errors": [],
    "failed_requests": [],
    "step": "open /login",
    "error": "",
    "text": "",
    "browser": "",
    "url": "",
    "html": "",  # on failure: the start of the page's HTML
    "console": [],  # on failure: the last console messages of any type
}
messages = []

with sync_playwright() as p:
    browser = p.chromium.launch()
    seen["browser"] = f"Chromium {browser.version}"
    page = browser.new_page(viewport={"width": 1400, "height": 900})
    page.on("pageerror", lambda e: seen["page_errors"].append(str(e)[:300]))
    page.on(
        "console",
        lambda m: m.type == "error" and seen["console_errors"].append(m.text[:300]),
    )
    page.on("console", lambda m: messages.append(f"{m.type}: {m.text[:200]}"))
    page.on(
        "requestfailed",
        # only pgAdmin's own files (not e.g. gravatar.com, off on test hosts)
        lambda r: r.url.startswith(url)
        and seen["failed_requests"].append(f"{r.url.split('?')[0]}: {r.failure}"),
    )
    try:
        page.goto(url + "/login", wait_until="networkidle", timeout=60_000)
        seen["step"] = "login form"
        page.wait_for_selector("input[name=email]", state="visible", timeout=30_000)
        seen["login_form"] = True
        page.fill("input[name=email]", email)
        page.fill("input[name=password]", password)
        page.keyboard.press("Enter")
        seen["step"] = "Object Explorer after login"
        page.get_by_text("Object Explorer").first.wait_for(timeout=60_000)
        page.get_by_text("Servers", exact=True).first.wait_for(timeout=30_000)
        seen["object_explorer"] = True
        seen["step"] = "done"
    except Error as err:
        seen["error"] = str(err).splitlines()[0][:300]
        seen["url"] = page.url
        seen["html"] = " ".join(page.content().split())[:1500]
        seen["console"] = messages[-15:]
    seen["text"] = " ".join(page.inner_text("body").split())[:300]
    browser.close()

print(json.dumps(seen))
