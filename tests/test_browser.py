"""Optional browser smoke test. Set RDD_BROWSER=chrome with Playwright installed."""
import os
import threading

import pytest
from werkzeug.serving import make_server

from rdd.config import load_config
from rdd.db import connect
from rdd.demo import seed
from rdd.web import create_app


def test_demo(tmp_path):
    cfg = load_config(tmp_path / "config.yaml")
    db = connect(cfg.database)
    seed(db, cfg)
    assert db.execute("SELECT count(*) FROM events WHERE source='demo'").fetchone()[0] == 60
    with pytest.raises(ValueError):
        seed(db, cfg)
    db.close()


@pytest.mark.skipif(not os.getenv("RDD_BROWSER"), reason="optional browser check")
def test_browser(tmp_path):
    from playwright.sync_api import sync_playwright

    cfg = load_config(tmp_path / "config.yaml")
    db = connect(cfg.database)
    seed(db, cfg)
    db.close()
    token = "temporary-browser-test"
    server = make_server("127.0.0.1", 0, create_app(cfg, token))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel=os.environ["RDD_BROWSER"])
            page = browser.new_page(timezone_id="America/New_York", http_credentials={"username": "operator", "password": token})
            page.set_default_timeout(6000)
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.goto(f"http://127.0.0.1:{server.server_port}")
            page.locator("summary", has_text="Why high").first.click()
            page.locator("details[open] p", has_text="Mitigation").first.wait_for()
            page.evaluate("refresh()")
            assert page.locator("details[open]").count() == 1
            page.locator("summary", has_text="Why medium").first.click()
            page.locator("details[open] p", has_text="Private address").first.wait_for()
            assert page.evaluate("stamp('2026-12-17 16:00:00') === stamp('2026-12-17T16:00:00+00:00')")
            assert page.evaluate("stamp('2026-12-17 16:00:00')").endswith("11:00:00")
            page.get_by_text("IP context & review").first.click()
            page.get_by_label("Review reason").fill("Waiting for lease records")
            page.get_by_text("Save finding").click()
            page.locator("#review").wait_for(state="hidden")
            page.get_by_text("Acknowledge", exact=True).first.click()
            page.locator("td", has_text="acknowledged").first.wait_for()
            page.select_option("#queue", "acknowledged")
            page.locator("#scope", has_text="acknowledged").wait_for()
            assert page.locator("tbody tr").count() == 1
            page.get_by_text("Inventory", exact=True).click()
            page.locator("#add").wait_for()
            assert page.locator("form").is_hidden()
            for query in ["Lab printer", "192.168.56.11", "02-00-00-00-00-01", "trusted"]:
                page.fill("#search", query)
                assert page.locator("tbody tr").count() == 1
                assert "Lab printer" in page.locator("tbody").inner_text()
            page.fill("#search", "unknown")
            assert page.locator("tbody tr").count() == 3
            page.fill("#search", "")
            page.get_by_text("Enroll", exact=True).first.click()
            page.fill("[name=name]", "Second printer")
            page.get_by_text("Save trusted device").click()
            page.get_by_text("Second printer", exact=True).first.wait_for()
            page.get_by_text("Investigate", exact=True).first.click()
            page.fill("#casePanel [name=label]", "Guest notebook")
            page.fill("#casePanel [name=category]", "Computer")
            page.get_by_text("Save label",exact=True).click()
            page.locator("#deviceTitle",has_text="Guest notebook").wait_for()
            page.locator("#caseTabs").get_by_text("Timeline").click()
            page.locator("#casePanel .entry").first.wait_for()
            page.locator("#caseTabs").get_by_text("Cases").click()
            page.fill("#casePanel [name=title]", "Check inventory")
            page.get_by_text("Open case",exact=True).click()
            page.get_by_label("Analyst note").fill("Matched receipt")
            page.get_by_text("Save note",exact=True).click()
            page.locator(".note",has_text="Matched receipt").wait_for()
            with page.expect_download() as download:
                page.locator("#bundle").click()
            assert download.value.suggested_filename.endswith(".zip")
            page.get_by_text("Record a handoff").first.click()
            page.get_by_label("Recipient").fill("Lab reviewer")
            page.get_by_label("Purpose and transfer method").fill("Test review")
            page.get_by_text("Record transfer").first.click()
            page.locator(".note",has_text="Lab reviewer").wait_for()
            page.locator("#dismiss").click()
            page.locator("nav").get_by_text("Cases").click()
            page.locator("tbody",has_text="Check inventory").wait_for()
            page.locator("nav").get_by_text("History").click()
            page.locator("#next").click()
            page.get_by_text("page 2", exact=False).wait_for()
            page.set_viewport_size({"width":390, "height":800})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert not errors
            browser.close()
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
