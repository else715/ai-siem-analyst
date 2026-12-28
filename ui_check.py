"""Browser checks for the locally running analyst view and the lab dashboard."""
from playwright.sync_api import sync_playwright
from pathlib import Path
from kibana import BOARD, KBN


with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome", headless=True)
    page = browser.new_page(viewport={"width": 1440, "height": 940})
    failures = []
    page.on("pageerror", lambda err: failures.append(str(err)))
    page.goto("http://localhost:8000")
    page.locator("#demo").click()
    page.locator("#notice").get_by_text("duplicate IDs skipped", exact=False).wait_for()
    page.locator("#rows tr").first.wait_for()
    page.locator("#search").fill("192.0.2.10")
    page.wait_for_function("document.querySelectorAll('#rows tr').length === 1")
    page.locator("#rows tr").first.click()
    assert page.locator("#detail progress").count() == 3
    page.locator("#search").clear()
    page.wait_for_function("document.querySelectorAll('#rows tr').length >= 3")
    page.screenshot(path="screens/monitor.png", full_page=True)
    page.locator("#evaluation").click()
    page.locator("#test").select_option("unseen")
    page.locator("#metrics tbody tr").first.wait_for()
    assert page.locator("#metrics tbody tr").count() == 4
    assert page.locator("#family tbody tr").count() == 9
    page.screenshot(path="screens/evaluation.png", full_page=True)
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= 390")
    page.locator("#monitor").click()
    page.screenshot(path="screens/mobile.png", full_page=True)
    assert not failures, failures
    print("Monitor, search, scoring evidence, evaluation and mobile width passed")
    k = browser.new_page(viewport={"width": 1600, "height": 1100})
    k.goto(KBN + "/app/dashboards#/view/" + BOARD, timeout=90000)
    try:
        k.get_by_text("Risk distribution", exact=False).first.wait_for(timeout=75000)
        # Locator waits respect Kibana's CSP. Vega supports canvas and SVG renderers.
        k.get_by_text("192.0.2.10", exact=False).first.wait_for(timeout=60000)
        marks = k.locator("canvas.marks, svg.marks")
        marks.nth(2).wait_for(state="visible", timeout=45000)
        print("Kibana has three charts and a searchable event")
        assert marks.count() >= 3, "Vega panels did not render"
        assert "192.0.2.10" in k.locator("body").inner_text()
    finally:
        print("Kibana canvas / SVG counts", k.locator("canvas").count(), k.locator("svg.marks").count())
        print("Dashboard status", k.locator("body").inner_text()[:2400])
        k.screenshot(path="screens/kibana.png", full_page=True)
    browser.close()
