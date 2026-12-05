"""Real-browser workflow tests: a live uvicorn server and headless Chromium (Playwright).

Skipped automatically when Playwright or its project-local Chromium (.venv/playwright-browsers) is absent.
"""

import hashlib
import os
import socket
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BROWSERS = ROOT / ".venv" / "playwright-browsers"
os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(BROWSERS))
sync_api = pytest.importorskip("playwright.sync_api")
if not BROWSERS.is_dir():
    pytest.skip("Project-local Chromium not installed (.venv/playwright-browsers)", allow_module_level=True)

import uvicorn  # noqa: E402

from dfirworkbench.api import create_app  # noqa: E402
from dfirworkbench.config import Settings  # noqa: E402
from dfirworkbench.services.auth import LOCKOUT  # noqa: E402

from . import synth  # noqa: E402

PW = "correct-horse-battery-staple"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    LOCKOUT._fails.clear()
    data = tmp_path_factory.mktemp("web")
    app = create_app(Settings(data_dir=(data / "d").resolve()))
    wb = app.state.wb
    wb.create_user("lead1", PW, "lead", "Lena Lead")
    wb.create_user("view1", PW, "viewer", "Victor Viewer")
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    files = data / "files"
    files.mkdir()
    (files / "auth.log").write_text(synth.AUTH_LOG, encoding="utf-8", newline="\n")
    (files / "security.xml").write_text(synth.windows_events_xml(), encoding="utf-8")
    (files / "xss.log").write_text(
        "Nov 27 10:00:01 h sshd[1]: Failed password for <script>window.__xss=2</script> from 203.0.113.9 port 1 ssh2\n",
        encoding="utf-8")
    yield {"url": f"http://127.0.0.1:{port}", "wb": wb, "files": files}
    srv.should_exit = True
    t.join(timeout=10)
    wb.close()


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


def new_page(browser, errors):
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    return page


def login(page, url, user):
    page.goto(url)
    assert page.locator("#topbar").is_hidden()  # no navigation before authentication
    page.fill("input[name=username]", user)
    page.fill("input[name=password]", PW)
    page.click("#login-btn")
    page.wait_for_selector("h1:has-text('Dashboard')")


def toast_text(page, contains):
    page.wait_for_selector(f".toast:has-text('{contains}')", timeout=30000)


def test_full_investigation_in_the_browser(server, browser):
    errors: list[str] = []
    page = new_page(browser, errors)
    url = server["url"]

    page.goto(url)
    page.fill("input[name=username]", "lead1")
    page.fill("input[name=password]", "wrong-password-xyz")
    page.click("#login-btn")
    page.wait_for_selector(".error-box:has-text('Invalid username or password')")
    login(page, url, "lead1")

    # a deep link opened while signed out lands on that page after sign-in
    other = browser.new_page()
    other.goto(f"{url}/#/tools")
    other.fill("input[name=username]", "lead1")
    other.fill("input[name=password]", PW)
    other.click("#login-btn")
    other.wait_for_selector("h1:has-text('Tools & rules')")
    other.close()
    assert page.locator(".kpi:has-text('Investigations') .value").inner_text() == "0"

    # create investigation
    page.click("nav >> text=Investigations")
    page.fill("input[name=title]", "Browser case: web01 compromise")
    page.click("text=Create investigation")
    page.wait_for_selector("h1:has-text('Browser case: web01 compromise')")
    inv_id = page.url.split("#/inv/")[1].split("/")[0]

    # acquire evidence through the upload form
    page.click(".tabs >> text=Evidence & Custody")
    for name, etype in (("auth.log", "log"), ("security.xml", "evtx")):
        page.set_input_files("input[type=file]", str(server["files"] / name))
        page.select_option("form select", etype)
        page.click("text=Upload & hash")
        toast_text(page, f"Acquired {name}")
    expected = hashlib.sha256((server["files"] / "auth.log").read_bytes()).hexdigest()
    page.click(f"td:has-text('auth.log')")
    page.wait_for_selector(f"dd:has-text('{expected}')")
    page.click("text=Verify integrity")
    toast_text(page, "Integrity: match")
    page.wait_for_selector("code:has-text('verified')")

    # run analyses
    page.click(".tabs >> text=Forensic Analysis")
    page.select_option("form select >> nth=0", label="auth.log (log)")
    page.select_option("form select >> nth=1", "linux.auth")
    page.fill("input[data-opt=source_tz]", "UTC")
    page.fill("input[data-opt=year]", "2026")
    page.click("text=Run analysis")
    toast_text(page, "linux.auth: completed")
    page.select_option("form select >> nth=0", label="security.xml (evtx)")
    page.select_option("form select >> nth=1", "windows.events_xml")
    page.click("text=Run analysis")
    toast_text(page, "windows.events_xml:")

    # findings with evidence references
    page.click(".tabs >> text=Findings")
    page.wait_for_selector(".finding")
    page.select_option("select >> nth=0", "critical")
    page.wait_for_selector(".finding:has-text('Shadow copy or backup destruction')")
    page.click(".finding >> text=Supporting records")
    page.wait_for_selector(".finding .refs:has-text('security.xml:Security:EventRecordID=')")

    # IOC extraction
    page.click(".tabs >> text=IOC Intelligence")
    page.click("text=Extract IOCs from records")
    toast_text(page, "indicators")
    page.wait_for_selector("code:has-text('203.0.113.50')")

    # timeline explorer with provenance
    page.click(".tabs >> text=Timeline Explorer")
    page.wait_for_selector("td:has-text('vssadmin')")
    page.click("td:has-text('vssadmin')")
    page.wait_for_selector("dd:has-text('security.xml:Security:EventRecordID=')")
    page.click("text=Show context")
    page.wait_for_selector("text=events within")

    # ATT&CK: rebuild and analyst confirmation
    page.click(".tabs >> text=MITRE ATT&CK")
    page.click("text=Rebuild mapping from findings")
    toast_text(page, "Mapping rebuilt")
    page.click(".tech:has-text('T1490')")
    page.fill("textarea", "4688: vssadmin delete shadows /all on WS01")
    page.click("text=Save decision")
    toast_text(page, "Decision recorded")
    page.wait_for_selector(".tech.confirmed:has-text('T1490')")

    # report
    page.click(".tabs >> text=Reports")
    page.fill("textarea >> nth=2", "web01 was accessed via SSH password guessing.")
    page.click("text=Generate report")
    toast_text(page, "Report generated")
    page.wait_for_selector("code:has-text('report_')")

    # dashboard reflects backend reality
    page.click("nav >> text=Dashboard")
    page.wait_for_selector(".kpi:has-text('Findings')")
    api_total = server["wb"].dashboard()["findings"]["total"]
    assert page.locator(".kpi:has-text('Findings') .value").inner_text() == str(api_total) and api_total > 0
    assert page.locator(".kpi:has-text('Investigations') .value").inner_text() == "1"
    page.screenshot(path=str(server["files"].parent / "dashboard.png"), full_page=True)

    actions = [a["action"] for a in server["wb"].audit_entries(inv_id)]
    assert {"EVIDENCE_ACQUIRED", "ANALYSIS_RUN", "IOC_EXTRACTION", "ATTACK_MAPPING_REVIEWED", "REPORT_GENERATED"} <= set(actions)
    assert all(a["actor"] == "lead1" for a in server["wb"].audit_entries(inv_id) if a["action"] == "EVIDENCE_ACQUIRED")
    # the only acceptable console error is the browser's log of the deliberate wrong-password 401 above
    assert [e for e in errors if "status of 401" not in e] == [], errors
    assert len(errors) <= 1


def test_evidence_content_cannot_inject_markup(server, browser):
    errors: list[str] = []
    page = new_page(browser, errors)
    login(page, server["url"], "lead1")
    wb = server["wb"]
    inv = wb.create_investigation("XSS check", "lead1")
    ev = wb.add_evidence(inv["id"], server["files"] / "xss.log", "lead1", "log",
                         source_description="<img src=x onerror=window.__xss=1>",
                         description='"><svg onload=window.__xss=3>')
    wb.run_analysis(ev["id"], "linux.auth", "lead1", {"source_tz": "UTC", "year": 2026})
    page.goto(f"{server['url']}/#/inv/{inv['id']}/timeline")
    page.get_by_text("user=<script>window.__xss=2</script>", exact=False).first.wait_for()  # shown as text, not run
    assert page.locator("#app script").count() == 0
    page.goto(f"{server['url']}/#/inv/{inv['id']}/evidence")
    page.click("td:has-text('xss.log')")
    page.wait_for_selector("dd:has-text('onerror=window.__xss=1')")
    page.wait_for_selector("dd:has-text('svg onload')")
    assert page.locator("svg[onload]").count() == 0
    assert page.evaluate("window.__xss") is None
    assert page.locator("img").count() == 0
    assert not errors, errors


def test_viewer_sees_read_only_interface(server, browser):
    errors: list[str] = []
    page = new_page(browser, errors)
    login(page, server["url"], "view1")
    page.wait_for_selector("nav >> text=Users", state="hidden")
    page.click("nav >> text=Investigations")
    page.wait_for_selector("text=Only leads can create investigations.")
    page.click("td >> nth=0")
    page.click(".tabs >> text=Evidence & Custody")
    page.wait_for_selector("text=Viewers cannot acquire evidence.")
    assert page.locator("text=Upload & hash").count() == 0
    # even a hand-crafted API call is refused by the server
    status = page.evaluate("""async () => {
        const s = JSON.parse(sessionStorage.getItem('dfirwb.session'));
        const r = await fetch('/api/investigations', {method: 'POST', headers: {'Authorization': 'Bearer ' + s.token,
              'Content-Type': 'application/json'}, body: JSON.stringify({title: 'nope'})});
        return r.status; }""")
    assert status == 403
    page.click("#logout")
    page.wait_for_selector("#login-btn")
    assert page.evaluate("sessionStorage.getItem('dfirwb.session')") is None
    assert not [e for e in errors if "403" not in e], errors
