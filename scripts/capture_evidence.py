"""Run actual browser checks and optionally capture the local investigation workflow."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from playwright.sync_api import sync_playwright
from endpointlab.server import create_server
from endpointlab.store import ROOT, build, connect


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--browser", choices=["msedge", "chromium"], default="msedge")
    parser.add_argument("--no-record", action="store_true")
    args = parser.parse_args()
    runtime = ROOT / "runtime"
    runtime.mkdir(exist_ok=True)
    baseline = runtime / "evidence.sqlite"
    if not baseline.exists():
        build(baseline)
    shots = runtime / "screenshots"
    recordings = runtime / "recordings"
    shots.mkdir(parents=True, exist_ok=True)
    recordings.mkdir(parents=True, exist_ok=True)
    checks, errors = [], []
    with tempfile.TemporaryDirectory(prefix="browser-", dir=runtime) as temporary:
        temporary = Path(temporary)
        assert temporary.resolve().is_relative_to(runtime.resolve())
        database = temporary / "evidence.sqlite"
        shutil.copyfile(baseline, database)
        # Case annotations belong to the demonstration session, never the source corpus.
        with connect(database) as connection:
            connection.execute("DELETE FROM review_history")
            connection.execute("DELETE FROM reviews")
        server = create_server(database, 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            with sync_playwright() as playwright:
                options = {"headless": True}
                if args.browser == "msedge":
                    options["channel"] = "msedge"
                browser = playwright.chromium.launch(**options)
                context_options = {"viewport": {"width": 1440, "height": 1000}, "accept_downloads": True}
                if not args.no_record:
                    context_options.update(record_video_dir=str(temporary / "videos"), record_video_size={"width": 1440, "height": 1000})
                context = browser.new_context(**context_options)
                page = context.new_page()
                page.on("pageerror", lambda error: errors.append(str(error)))

                def check(label, condition):
                    assert condition, label
                    checks.append(label)

                def capture(name, full_page=False):
                    if not args.no_record:
                        if page.locator("#toast").is_visible():
                            page.locator("#toast").wait_for(state="hidden")
                        page.wait_for_timeout(700)
                        page.screenshot(path=str(shots / name), full_page=full_page)

                page.goto(base)
                page.get_by_role("heading", level=1, name="One computer told another to make an account, and it did", exact=True).wait_for()
                check("Default case has both correlated endpoints and exact contributing records", page.locator(".event").count() == 2 and "workstation6.theshire.local" in page.locator(".timeline").inner_text())
                check("Nine corpus alerts appear in the queue", page.locator(".case-row").count() == 9)
                capture("investigation.png")
                page.get_by_role("button", name="See the original").first.click()
                check("Raw source is linked to original record fields", '"EventID": 1' in page.locator("#raw-content").inner_text())
                capture("source-event.png")
                page.keyboard.press("Escape")
                check("Escape closes source dialog", not page.locator("#raw-dialog").is_visible())

                page.get_by_label("Which cases to show").select_option("correlated")
                check("Correlation filter returns three investigations", page.locator(".case-row").count() == 3)
                alerts = page.request.get(base + "/api/alerts").json()
                remote = next(alert for alert in alerts if alert["scenario"] == "remote-task" and alert["rule_id"] == "EP-201")
                page.locator(f'[data-case="{remote["id"]}"]').click()
                page.get_by_role("heading", level=1, name="A task was sent to another computer, and it showed up there", exact=True).wait_for()
                check("Remote task correlation preserves request and target registration", "4698" in page.locator(".timeline").inner_text())
                capture("task-correlation.png")

                wmi = next(alert for alert in alerts if alert["rule_id"] == "EP-202")
                page.locator(f'[data-case="{wmi["id"]}"]').click()
                page.get_by_role("heading", level=1, name="One computer told another to make an account, and it did", exact=True).wait_for()
                page.get_by_role("tab", name="Your notes").click()
                page.get_by_label("Where it stands").select_option("investigating")
                page.get_by_label("Your call", exact=True).select_option("suspicious")
                notes = "Recorded lab exercise: WMI on WORKSTATION5 names the new account; Windows Security event 4720 confirms creation on WORKSTATION6. Verify authorization and owner before any containment. Capture-clock order is supporting evidence, not proof of causality."
                page.get_by_label("Notes", exact=True).fill(notes)
                page.get_by_role("button", name="Save notes").click()
                page.get_by_text("Version 1", exact=True).wait_for()
                page.reload()
                page.get_by_role("heading", level=1, name="One computer told another to make an account, and it did", exact=True).wait_for()
                page.get_by_role("tab", name="Your notes").click()
                check("Assessment survives a full page reload", page.get_by_label("Notes", exact=True).input_value() == notes)
                capture("case-journal.png")

                # A separate page edits the same revision; losing edits must not be overwritten.
                other = context.new_page()
                other.goto(base)
                other.get_by_role("heading", level=1, name="One computer told another to make an account, and it did", exact=True).wait_for()
                other.get_by_role("tab", name="Your notes").click()
                page.get_by_label("Where it stands").select_option("escalated")
                page.get_by_label("Notes", exact=True).fill(notes + " Handoff: review both endpoint records and retain the source archives.")
                page.get_by_role("button", name="Save notes").click()
                page.get_by_text("Version 2", exact=True).wait_for()
                other.get_by_label("Notes", exact=True).fill("Stale-tab draft must remain visible without overwriting a colleague's newer review.")
                other.get_by_role("button", name="Save notes").click()
                other.get_by_text("case changed in another tab; reload before saving", exact=True).wait_for()
                check("Stale tab receives conflict and preserves its unsaved draft", "Stale-tab draft" in other.get_by_label("Notes", exact=True).input_value())
                other.close()
                page.evaluate("""() => {
                    const original = URL.createObjectURL.bind(URL);
                    URL.createObjectURL = blob => {
                        window.exportedBlobText = blob.text();
                        return original(blob);
                    };
                }""")
                with page.expect_download() as downloaded:
                    page.get_by_role("button", name="Download").click()
                exported = json.loads(page.evaluate("window.exportedBlobText"))
                check("Export Blob and download event contain exact evidence and two journal revisions", len(exported["history"]) == 2 and exported["alert"]["id"] == wmi["id"] and downloaded.value.suggested_filename == f'case-{wmi["id"]}.json')
                if not args.no_record:
                    (ROOT / "reports/example-case-export.json").write_text(json.dumps(exported, indent=2) + "\n", encoding="utf-8")

                page.get_by_role("button", name="Search", exact=True).click()
                page.get_by_label("Find these words").fill("backdoor")
                page.locator(".search-form button").click()
                page.locator(".search-table tbody tr").first.wait_for()
                check("Literal search finds original account activity", "backdoor" in page.locator(".search-table").inner_text().lower())
                capture("event-search.png")
                page.get_by_role("button", name="What sets off an alarm", exact=True).click()
                page.get_by_role("heading", level=1, name="What sets off an alarm", exact=True).wait_for()
                check("Unexercised encoded-command rule is identified honestly", page.get_by_text("Never went off here", exact=True).count() == 1)
                capture("rule-coverage.png", full_page=True)
                page.get_by_role("button", name="About the records", exact=True).click()
                page.get_by_role("heading", level=1, name="About the records", exact=True).wait_for()
                check("Quality page exposes actual duplicates and unresolved time", "26,889" in page.locator(".quality-summary").inner_text() and "23" in page.locator(".quality-summary").inner_text())
                capture("source-quality.png", full_page=True)
                video = page.video
                context.close()
                if not args.no_record:
                    source_video = video.path()
                    import subprocess
                    subprocess.run(["ffmpeg", "-y", "-i", source_video, "-an", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "25", "-movflags", "+faststart", str(recordings / "walkthrough.mp4")], check=True, capture_output=True)

                board = browser.new_page()
                board.on("pageerror", lambda error: errors.append(str(error)))
                board.goto(base + "/clues/")
                board.get_by_text("12,278 left", exact=True).wait_for()
                for word, proof in [("called backdoor", "made a new account"), ("net.exe backdoor", "WmiPrvSE.exe started"), ("node backdoor", "powershell.exe started WMIC.exe"), ("deleted backdoor", "deleted the account")]:
                    board.get_by_label("Search for a word").fill(word)
                    board.locator("#list li").filter(has_text=proof).first.get_by_role("button", name="Pin it").click()
                check("The mystery page can be solved by searching, and tells the ending", board.get_by_role("heading", name="The backdoor lasted 3 milliseconds").is_visible() and board.locator(".pin.done").count() == 4)
                board.close()

                mobile = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, device_scale_factor=1)
                mobile_page = mobile.new_page()
                mobile_page.on("pageerror", lambda error: errors.append(str(error)))
                mobile_page.goto(base)
                mobile_page.get_by_role("heading", level=1, name="One computer told another to make an account, and it did", exact=True).wait_for()
                check("390px investigation layout has no page-level horizontal overflow", mobile_page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"))
                if not args.no_record:
                    mobile_page.screenshot(path=str(shots / "mobile-investigation.png"), full_page=True)
                mobile.close()

                # Browser-only hostile-string fixture. It never touches captured data or screenshots.
                safe_context = browser.new_context(viewport={"width": 1440, "height": 1000})
                safe_page = safe_context.new_page()
                hostile = '<img src=x onerror="window.fixtureExecuted=true"><script>window.fixtureExecuted=true</script>'
                def inject(route):
                    response = route.fetch()
                    data = response.json()
                    data["evidence"][0]["event"]["command_line"] = hostile
                    data["evidence"][0]["raw"]["CommandLine"] = hostile
                    route.fulfill(response=response, json=data)
                safe_page.route("**/api/alerts/" + wmi["id"], inject)
                safe_page.goto(base)
                safe_page.get_by_role("heading", level=1, name="One computer told another to make an account, and it did", exact=True).wait_for()
                check("Hostile-looking telemetry stays literal text with no HTML nodes", hostile in safe_page.locator(".command").first.inner_text() and safe_page.locator(".command img, .command script").count() == 0 and safe_page.evaluate("window.fixtureExecuted !== true"))
                safe_context.close()
                browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
    check("No browser JavaScript exceptions", errors == [])
    evidence = {
        "verified_at_utc": datetime.now(timezone.utc).isoformat(), "browser": args.browser,
        "checks_passed": len(checks), "checks": checks, "page_errors": errors,
        "recording": "Actual automated local investigation workflow. Case annotations are demonstration assessments of the public captured lab events.",
        "hostile_string_test": "Separate browser response fixture; no corpus files, source screenshots or recording were modified by this fixture.",
        "screenshots": [{"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()} for path in sorted(shots.glob("*.png"))],
    }
    if not args.no_record:
        (runtime / "browser-validation.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
