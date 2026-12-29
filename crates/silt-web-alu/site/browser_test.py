"""Exercise real native WASM arithmetic, encode/decode fields and mobile."""
import json
import os
import sys
from urllib.request import urlopen
from playwright.sync_api import sync_playwright


def main(url):
    with urlopen(url + 'source.json', timeout=30) as response:
        assert json.load(response)['source_revision'] == os.environ['GITHUB_SHA']
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width":1280,"height":900}, accept_downloads=True)
        errors = []
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.goto(url, wait_until="networkidle")
        page.locator("#result").wait_for()
        assert page.locator("#value").inner_text() == "128"
        assert page.locator("#flags").inner_text() == "NZCV: 1001"
        def calc(op, width, variant, a, b, expected):
            page.select_option("#op", str(op))
            page.locator("#width").fill(str(width))
            page.select_option("#variant", str(variant))
            page.locator("#a").fill(str(a))
            page.locator("#b").fill(str(b))
            page.locator("#run").click()
            assert page.locator("#value").inner_text() == expected
        calc(0, 8, 0, 255, 1, "0")
        calc(0, 8, 1, 255, 1, "255")
        calc(0, 8, 3, 255, 1, "unsigned overflow trap")
        calc(0, 64, 0, 18446744073709551615, 1, "0")
        calc(2, 64, 0, 4294967297, 4294967297, "8589934593")
        assert page.locator("#bits span").count() == 32
        assert page.locator("#result-bits span").count() == 64
        with page.expect_download() as info:
            page.locator("#export").click()
        result = json.load(open(info.value.path()))
        assert result["value"] == "8589934593" and result["width"] == 64
        assert result["word"] & 3 == 1 and result["fields"]
        page.set_viewport_size({"width":375,"height":800})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert not errors, errors
        browser.close()
    print("Native Silt WASM arithmetic, 64-bit precision, trap/flags, instruction fields, export and mobile verified.")


if __name__ == "__main__":
    main(sys.argv[1])
