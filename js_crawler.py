"""
JS-aware crawler using Playwright.

Discovers URLs, API calls, and simple CSTI patterns that appear only when JavaScript runs.
"""

import asyncio
from urllib.parse import urlparse

from playwright.async_api import async_playwright


async def _browser_crawl_impl(start_url, auth=None, max_pages=5, max_time=45):
    auth = auth or {}
    parsed = urlparse(start_url)

    discovered_urls = set()
    api_calls = set()
    csti_hits = []

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()

        # Apply cookies if provided as a header string (simple version)
        cookies = auth.get("cookies")
        if isinstance(cookies, str):
            cookie_pairs = [c.strip() for c in cookies.split(";") if "=" in c]
            cookie_dicts = []
            for pair in cookie_pairs:
                name, value = pair.split("=", 1)
                cookie_dicts.append(
                    {
                        "name": name.strip(),
                        "value": value.strip(),
                        "domain": parsed.hostname,
                        "path": "/",
                    }
                )
            if cookie_dicts:
                await context.add_cookies(cookie_dicts)

        # Authorization header for bearer tokens
        bearer = auth.get("bearer_token")
        if bearer:
            await context.set_extra_http_headers({"Authorization": f"Bearer {bearer}"})

        page = await context.new_page()

        # Listen to network requests
        async def on_request(request):
            url = request.url
            if urlparse(url).netloc == parsed.netloc:
                api_calls.add(url)

        page.on("request", on_request)

        # Basic navigation (single main page, bounded by max_time)
        await page.goto(start_url, wait_until="networkidle", timeout=max_time * 1000)

        # Collect links and forms from DOM
        elements = await page.query_selector_all("a[href], form[action]")
        for el in elements:
            href = await el.get_attribute("href") or await el.get_attribute("action")
            if not href:
                continue
            url = await page.evaluate("(u) => new URL(u, window.location.href).href", href)
            if urlparse(url).netloc == parsed.netloc:
                discovered_urls.add(url)

        # Simple CSTI heuristics: look for unescaped template expressions in HTML
        # This is lightweight and only gives hints for the Python scanner.
        html_content = await page.content()
        csti_patterns = ["{{7*7}}", "${7*7}", "[[${7*7}]]", "<%=", "{{::", "{{="]
        for pattern in csti_patterns:
            if pattern in html_content:
                csti_hits.append(
                    {
                        "url": start_url,
                        "param": None,
                        "pattern": pattern,
                        "evidence": f"Client-side template pattern '{pattern}' seen in rendered HTML",
                    }
                )

        await browser.close()

    return {
        "urls": list(discovered_urls),
        "api_calls": list(api_calls),
        "csti_hits": csti_hits,
    }


def browser_crawl(start_url, auth=None, max_pages=5, max_time=45):
    """
    Public sync wrapper used by scanner.py.

    Returns:
        {
            "urls": [...],
            "api_calls": [...],
            "csti_hits": [...],
        }
    """
    try:
        return asyncio.run(
            _browser_crawl_impl(start_url, auth=auth, max_pages=max_pages, max_time=max_time)
        )
    except Exception:
        # If Playwright fails, fall back gracefully and return empty sets
        return {"urls": [], "api_calls": [], "csti_hits": []}
