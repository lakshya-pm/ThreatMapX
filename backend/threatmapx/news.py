"""Security headlines from public RSS feeds, for the side panel."""
from __future__ import annotations

import time
from email.utils import parsedate_to_datetime

import httpx
from defusedxml import ElementTree

FEEDS = {
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
}
_cache: tuple[float, list[dict]] = (0.0, [])


def headlines() -> list[dict]:
    global _cache
    if time.time() - _cache[0] < 900:
        return _cache[1]
    items = []
    for source, url in FEEDS.items():
        try:
            response = httpx.get(url, timeout=6, follow_redirects=True)
            response.raise_for_status()
            for item in ElementTree.fromstring(response.content).iter("item"):
                link = (item.findtext("link") or "").strip()
                if link.startswith("https://"):
                    items.append({"title": (item.findtext("title") or "").strip()[:200], "link": link, "source": source,
                                  "ts": parsedate_to_datetime(item.findtext("pubDate") or "").timestamp()})
        except Exception:  # a feed being down must never affect monitoring
            continue
    items.sort(key=lambda i: -i["ts"])
    _cache = (time.time(), items[:15])
    return _cache[1]
