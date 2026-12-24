"""Ordinary visitors: they browse, search, mistype a password and hit an old link now and then."""
import random
import sys
import threading
import time
import urllib.parse
from http.client import HTTPConnection

AGENTS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/142.0 Safari/537.36",
          "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile Safari/604.1",
          "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"]
SEARCHES = ["brass lamp", "cotton & silk", "O'Brien wallet", "select a gift", "tea or coffee cups", "bag < 500", "50% off", "C++ mug",
            "union jack scarf", "cat food", "drop shoulder kurta", "what's new?", "size=M;colour=red", "1 or 2 cups", "\"block print\" sheet"]
PAGES = ["/", "/about", "/contact", "/blog/how-we-select-suppliers", "/blog/union-of-weavers", "/shipping", "/returns", "/login", "/style.css"]


def visitor(address, host, seconds, seed):
    rng = random.Random(seed)
    agent, end = rng.choice(AGENTS), time.time() + seconds

    def send(method, target, body=None):
        c = HTTPConnection(host, 80, timeout=10, source_address=(address, 0))
        c.request(method, target, body, {"User-Agent": agent, "Host": "shop.test", "Referer": "http://shop.test/"})
        c.getresponse().read()
        c.close()
    while time.time() < end:
        dice = rng.random()
        if dice < 0.45:
            send("GET", f"/product?id={rng.randint(1, 16)}")
        elif dice < 0.7:
            send("GET", "/search?" + urllib.parse.urlencode({"q": rng.choice(SEARCHES), "page": rng.randint(1, 3)}))
        elif dice < 0.95:
            send("GET", rng.choice(PAGES) + rng.choice(["", "", "?utm_source=newsletter&utm_medium=email&utm_campaign=diwali-2026"]))
        elif dice < 0.98:
            send("GET", rng.choice(["/old-page", "/favicon.ico", "/images/logo-old.png"]))
        else:
            send("POST", "/login", "email=a%40b.c&password=oops")
        time.sleep(rng.uniform(0.2, 1.2))


host, seconds, addresses = sys.argv[1], float(sys.argv[2]), sys.argv[3:]
threads = [threading.Thread(target=visitor, args=(a, host, seconds, i)) for i, a in enumerate(addresses)]
for t in threads:
    t.start()
for t in threads:
    t.join()
