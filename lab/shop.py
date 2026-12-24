"""A small shop that is vulnerable on purpose. It exists only to be attacked inside the lab network.

The product page joins text into its SQL query, so sqlmap can really break in.
"""
import html
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

NAMES = ["Copper bottle", "Steel tiffin", "Cotton kurta", "Brass lamp", "Jute bag", "Clay cups", "Silk scarf", "Wooden comb",
         "Spice box", "Block print sheet", "Leather wallet", "Tea strainer", "Wall clock", "Yoga mat", "Rice cooker", "Desk fan"]
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE products(id INTEGER, name TEXT, price INTEGER)")
DB.execute("CREATE TABLE users(id INTEGER, email TEXT, password TEXT)")
DB.executemany("INSERT INTO products VALUES(?,?,?)", [(i, n, 100 + 45 * i) for i, n in enumerate(NAMES, 1)])
DB.execute("INSERT INTO users VALUES(1, 'admin@shop.test', 'not-a-real-password')")
LINKS = "".join(f'<li><a href="/product?id={i}">{n}</a></li>' for i, n in enumerate(NAMES, 1))
PAGES = {"/about": "About us", "/contact": "Contact", "/blog/how-we-select-suppliers": "How we select suppliers",
         "/blog/union-of-weavers": "The union of weavers", "/shipping": "Shipping", "/returns": "Returns"}


class Shop(BaseHTTPRequestHandler):
    server_version = "shop"

    def reply(self, code, body, kind="text/html", extra=()):
        data = f"<!doctype html><title>Shop</title><link rel=stylesheet href=/style.css>{body}".encode() if kind == "text/html" else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for pair in extra:
            self.send_header(*pair)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = unquote(url.path), parse_qs(url.query)
        if path == "/":
            self.reply(200, f"<h1>Shop</h1><ul>{LINKS}</ul>")
        elif path == "/product":
            try:
                rows = DB.execute(f"SELECT name, price FROM products WHERE id = {query.get('id', ['0'])[0]}").fetchall()
            except sqlite3.Error as error:
                return self.reply(500, f"<h1>Database error</h1><p>{html.escape(str(error))}</p>")
            self.reply(200 if rows else 404, "".join(f"<h1>{r[0]}</h1><p>Rs {r[1]}</p>" for r in rows) or "<h1>Not found</h1>")
        elif path == "/search":
            word = query.get("q", [""])[0]
            rows = DB.execute("SELECT name FROM products WHERE name LIKE ?", (f"%{word}%",)).fetchall()
            self.reply(200, f"<h1>Results for {html.escape(word)}</h1>" + "".join(f"<p>{r[0]}</p>" for r in rows))
        elif path == "/style.css":
            self.reply(200, "body{font-family:sans-serif}", "text/css")
        elif path == "/.env":
            self.reply(200, "DB_PASSWORD=this-is-a-lab\n", "text/plain")  # left in the web folder by mistake, on purpose
        elif path == "/login":
            self.reply(200, "<form method=post><input name=email><input name=password type=password><button>Log in</button></form>")
        elif path in PAGES:
            self.reply(200, f"<h1>{PAGES[path]}</h1><p>Text.</p>")
        else:
            self.reply(404, "<h1>Not found</h1>")

    do_HEAD = do_GET

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.reply(200 if self.path == "/login" else 404, "<h1>Wrong password</h1>")

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", 9000), Shop).serve_forever()
