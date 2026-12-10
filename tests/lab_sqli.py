#!/usr/bin/env python3
# laboratorio de SQLi REAL (avalia SQL com sqlite) p/ testar o geas localmente. so uso local (porta 8103).
from http.server import BaseHTTPRequestHandler, HTTPServer
import sqlite3, urllib.parse, html

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE users(id INTEGER, username TEXT, password TEXT);
INSERT INTO users VALUES (1,'admin','s3cr3t'),(2,'alice','alice123'),(3,'bob','bob!');
""")

def page(body): return ("<html><body>%s</body></html>" % body).encode()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body, ctype="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Server", "Apache/2.4.41 (Ubuntu)")
        self.end_headers()
        self.wfile.write(body)
    def run_q(self, sql):
        try:
            return DB.execute(sql).fetchall(), None
        except sqlite3.Error as e:
            return None, str(e)
    def do_GET(self):
        p = urllib.parse.urlparse(self.path)
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(p.query, keep_blank_values=True).items()}
        if p.path in ("/", "/index.php"):
            if "id" not in qs:
                return self.send(200, page(""))
            # contexto NUMERICO: WHERE id = <valor>
            rows, err = self.run_q("SELECT id, username FROM users WHERE id = %s" % qs["id"])
            if err:
                return self.send(200, page("<b>Warning</b>: SQLite3::query(): %s in /var/www/index.php" % html.escape(err)))
            if not rows:
                return self.send(200, page("No user"))
            out = "".join("Username for id %s is: %s<br>" % (r[0], r[1]) for r in rows)
            return self.send(200, page(out))
        if p.path == "/search.php":
            # contexto STRING: WHERE username = '<valor>', e reflete o termo cru (XSS)
            q = qs.get("q", "")
            rows, err = self.run_q("SELECT username FROM users WHERE username = '%s'" % q)
            if err:
                return self.send(200, page("SQL error: %s near '%s'" % (html.escape(err), html.escape(q))))
            return self.send(200, page("Voce buscou: %s<br>%s" % (q, "".join("%s<br>" % r[0] for r in rows))))
        return self.send(404, b"Not Found")

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8103), H).serve_forever()
