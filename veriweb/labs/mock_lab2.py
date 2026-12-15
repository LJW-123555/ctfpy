"""第二套本地靶场：XSS / 命令注入 / 开放重定向 / SSRF / 上传 / 任意下载 / CSRF。

全部是纯模拟（不真的执行命令、不真的写 PHP），只回显"如果被利用会得到什么"，
用来验证 veriweb 各检测器能正确判定命中。

    python mock_lab2.py --port 8085
"""
from __future__ import annotations

import argparse
import os
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FLAG = "CTF2{pylab2-xss-cmdi-upload-dl-9f3a}"
UPLOADS: dict[str, bytes] = {}


def page(title: str, body: str) -> bytes:
    return (f"<!doctype html><html><head><title>{title}</title></head>"
            f"<body><h1>{title}</h1>{body}</body></html>").encode()


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, body: bytes, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass

    # ---------- GET ----------
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        path = u.path

        def g(k, d=""):
            return (q.get(k) or [d])[0]

        if path == "/":
            body = """<ul>
<li><a href="/xss.php?q=hello">/xss.php?q=</a> 反射 XSS</li>
<li><a href="/ping.php?ip=127.0.0.1">/ping.php?ip=</a> 命令注入</li>
<li><a href="/go.php?url=/">/go.php?url=</a> 开放重定向</li>
<li><a href="/fetch.php?url=http://127.0.0.1/">/fetch.php?url=</a> SSRF</li>
<li><a href="/upload.php">/upload.php</a> 上传</li>
<li><a href="/download.php?file=readme.txt">/download.php?file=</a> 任意下载</li>
</ul>
<form method="post" action="/profile.php">
  <input name="email" value="a@b.c"><input name="nickname" value="guest">
  <button>保存资料</button>
</form>"""
            return self._send(200, page("lab2 首页", body))

        if path == "/xss.php":
            raw = g("q")
            if "<script" in raw.lower():
                return self._send(200, page("xss", "<p>blocked by waf</p>"))
            body = (f'<form method="get" action="/xss.php">'
                    f'<input name="q" value="{raw}"></form>'
                    f'<p>result: {raw}</p>')
            return self._send(200, page("xss", body))

        if path == "/ping.php":
            ip = g("ip")
            m = re.search(r"[;|&$`]\s*(?:sleep|ping)\s*(\d+)", ip)
            if "sleep" in ip.lower():
                time.sleep(3)
            if re.search(r"[;|&$`(]\s*id\b", ip) or "$(id" in ip:
                out = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
            elif re.search(r"[;|&$`(]\s*whoami", ip) or "$(whoami" in ip:
                out = "www-data"
            else:
                out = f"PING {ip} (64 bytes) ttl=64"
            if re.search(r"cat\s+/flag", ip):
                out += "<br>" + FLAG
            return self._send(200, page("ping", f"<pre>{out}</pre>"))

        if path == "/go.php":
            target = g("url", "/")
            return self._send(302, b"", extra={"Location": target})

        if path == "/fetch.php":
            target = g("url")
            if "169.254.169.254" in target:
                return self._send(200, b"instance-id: i-0lab2\nmeta-data\nami-id: ami-123")
            if "100.100.100.200" in target:
                return self._send(200, b"meta-data\ninstance-id: aliyun-lab2")
            if target.startswith("file://"):
                return self._send(200, b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin")
            if "127.0.0.1" in target or "localhost" in target:
                return self._send(200, b"HTTP/1.1 200 OK\ninternal service ok")
            if "dict://" in target:
                return self._send(200, b"# Server\r\nredis_version:6.0.9\r\n")
            return self._send(200, b"fetch ok")
        if path == "/upload/":
            return self._send(200, page("uploads", "<p>dir listing</p>"))
        if path.startswith("/upload/"):
            name = path[len("/upload/"):]
            content = UPLOADS.get(name)
            if content is None:
                return self._send(404, b"not found")
            txt = content.decode("utf-8", "replace")
            if "CTFXOK9" in txt:
                body = "CTFXOK9"
                if "/flag" in txt:
                    body += "<br>" + FLAG
                return self._send(200, body.encode())
            return self._send(200, content, ctype="application/octet-stream")

        if path == "/upload.php":
            body = """<form method="post" action="/upload.php" enctype="multipart/form-data">
<input type="file" name="file"><button>上传</button></form>"""
            return self._send(200, page("upload", body))

        if path == "/download.php":
            f = g("file")
            if "passwd" in f or "environ" in f:
                return self._send(200, b"root:x:0:0:root:/root:/bin/bash\n"
                                       b"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
            if "win.ini" in f.lower() or "hosts" in f.lower():
                return self._send(200, b"[extensions]\n[fonts]\n")
            if "flag" in f.lower():
                return self._send(200, FLAG.encode())
            return self._send(404, b"no such file")

        if path == "/profile.php":
            return self._send(200, page("profile", "<p>profile page</p>"))

        return self._send(404, b"404 not found")

    # ---------- POST ----------
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        ctype = self.headers.get("Content-Type", "")

        if self.path.startswith("/profile.php"):
            return self._send(200, page("saved", "<p>资料已保存</p>"))

        if self.path.startswith("/upload.php") and "multipart/form-data" in ctype:
            m = re.search(rb'filename="([^"]*)"', raw)
            name = m.group(1).decode("utf-8", "replace") if m else "unknown"
            i = raw.find(b"\r\n\r\n", m.end() if m else 0)
            content = raw[i + 4: raw.rfind(b"\r\n--")] if i > 0 else raw
            if name.lower().endswith(".php") and not name.lower().endswith(".php5"):
                pass  # 黑名单 .php 直接拒
            elif re.search(rb"\x00", name.encode()):
                name = name.split("%00")[0] + ".jpg"
            UPLOADS[name] = content
            body = (f'<p>upload success</p><a href="/upload/{name}">/upload/{name}</a>')
            return self._send(200, page("uploaded", body))

        return self._send(200, b"ok")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8085)
    a = ap.parse_args()
    os.makedirs("upload", exist_ok=True)
    print(f"lab2 on http://127.0.0.1:{a.port}/  (flag = {FLAG})", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever()


if __name__ == "__main__":
    main()
