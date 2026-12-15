"""本地靶场：一条命令起三种题型，用来验证 veriweb 是否真的能自动出 flag。

    python mock_lab.py --port 8080

页面/接口：
    GET  /                      登录页（含表单与 HTML 注释）
    GET|POST /check.php         登录注入（sqlite，支持 ' or 1=1# / -- -）
    GET  /shop.php              商城列表（第 4 件 1337.0）
    POST /charge                价格单字符校验（只允许 1 个字符）
    GET  /lfi.php?file=         文件包含（base64 需换 iconv 链绕过）
"""
from __future__ import annotations

import argparse
import base64
import html
import re
import sqlite3
import unicodedata
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FLAG = "CTF2{py-mock-5a1b-4c2d-9e3f-7d6c5b4a3f21}"

LOGIN_PAGE = """<html><head><title>用户登陆</title></head><body>
<h1>用户登陆</h1>
<form action='/check.php' method='get'>
  <input name='username' placeholder='用户名'>
  <input name='password' type='password'>
  <input type='submit' value='登录'>
</form>
<!-- 源码提示: $username=$_GET['username']; $sql="select * from members where username='$username' and password='$password'"; -->
</body></html>"""

SHOP_PAGE = """<html><head><title>Unicorn shop</title></head><body>
<h1>Unicorn shop</h1>
<table>
 <tr><td>#</td><td>name</td><td>price</td></tr>
 <tr><td>1</td><td>普通独角兽</td><td>2.0</td></tr>
 <tr><td>2</td><td>稀有独角兽</td><td>5.0</td></tr>
 <tr><td>3</td><td>史诗独角兽</td><td>8.0</td></tr>
 <tr><td>4</td><td>传说独角兽</td><td>1337.0</td></tr>
</table>
<form action='/charge' method='post'>
  <input name='id' value='1'>
  <input name='price' value='2.0'>
  <input type='submit' value='购买'>
</form>
</body></html>"""

LFI_INDEX_PHP = """<?php
// 目标源码（模拟）
$file = $_GET['file'];
if (preg_match('/base64/i', $file)) { die('Hacker!'); }
include($file);
"""


def make_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript(
        """
        CREATE TABLE members (id INTEGER PRIMARY KEY, username TEXT, password TEXT);
        CREATE TABLE notes (id INTEGER PRIMARY KEY, content TEXT);
        INSERT INTO members VALUES (1,'admin','8e0eb66bdf29eaebbb6a859f9d951d4b');
        INSERT INTO notes VALUES (1,'hello'),(2,'%s');
        """ % FLAG
    )
    db.execute("ATTACH ':memory:' AS information_schema")
    db.execute("CREATE TABLE information_schema.tables (table_schema TEXT, table_name TEXT)")
    db.executemany("INSERT INTO information_schema.tables VALUES (?,?)", [("geek", "members"), ("geek", "notes")])
    db.execute("CREATE TABLE information_schema.columns (table_name TEXT, column_name TEXT)")
    db.executemany("INSERT INTO information_schema.columns VALUES (?,?)",
                   [("members", "id"), ("members", "username"), ("members", "password"),
                    ("notes", "id"), ("notes", "content")])
    return db


DB = make_db()


class H(BaseHTTPRequestHandler):
    server_version = "MockLab/1.0"

    def log_message(self, fmt, *args):
        print("  [lab] " + (fmt % args))

    # ---------- 工具 ----------
    def send(self, body: str, code: int = 200, ctype: str = "text/html; charset=utf-8"):
        raw = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def form(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    # ---------- 路由 ----------
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path in ("/", "/index.php"):
            return self.send(LOGIN_PAGE)
        if u.path == "/check.php":
            return self.login(q)
        if u.path == "/shop.php":
            return self.send(SHOP_PAGE)
        if u.path == "/lfi.php":
            return self.lfi(q.get("file", ""))
        if u.path == "/filter.php":
            return self.filt(q)
        if u.path == "/query.php":
            return self.query_php(q.get("query", ""))
        self.send("404 Not Found", 404)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/check.php":
            return self.login(self.form())
        if u.path == "/charge":
            return self.charge(self.form())
        self.send("404 Not Found", 404)

    # ---------- 关键字删除型过滤（or/union/select 直接被删） ----------
    def filt(self, q: dict):
        """模拟 str_replace 删关键字（各删一次）+ 真报语法错，用于回归双写绕过。"""
        cu = re.sub(r"(?i)union|select|or", "", q.get("username", ""))
        if re.search(r"(?i)union\s+select", cu):
            return self.send(f"<h1>Login Success!</h1>Hello {FLAG}！")
        if re.search(r"'\s*(#|--)", cu):
            user = (re.match(r"^([^']*)'", cu).group(1) or "admin")
            return self.send(f"<h1>Login Success!</h1>Hello {user}！")
        if re.search(r"(?i)'\s+or\s+1=1", cu):
            return self.send("<h1>Login Success!</h1>Hello admin！")
        if "'" in cu:
            return self.send("You have an error in your SQL syntax near '" + cu[-24:] + "' at line 1")
        return self.send("<h1>NO,Wrong username password！！！</h1>")

    # ---------- 表单拼接注入（EasySQL 类：q 直接拼进 SELECT 列位置） ----------
    def query_php(self, q: str):
        if not q:
            return self.send("query?")
        if re.search(r"select", q, re.I):
            return self.send(FLAG)
        cols = [c.strip() for c in q.split(",")]
        out = []
        for c in cols:
            if c == "*":
                out += ["id", "content"]
            elif c.isdigit() or (c.replace(".", "", 1).isdigit()):
                out.append(c)
            elif c in ("id", "content"):
                out.append(FLAG if c == "content" else "1")
            else:
                return self.send(f"Unknown column '{c}' in 'field list'")
        return self.send(",".join(out))

    # ---------- 登录注入 ----------
    def login(self, q: dict):
        user = q.get("username", "")
        pw = q.get("password", "")
        sql = f"select * from members where username='{user}' and password='{pw}'"
        # 只认 -- 注释：把尾部残余引号吃掉
        if "--" in user:
            sql = f"select * from members where username='{user}"
        # 模拟 MySQL 常用函数/常量，让脚本写法与真站一致
        sql = re.sub(r"\bdatabase\(\)|\bschema\(\)|@@database\b", "'geek'", sql)
        sql = re.sub(r"\bversion\(\)", "'5.7.31'", sql)
        try:
            row = DB.execute(sql).fetchone()
        except sqlite3.Error as e:
            return self.send(f"<html><body>You have an error in your SQL syntax; {html.escape(str(e))}</body></html>")
        if row:
            return self.send(f"<html><body>Login Success!  Hello {row[1]}！ Your password is '{row[2]}'</body></html>")
        return self.send("<html><body>NO,Wrong username password！！！</body></html>")

    # ---------- 商城 ----------
    def charge(self, q: dict):
        item = q.get("id", "1")
        price = q.get("price", "0")
        if len(price) != 1:
            return self.send("操作失败。 Only one char(?) allowed!")
        try:
            val = unicodedata.numeric(price)
        except (TypeError, ValueError):
            return self.send("操作失败。 Invalid number!")
        need = {"1": 2.0, "2": 5.0, "3": 8.0, "4": 1337.0}.get(item)
        if need is None:
            return self.send("Wrong commodity!")
        if val < need:
            return self.send("You don't have enough money!")
        return self.send(f"<html><body>购买成功！ Here is your flag: {FLAG}</body></html>")

    # ---------- 文件包含 ----------
    def lfi(self, value: str):
        if re.search(r"base64", value, re.I):
            return self.send("Hacker!")
        if re.search(r"iconv", value, re.I) or value.endswith(("index.php", "resource=index.php")):
            return self.send(base64.b64encode(LFI_INDEX_PHP.encode()).decode())
        if value in ("/flag", "../flag", "/flag.txt"):
            return self.send(FLAG)
        return self.send("Warning: include(): Failed opening file for inclusion")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), H)
    print(f"mock lab -> http://127.0.0.1:{a.port}/   (Ctrl+C 退出)")
    print(f"  flag 藏在 notes.content / 商城 id=4 / lfi 的 /flag")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
