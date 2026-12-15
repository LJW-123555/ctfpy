"""HTTP 层：urllib 实现的会话（cookie 保持、超时、忽略证书、跟随跳转可选）。

不依赖 requests，Windows 自带 Python 即可运行。若想换 requests，
把 Session 换成 requests.Session() 的同名方法实现即可，接口保持一致：
    s.get(url, params=None, timeout=8) -> Resp
    s.post(url, data=None, timeout=8) -> Resp
"""
from __future__ import annotations

import gzip
import io
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")


@dataclass
class Resp:
    url: str
    status: int
    headers: dict
    body: str
    raw_len: int = 0
    error: str = ""
    history: list = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body or ""

    @property
    def len(self) -> int:
        return len(self.body or "")

    def header(self, name: str) -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Session:
    def __init__(self, timeout: float = 8.0, verify: bool = False,
                 follow: bool = True, headers: dict | None = None,
                 proxy: str | None = None):
        self.timeout = timeout
        self.headers = {"User-Agent": UA, "Accept": "*/*", "Accept-Language": "zh-CN,zh;q=0.9"}
        if headers:
            self.headers.update(headers)
        self.cookies: dict[str, str] = {}
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        # 关键：默认显式直连。Windows 上一堆软件会把 http_proxy/https_proxy 塞进环境，
        # urllib 默认读它们，结果目标其实通、请求却全挂（WinError 10061）。
        px = proxy if proxy is not None else os.environ.get("CTF_PROXY", "")
        if px:
            handlers = [urllib.request.ProxyHandler({"http": px, "https": px}),
                        urllib.request.HTTPSHandler(context=ctx)]
        else:
            handlers = [urllib.request.ProxyHandler({}),
                        urllib.request.HTTPSHandler(context=ctx)]
        if not follow:
            handlers.append(_NoRedirect())
        self.opener = urllib.request.build_opener(*handlers)
        self.last: Resp | None = None

    # ---------- cookie ----------
    def _absorb_cookies(self, headers) -> None:
        items = headers.items() if hasattr(headers, "items") else headers
        for k, v in items:
            if k.lower() != "set-cookie":
                continue
            pair = v.split(";", 1)[0]
            if "=" in pair:
                name, val = pair.split("=", 1)
                self.cookies[name.strip()] = val.strip()

    def cookie_header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    # ---------- 请求 ----------
    def request(self, method: str, url: str, params: dict | None = None,
                data: dict | str | None = None, timeout: float | None = None,
                headers: dict | None = None, allow_redirects: bool = True) -> Resp:
        if params:
            qs = urllib.parse.urlencode(params)
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{qs}"
        body = None
        hdrs = dict(self.headers)
        if data is not None:
            if isinstance(data, dict):
                body = urllib.parse.urlencode(data).encode()
                hdrs["Content-Type"] = "application/x-www-form-urlencoded"
            else:
                body = data.encode() if isinstance(data, str) else data
        if self.cookies:
            hdrs["Cookie"] = self.cookie_header()
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method.upper())
        try:
            with self.opener.open(req, timeout=timeout or self.timeout) as r:
                raw = r.read()
                enc = r.headers.get("Content-Encoding", "")
                if enc == "gzip":
                    raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read()
                elif enc == "deflate":
                    raw = zlib.decompress(raw, -zlib.MAX_WBITS)
                h = dict(r.headers.items())
                self._absorb_cookies(r.headers.items())
                resp = Resp(url=r.geturl(), status=r.status, headers=h,
                            body=raw.decode("utf-8", "replace"), raw_len=len(raw))
        except urllib.error.HTTPError as e:
            raw = e.read() or b""
            self._absorb_cookies(e.headers.items() if e.headers else [])
            resp = Resp(url=url, status=e.code, headers=dict(e.headers.items()) if e.headers else {},
                        body=raw.decode("utf-8", "replace"), raw_len=len(raw),
                        error=f"HTTP {e.code}")
        except Exception as e:  # 连接失败/超时/证书
            resp = Resp(url=url, status=0, headers={}, body="", raw_len=0,
                        error=f"{type(e).__name__}: {e}")
        self.last = resp
        return resp

    def get(self, url: str, params: dict | None = None, **kw) -> Resp:
        return self.request("GET", url, params=params, **kw)

    def post(self, url: str, data=None, **kw) -> Resp:
        return self.request("POST", url, data=data, **kw)

    # ---------- 探测辅助 ----------
    def baseline(self, base_url: str, prefix: str = "_ctf_probe_") -> tuple[int, int]:
        """请求一个必然不存在的路径，返回 (状态码, 长度)，用于识别软 404。"""
        import random
        fake = f"{prefix}{random.randint(10**8, 10**9)}.php"
        r = self.get(base_url.rstrip("/") + "/" + fake)
        return r.status, r.len

    def form(self, html: str) -> dict:
        """粗提第一个表单：action / method / 字段名列表。"""
        import re
        m = re.search(r"<form[^>]*>", html, re.I)
        action, method = "", "get"
        if m:
            tag = m.group(0)
            a = re.search(r"action=['\"]?([^'\" >]*)", tag, re.I)
            action = a.group(1) if a else ""
            mo = re.search(r"method=['\"]?([a-zA-Z]+)", tag, re.I)
            method = (mo.group(1) if mo else "get").lower()
        fields = re.findall(r"<(?:input|textarea|select)[^>]*name=['\"]?([^'\" >]+)", html, re.I)
        return {"action": action, "method": method, "fields": fields}

def strip_param(url: str, *names: str) -> str:
    """把 URL 里指定参数删掉，避免和自己的 params 追加同名参数（后端常只取第一个）。"""
    if "?" not in url or not names:
        return url
    base, qs = url.split("?", 1)
    keep = []
    for pair in qs.split("&"):
        if not pair:
            continue
        k = pair.split("=", 1)[0]
        if k in names:
            continue
        keep.append(pair)
    return base + ("?" + "&".join(keep) if keep else "")
