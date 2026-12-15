"""连通性诊断：DNS → TCP → 代理环境变量 → HTTP，一眼分清"实例挂了"还是"本机网络问题"。

    python ctf.py doctor http://xxx.http-ctf2.dasctf.com
"""
from __future__ import annotations

import os
import socket
import time
import urllib.parse

from .util import hit, say, step, trim, warn
from .web import Session

PROXY_VARS = ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")


class Doctor:
    def __init__(self, url: str, timeout: float = 5.0):
        self.url = url if "://" in url else "http://" + url
        self.timeout = timeout
        p = urllib.parse.urlparse(self.url)
        self.host = p.hostname or ""
        self.port = p.port or (443 if p.scheme == "https" else 80)
        self.scheme = p.scheme or "http"

    def check(self) -> bool:
        step(f"连通性诊断 {self.url}")
        ips = self._dns()
        if not ips:
            return self._verdict(False, "DNS 解析失败")
        tcp_ok = self._tcp(ips)
        self._proxy()
        http_ok = self._http()
        if http_ok:
            return self._verdict(True, "")
        if not tcp_ok:
            return self._verdict(False, "端口拒连")
        return self._verdict(False, "TCP 通但 HTTP 无响应")

    # ---------- 分步 ----------
    def _dns(self) -> list[str]:
        try:
            infos = socket.getaddrinfo(self.host, self.port, proto=socket.IPPROTO_TCP)
            ips = sorted({i[4][0] for i in infos})
            hit(f"DNS 解析 OK  {self.host} -> {', '.join(ips[:4])}")
            return ips
        except Exception as e:
            warn(f"DNS 解析失败  {self.host}: {type(e).__name__}: {e}")
            warn("域名写错 / 实例已被平台销毁 / 本机 DNS 异常")
            return []

    def _tcp(self, ips: list[str]) -> bool:
        for ip in ips[:3]:
            t0 = time.time()
            try:
                s = socket.create_connection((ip, self.port), timeout=self.timeout)
                s.close()
                hit(f"TCP {ip}:{self.port} 可连  {int((time.time()-t0)*1000)}ms")
                return True
            except Exception as e:
                warn(f"TCP {ip}:{self.port} 失败  {type(e).__name__}: {e}")
        warn("端口不通：实例已销毁 / 端口写错（http 默认 80，别手写 :80）/ 出网被拦")
        return False

    def _proxy(self) -> None:
        found = [(k, os.environ.get(k)) for k in PROXY_VARS if os.environ.get(k)]
        for k, v in found:
            warn(f"环境变量 {k}={v}（veriweb 默认已直连、忽略它；curl/浏览器会走，容易误导）")
        if not found:
            say("  环境变量代理: 未设置")
        else:
            say("  想强制走代理: set CTF_PROXY=http://127.0.0.1:7890（PowerShell: $env:CTF_PROXY='...'）")

    def _http(self) -> bool:
        try:
            r = Session(timeout=self.timeout).get(self.url, allow_redirects=True)
        except Exception as e:
            warn(f"HTTP 请求异常: {type(e).__name__}: {e}")
            return False
        if r.status:
            hit(f"HTTP {r.status}  {r.len}B  {trim(r.header('server') or r.header('content-type'), 60)}")
            if r.status >= 500:
                warn("5xx：实例起来了但后端没起全，等 10~30 秒重试")
            return True
        warn(f"HTTP 无响应: {r.error}")
        return False

    def _verdict(self, ok: bool, reason: str) -> bool:
        say()
        if ok:
            hit("结论：目标可用，直接跑 go / solve")
        else:
            warn(f"结论：不可用（{reason}）")
            say("  1) 回平台刷新页面重新复制实例地址（DasCTF 每次都是随机子域，旧地址必死）")
            say("  2) 地址不要手写 :80，写 http://域名/ 即可")
            say("  3) 本机代理软件（Clash/V2Ray）退出或把该域名加进直连")
            say("  4) 实例刚创建时可能先拒连 5~15 秒，等一会儿再 doctor 一次")
        return ok
