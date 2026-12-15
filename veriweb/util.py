"""通用工具：控制台、颜色、计时预算、flag 抽取、文本清洗、产物目录。"""
from __future__ import annotations

import os
import re
import sys
import time

FLAG_RE = re.compile(
    r"(?:flag|ctf|CTF|NSSCTF|DASCTF|CTF2|SYC|HFCTF|hgame|flag2?|FLAG)\{[^}]{2,200}\}",
    re.I,
)
# 明显是靶场占位用的假 flag，别当成果
FAKE_HINT = re.compile(r"demo-flag|example-flag|test-flag|placeholder|xxxx", re.I)
TAG_RE = re.compile(r"<[^>]+>")
ENTITIES = {"&lt;": "<", "&gt;": ">", "&nbsp;": " ", "&amp;": "&", "&quot;": '"', "&#39;": "'"}


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


_utf8_console()

_COLOR = os.environ.get("NO_COLOR") is None and sys.stdout.isatty()
C = {
    "dim": "\033[2m", "red": "\033[31m", "green": "\033[32m",
    "yellow": "\033[33m", "blue": "\033[36m", "mag": "\033[35m", "off": "\033[0m",
}


def paint(text: str, color: str) -> str:
    if not _COLOR:
        return text
    return f"{C.get(color, '')}{text}{C['off']}"


def say(msg: str = "") -> None:
    print(msg, flush=True)


def step(msg: str) -> None:
    print(paint(f"\n[{msg}]", "mag"), flush=True)


def hit(msg: str) -> None:
    print(paint(f"  ★ {msg}", "green"), flush=True)


def warn(msg: str) -> None:
    print(paint(f"  ! {msg}", "yellow"), flush=True)


def strip_tags(html: str) -> str:
    """去标签 + 还原常见实体，用于在纯文本里找库名/表名/flag。"""
    if not html:
        return ""
    t = TAG_RE.sub(" ", html)
    for k, v in ENTITIES.items():
        t = t.replace(k, v)
    return re.sub(r"[ \t\r\f\v]+", " ", t)


def trim(text: str, limit: int = 120) -> str:
    text = (text or "").strip().replace("\n", " ")
    return text if len(text) <= limit else text[:limit] + "…"


def find_flags(text: str) -> list[str]:
    if not text:
        return []
    out, seen = [], set()
    for m in FLAG_RE.finditer(text):
        v = m.group(0)
        if FAKE_HINT.search(v) or v in seen:
            continue
        seen.add(v)
        out.append(v)
    return out


class Budget:
    """全局时间预算：所有检测器共享，超时立刻收工，避免实例过期前白烧。"""

    def __init__(self, seconds: float = 300.0):
        self.total = float(seconds)
        self.t0 = time.time()

    def left(self) -> float:
        return max(0.0, self.total - (time.time() - self.t0))

    def over(self, need: float = 0.0) -> bool:
        return self.left() <= need

    def used(self) -> float:
        return time.time() - self.t0


class Run:
    """一次运行的产物目录：~/ctf/out/<kind>_<时间>/。"""

    def __init__(self, kind: str = "run", root: str | None = None):
        root = root or os.environ.get("CTF_OUT") or os.path.join(os.path.expanduser("~"), "ctf", "out")
        stamp = time.strftime("%m%d-%H%M%S")
        self.dir = os.path.join(root, f"{kind}_{stamp}")
        os.makedirs(self.dir, exist_ok=True)
        self.flag_file = os.path.join(self.dir, "flag.txt")
        self.flags: list[str] = []

    def path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def save(self, name: str, data) -> str:
        p = self.path(name)
        try:
            with open(p, "w", encoding="utf-8") as f:
                f.write(data if isinstance(data, str) else str(data))
        except OSError:
            pass
        return p

    def add_flag(self, flag: str) -> bool:
        if not flag or flag in self.flags:
            return False
        self.flags.append(flag)
        with open(self.flag_file, "a", encoding="utf-8") as f:
            f.write(flag + "\n")
        return True

    def harvest(self, blob: str) -> list[str]:
        got = []
        for f in find_flags(blob):
            if self.add_flag(f):
                got.append(f)
        return got

    def report(self) -> None:
        say()
        if self.flags:
            print(paint("=============== FLAG ===============", "green"))
            for f in sorted(set(self.flags)):
                print("  " + f)
            print(paint("====================================", "green"))
        else:
            warn("没抓到 flag，看产物目录里的 dump/日志")
        say(f"  产物 {self.dir}")
