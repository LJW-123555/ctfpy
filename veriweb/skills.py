"""技能手册（skill playbooks）：把「这些工具怎么配合着用」写成 agent 可加载的步骤。

每个 ``veriweb/skills/*.md`` 自带一段简单的 frontmatter::

    ---
    name: ctf-sqli
    title: SQL injection triage and extraction
    description: ...
    tools: ctf_sqlx, ctf_formsql, ctf_solve
    ---
    # body ...

MCP 层会把每个技能同时暴露成：

* prompt  —— ``prompts/list`` + ``prompts/get``（Claude Desktop 的 / 斜杠命令、客户端的提示词库）
* resource —— ``veriweb://skills/<name>``
* tool    —— ``ctf_skill(name)``（只支持 tools 的客户端也能拿到正文）

不依赖 PyYAML：frontmatter 只解析 ``key: value`` 单行，够用且零依赖。
"""
from __future__ import annotations

import os
import re

SKILLS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "skills")

_FRONTMATTER = re.compile(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", re.S)


def _parse(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    meta: dict[str, str] = {}
    body = text
    m = _FRONTMATTER.match(text)
    if m:
        for line in m.group(1).splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                meta[key.strip().lower()] = value.strip().strip('"').strip("'")
        body = m.group(2)
    name = meta.get("name") or os.path.splitext(os.path.basename(path))[0]
    tools = [t.strip() for t in meta.get("tools", "").split(",") if t.strip()]
    return {
        "name": name,
        "title": meta.get("title") or name,
        "description": meta.get("description", ""),
        "tools": tools,
        "body": body.strip(),
        "path": path,
    }


def list_skills() -> list[dict]:
    """按文件名排序返回所有技能。"""
    if not os.path.isdir(SKILLS_DIR):
        return []
    return [
        _parse(os.path.join(SKILLS_DIR, fn))
        for fn in sorted(os.listdir(SKILLS_DIR))
        if fn.endswith(".md")
    ]


def get_skill(name: str) -> dict | None:
    for skill in list_skills():
        if skill["name"] == name:
            return skill
    return None


def render_prompt(name: str) -> str | None:
    """把技能渲染成给 agent 的 prompt 文本（含推荐工具清单）。"""
    skill = get_skill(name)
    if not skill:
        return None
    header = f"# Skill: {skill['title']}\n"
    if skill["tools"]:
        header += f"MCP tools for this skill: {', '.join(skill['tools'])}\n"
    if skill["description"]:
        header += f"Description: {skill['description']}\n"
    return header + "\n" + skill["body"] + "\n"
