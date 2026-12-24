#!/usr/bin/env bash
set -euo pipefail

# 读取或更新套件版本，需要 Python 3.11 或更高版本。
if [[ $# -ne 1 ]]; then
  echo "用法：$0 <版本> | --print" >&2
  exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")"
python3 - "$1" <<'PYTHON'
"""以 backend/pyproject.toml 为准，仅同步当前套件在 backend/uv.lock 中的版本。"""

import re
import sys
import tomllib
from pathlib import Path


def lock_version(version: str) -> str:
    """校验镜像标签，转换为 uv 锁文件中的 PEP 440 版本。"""
    number = r"(?:0|[1-9][0-9]*)"
    match = re.fullmatch(
        rf"({number}\.{number}\.{number})(?:-(alpha|beta|rc|dev)\.({number}))?", version
    )
    if not match or len(version) > 128:
        raise ValueError("需要 SemVer 版本，预发布后缀仅支持 alpha.N、beta.N、rc.N 或 dev.N")
    if not match[2]:
        return match[1]
    suffix = {"alpha": "a", "beta": "b", "rc": "rc", "dev": ".dev"}[match[2]]
    return f"{match[1]}{suffix}{match[3]}"


def replace_version(text: str, section: str, version: str) -> str:
    """匹配指定区段的唯一版本行，保留注释、格式和其他依赖。"""
    pattern = rf'({section}(?:(?!\[)[^\n]*\n)*?version\s*=\s*")[^"]+(".*$)'
    result, count = re.subn(pattern, lambda m: m[1] + version + m[2], text, flags=re.MULTILINE)
    if count != 1:
        raise ValueError("无法唯一定位套件版本，请检查 pyproject.toml 和 uv.lock")
    tomllib.loads(result)
    return result


try:
    manifest = Path("backend/pyproject.toml")
    lock = Path("backend/uv.lock")
    original = manifest.read_text()
    package = tomllib.loads(original)["project"]
    if sys.argv[1] == "--print":
        lock_version(package["version"])
        print(package["version"])
        sys.exit(0)

    version = sys.argv[1]
    normalized = lock_version(version)
    name = re.escape(package["name"])
    locked = lock.read_text()
    updated = replace_version(original, r"^\[project\][^\n]*\n", version)
    synced = replace_version(locked, rf'^\[\[package\]\]\nname = "{name}"\n', normalized)
    if synced != locked:
        lock.write_text(synced)
    try:
        if updated != original:
            manifest.write_text(updated)
    except OSError:
        if synced != locked:
            lock.write_text(locked)
        raise
    print(f"套件版本已同步为 {version}。")
except (OSError, ValueError, KeyError, TypeError) as error:
    sys.exit(f"处理版本失败：{error}")
PYTHON
