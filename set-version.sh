#!/usr/bin/env bash
set -euo pipefail

# 读取或更新套件版本，需要 Python 3.11 或更高版本。
if [[ $# -ne 1 ]]; then
  echo "用法：$0 <版本> | --print | --check" >&2
  exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")"
python3 - "$1" <<'PYTHON'
"""以 backend/pyproject.toml 为准，同步套件锁定版本和发布运行名称。"""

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

    check = sys.argv[1] == "--check"
    version = package["version"] if check else sys.argv[1]
    normalized = lock_version(version)
    name = re.escape(package["name"])
    locked = lock.read_text()
    updated = replace_version(original, r"^\[project\][^\n]*\n", version)
    synced = replace_version(locked, rf'^\[\[package\]\]\nname = "{name}"\n', normalized)
    # Actions 在任务启动前确定运行名称，需在设置版本时同步。
    workflow = Path(".github/workflows/publish-image.yml")
    source = workflow.read_text()
    title, count = re.subn(
        r"^(run-name: Publish veydeck/packet:)[^\s]+$",
        lambda m: m[1] + version, source, flags=re.MULTILINE,
    )
    if count != 1:
        raise ValueError(f"无法唯一定位 {workflow} 中的 run-name")
    pending = {manifest: (original, updated), lock: (locked, synced), workflow: (source, title)}
    if check:
        for path, (before, after) in pending.items():
            if before != after:
                raise ValueError(f"{path} 与套件版本 {version} 不一致，请运行 ./set-version.sh {version}")
        print(version)
        sys.exit(0)

    written = []
    try:
        for path, (before, after) in pending.items():
            if before != after:
                written.append(path)
                path.write_text(after)
    except OSError:
        for path in written:
            if path.read_text() != pending[path][0]:
                path.write_text(pending[path][0])
        raise
    print(f"套件版本已同步为 {version}。")
except (OSError, ValueError, KeyError, TypeError) as error:
    sys.exit(f"处理版本失败：{error}")
PYTHON
