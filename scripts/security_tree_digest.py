#!/usr/bin/env python3
"""Compute a bounded, no-follow digest of security-relevant source files."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import sys


ROOT_DIRS = (
    ".cargo",
    ".lattice",
    "bays",
    "config",
    "crates",
    "docs",
    "gates",
    "layouts",
    "manifests",
    "model-evals",
    "runbooks",
    "schemas",
    "scripts",
    "spike",
)
EXCLUDED_DIR_NAMES = {".git", "target", "receipts", "__pycache__"}
MAX_FILES = 100_000
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 200_000
MAX_DEPTH = 64

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
FILE_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK


def _read_regular_file(parent_fd: int, name: str, relative: str) -> bytes:
    fd = os.open(name, FILE_FLAGS, dir_fd=parent_fd)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise RuntimeError(f"security tree entry is not a regular file: {relative}")
        if before.st_size > MAX_FILE_BYTES:
            raise RuntimeError(
                f"security tree file exceeds {MAX_FILE_BYTES} bytes: {relative}"
            )
        chunks: list[bytes] = []
        remaining = MAX_FILE_BYTES + 1
        while remaining:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        contents = b"".join(chunks)
        if len(contents) > MAX_FILE_BYTES:
            raise RuntimeError(
                f"security tree file exceeds {MAX_FILE_BYTES} bytes: {relative}"
            )
        after = os.fstat(fd)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, field) != getattr(after, field) for field in stable_fields):
            raise RuntimeError(f"security tree file changed while hashing: {relative}")
        if len(contents) != after.st_size:
            raise RuntimeError(f"security tree file size changed while hashing: {relative}")
        return contents
    finally:
        os.close(fd)


def _collect_dir(
    dir_fd: int,
    prefix: str,
    records: list[tuple[str, bytes]],
    total_bytes: list[int],
    entry_count: list[int],
    depth: int,
) -> None:
    before = os.fstat(dir_fd)
    names = sorted(os.listdir(dir_fd))
    for name in names:
        entry_count[0] += 1
        if entry_count[0] > MAX_ENTRIES:
            raise RuntimeError(
                f"security tree exceeds the {MAX_ENTRIES}-entry limit"
            )
        relative = f"{prefix}/{name}" if prefix else name
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if stat.S_ISLNK(info.st_mode):
            raise RuntimeError(f"refusing symlink in security tree: {relative}")
        if stat.S_ISDIR(info.st_mode):
            if name in EXCLUDED_DIR_NAMES:
                continue
            if depth >= MAX_DEPTH:
                raise RuntimeError(
                    f"security tree exceeds the {MAX_DEPTH}-directory depth limit: {relative}"
                )
            child_fd = os.open(name, DIR_FLAGS, dir_fd=dir_fd)
            try:
                _collect_dir(
                    child_fd,
                    relative,
                    records,
                    total_bytes,
                    entry_count,
                    depth + 1,
                )
            finally:
                os.close(child_fd)
            continue
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError(f"security tree entry is not regular: {relative}")
        contents = _read_regular_file(dir_fd, name, relative)
        total_bytes[0] += len(contents)
        if total_bytes[0] > MAX_TOTAL_BYTES:
            raise RuntimeError(
                f"security tree exceeds the {MAX_TOTAL_BYTES}-byte total limit"
            )
        records.append((relative, contents))
        if len(records) > MAX_FILES:
            raise RuntimeError(f"security tree exceeds the {MAX_FILES}-file limit")
    after_names = sorted(os.listdir(dir_fd))
    after = os.fstat(dir_fd)
    stable_fields = ("st_dev", "st_ino", "st_mtime_ns", "st_ctime_ns")
    if names != after_names or any(
        getattr(before, field) != getattr(after, field) for field in stable_fields
    ):
        raise RuntimeError(f"security tree directory changed while hashing: {prefix}")


def security_records(root: Path) -> list[tuple[str, bytes]]:
    root_fd = os.open(root, DIR_FLAGS)
    try:
        records: list[tuple[str, bytes]] = []
        total_bytes = [0]
        entry_count = [0]
        root_before = os.fstat(root_fd)
        names = sorted(os.listdir(root_fd))
        name_set = set(names)

        for name in names:
            entry_count[0] += 1
            if entry_count[0] > MAX_ENTRIES:
                raise RuntimeError(
                    f"security tree exceeds the {MAX_ENTRIES}-entry limit"
                )
            info = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                raise RuntimeError(f"refusing symlink in security tree: {name}")
            if stat.S_ISREG(info.st_mode):
                contents = _read_regular_file(root_fd, name, name)
                total_bytes[0] += len(contents)
                if total_bytes[0] > MAX_TOTAL_BYTES:
                    raise RuntimeError(
                        f"security tree exceeds the {MAX_TOTAL_BYTES}-byte total limit"
                    )
                records.append((name, contents))
            elif not stat.S_ISDIR(info.st_mode):
                raise RuntimeError(f"security tree entry is not regular: {name}")

        for name in ROOT_DIRS:
            if name not in name_set:
                continue
            info = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise RuntimeError(f"security root is not a real directory: {name}")
            child_fd = os.open(name, DIR_FLAGS, dir_fd=root_fd)
            try:
                _collect_dir(
                    child_fd,
                    name,
                    records,
                    total_bytes,
                    entry_count,
                    0,
                )
            finally:
                os.close(child_fd)

        root_after_names = sorted(os.listdir(root_fd))
        root_after = os.fstat(root_fd)
        stable_fields = ("st_dev", "st_ino", "st_mtime_ns", "st_ctime_ns")
        if names != root_after_names or any(
            getattr(root_before, field) != getattr(root_after, field)
            for field in stable_fields
        ):
            raise RuntimeError("security tree root changed while hashing")
        if len(records) > MAX_FILES:
            raise RuntimeError(f"security tree exceeds the {MAX_FILES}-file limit")
        return sorted(records, key=lambda record: record[0])
    finally:
        os.close(root_fd)


def digest_tree(root: Path) -> str:
    digest = hashlib.sha256()
    for relative_text, contents in security_records(root):
        relative = relative_text.encode("utf-8")
        digest.update(b"file\0")
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(len(contents).to_bytes(8, "big"))
        digest.update(contents)
    return digest.hexdigest()


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent.parent)
    try:
        root = Path(os.path.abspath(root))
        print(digest_tree(root))
    except (OSError, RuntimeError, UnicodeError, ValueError) as error:
        print(f"security-tree-digest: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
