"""The native scanner: files, archives and directory trees, bounded.

Everything here is in memory (or in a temporary directory the repository
fetcher owns and deletes). Limits are checked BEFORE reading: an archive's
declared sizes, its compression ratio, the member count and the nesting
depth. Whatever is skipped is counted by reason, so "0 secrets" can be told
apart from "nothing was read".
"""
from __future__ import annotations

import dataclasses
import gzip
import io
import os
import tarfile
import zipfile
from collections import Counter
from pathlib import Path

from .rules import Hit, scan_text


@dataclasses.dataclass(frozen=True)
class Limits:
    max_total_bytes: int = 200 * 1024 * 1024     # uncompressed bytes read, all files
    max_file_bytes: int = 2 * 1024 * 1024        # one file (larger ones are skipped)
    max_members: int = 20_000                    # files in one archive / tree
    max_ratio: int = 100                         # uncompressed / compressed
    max_depth: int = 1                           # archives inside the upload: one level


@dataclasses.dataclass
class Located:
    hit: Hit
    path: str
    archive_member: str | None = None


@dataclasses.dataclass
class Outcome:
    hits: list[Located] = dataclasses.field(default_factory=list)
    files_scanned: int = 0
    bytes_scanned: int = 0
    skipped: Counter = dataclasses.field(default_factory=Counter)
    stopped: str | None = None

    def skip(self, reason: str) -> None:
        self.skipped[reason] += 1


SKIP_DIRS = {".git", "node_modules", ".hg", ".svn", "__pycache__", ".venv", "venv"}


def _kind(data: bytes) -> str:
    if data[:4] == b"PK\x03\x04":
        return "zip"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    return "file"


class _Scan:
    def __init__(self, limits: Limits) -> None:
        self.limits = limits
        self.out = Outcome()
        self.read = 0

    def _budget(self, size: int) -> bool:
        if self.read + size > self.limits.max_total_bytes:
            self.out.skip("total size limit")
            self.out.stopped = "total size limit"
            return False
        return True

    def blob(self, path: str, data: bytes, depth: int, member: str | None) -> None:
        kind = _kind(data)
        if kind != "file":
            if depth > self.limits.max_depth:
                self.out.skip("nested archive beyond depth limit")
                return
            try:
                if kind == "zip":
                    self.zip(path, data, depth + 1)
                elif kind == "gzip":
                    self.gzip(path, data, depth + 1)
                else:
                    self.tar(path, io.BytesIO(data), depth + 1, None)
            except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError):
                self.out.skip("unreadable archive")
            return
        self.text(path, data, member)

    def text(self, path: str, data: bytes, member: str | None) -> None:
        if b"\x00" in data[:8192]:
            self.out.skip("binary file")
            return
        self.out.files_scanned += 1
        self.out.bytes_scanned += len(data)
        content = data.decode("utf-8", errors="replace")
        for hit in scan_text(content, filename=member or path):
            self.out.hits.append(Located(hit, member or path, path if member else None))

    def zip(self, path: str, data: bytes, depth: int) -> None:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            for count, info in enumerate(infos):
                if self.out.stopped:
                    return
                if count >= self.limits.max_members:
                    self.out.skip("member count limit")
                    self.out.stopped = "member count limit"
                    return
                if _ignored(info.filename):
                    continue
                if info.file_size > self.limits.max_file_bytes:
                    self.out.skip("file larger than the per-file limit")
                    continue
                if info.compress_size and info.file_size / max(info.compress_size, 1) > self.limits.max_ratio:
                    self.out.skip("compression ratio limit")
                    continue
                if not self._budget(info.file_size):
                    return
                with zf.open(info) as fh:
                    blob = fh.read(self.limits.max_file_bytes + 1)
                if len(blob) > self.limits.max_file_bytes:      # lying header
                    self.out.skip("file larger than the per-file limit")
                    continue
                self.read += len(blob)
                self.blob(path, blob, depth, info.filename)

    def gzip(self, path: str, data: bytes, depth: int) -> None:
        cap = min(self.limits.max_total_bytes - self.read, len(data) * self.limits.max_ratio)
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            inner = gz.read(cap + 1)
        if len(inner) > cap:
            self.out.skip("compression ratio limit")
            return
        if len(inner) > 262 and inner[257:262] == b"ustar":
            self.tar(path, io.BytesIO(inner), depth, len(data))
            return
        if len(inner) > self.limits.max_file_bytes:
            self.out.skip("file larger than the per-file limit")
            return
        self.read += len(inner)
        name = path[:-3] if path.endswith(".gz") else path
        self.blob(path, inner, depth, name.rsplit("/", 1)[-1])

    def tar(self, path: str, fileobj: io.BytesIO, depth: int, compressed: int | None) -> None:
        with tarfile.open(fileobj=fileobj, mode="r:") as tf:
            count = 0
            for info in tf:
                if self.out.stopped:
                    return
                if not info.isfile():
                    continue
                count += 1
                if count > self.limits.max_members:
                    self.out.skip("member count limit")
                    self.out.stopped = "member count limit"
                    return
                if _ignored(info.name):
                    continue
                if info.size > self.limits.max_file_bytes:
                    self.out.skip("file larger than the per-file limit")
                    continue
                if not self._budget(info.size):
                    return
                fh = tf.extractfile(info)
                if fh is None:
                    continue
                blob = fh.read(self.limits.max_file_bytes + 1)
                self.read += len(blob)
                self.blob(path, blob, depth, info.name)


def _ignored(name: str) -> bool:
    parts = name.replace("\\", "/").split("/")
    return any(p in SKIP_DIRS for p in parts[:-1])


def scan_bytes(name: str, data: bytes, limits: Limits | None = None) -> Outcome:
    """One uploaded file or archive."""
    scan = _Scan(limits or Limits())
    if len(data) > scan.limits.max_total_bytes:
        scan.out.skip("total size limit")
        scan.out.stopped = "total size limit"
        return scan.out
    kind = _kind(data)
    if kind == "file" and len(data) > scan.limits.max_file_bytes:
        scan.out.skip("file larger than the per-file limit")
        return scan.out
    scan.read = len(data) if kind == "file" else 0
    scan.blob(name or "upload", data, 0, None)
    return scan.out


def scan_tree(root: str | os.PathLike, limits: Limits | None = None) -> Outcome:
    """A checked-out directory (git mode). Symlinks are not followed."""
    scan = _Scan(limits or Limits())
    base = Path(root)
    count = 0
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            if scan.out.stopped:
                return scan.out
            full = Path(dirpath) / fname
            if full.is_symlink() or not full.is_file():
                continue
            count += 1
            if count > scan.limits.max_members:
                scan.out.skip("member count limit")
                scan.out.stopped = "member count limit"
                return scan.out
            size = full.stat().st_size
            if size > scan.limits.max_file_bytes:
                scan.out.skip("file larger than the per-file limit")
                continue
            if not scan._budget(size):
                return scan.out
            data = full.read_bytes()
            scan.read += len(data)
            rel = full.relative_to(base).as_posix()
            if _kind(data) != "file":
                scan.out.skip("archive inside a repository (not expanded)")
                continue
            scan.text(rel, data, None)
    return scan.out
