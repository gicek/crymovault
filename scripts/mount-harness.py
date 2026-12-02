#!/usr/bin/env python3
"""CrymoMount stand-in for an application that does not know about the vault (see docs/MOUNT.md).

`write` issues ordinary file operations (append, atomic replace, truncate, hard link, fifo,
O_EXCL, locks, in-place and sparse writes) and records a manifest from the bytes it sent.
`read` only walks the target directory and compares path, size and SHA-256. Neither opens a
vault. Both refuse the home directory itself, any dot-directory directly under it (such as
`~/.crymovault` or `~/.ssh`) and `~/Library`, so a mistyped path cannot touch real configuration or
application data; the directory they are given is meant to be a temporary one.

`scripts/check-mount.py` (`make verify-mount`) runs it against a crymomount mount.
`python3 scripts/mount-harness.py self-check` runs write and read against a plain temporary
directory without mounting anything; it is not part of `make test`.
"""

import argparse
import base64
import fcntl
import hashlib
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

MANIFEST_VERSION = 1
INITIAL_SESSION_LINES = 32
CONTINUE_SESSION_LINES = 16
INITIAL_HISTORY = 40
SPARSE_SIZE = 65_536
CONTINUE_HISTORY = 20


def refuse_private(path: Path) -> None:
    """Refuse the home directory itself, a dot-directory directly under it and ~/Library:
    real configuration and application data are never a harness target."""
    resolved = path.resolve()
    home = Path.home().resolve()
    if resolved == home:
        raise SystemExit(f"refusing to touch {resolved}: the home directory is out of scope")
    if home not in resolved.parents:
        return
    top = resolved.relative_to(home).parts[0]
    if top.startswith(".") or top == "Library":
        raise SystemExit(f"refusing to touch {resolved}: private directories under the home directory are out of scope")


def manifest_inside(data_dir: Path, manifest: Path) -> bool:
    data = data_dir.resolve()
    target = manifest.resolve()
    return target == data or data in target.parents


def payload(label: str, n: int, width: int) -> bytes:
    digest = hashlib.sha256(f"{label}:{n}".encode()).hexdigest()
    text = (digest * ((width // len(digest)) + 1))[:width]
    return text.encode()


def session_line(index: int) -> bytes:
    body = payload("session", index, 80 + (index % 50))
    return f'{{"i":{index},"text":"{body.decode()}"}}\n'.encode()


def memory_block(index: int) -> bytes:
    return b"note " + payload("memory", index, 120) + b"\n"


def settings_bytes(version: int) -> bytes:
    document = {"n": version * 10, "theme": "ink", "version": version}
    return (json.dumps(document, sort_keys=True) + "\n").encode()


def history_bytes(index: int) -> bytes:
    return payload("history", index, 64 + (index % 200))


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(path.parent)


def append_bytes(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(path.parent)


def atomic_replace(path: Path, data: bytes) -> None:
    temporary = path.with_name(path.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    fsync_dir(path.parent)


def empty_tree() -> dict:
    return {
        "version": MANIFEST_VERSION,
        "files": {},
        "directories": [],
        "absent": [
            "draft.txt",
            "gone.txt",
            "settings/app.json.tmp",
            "pipe",
            "unlinked.txt",
        ],
    }


def load_manifest(path: Path) -> dict:
    document = json.loads(path.read_text())
    if document.get("version") != MANIFEST_VERSION:
        raise SystemExit(f"{path}: manifest version {document.get('version')} is not {MANIFEST_VERSION}")
    return document


def store_file(document: dict, relative: str, data: bytes) -> None:
    document["files"][relative] = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "b64": base64.b64encode(data).decode(),
    }


def file_bytes(document: dict, relative: str) -> bytes:
    return base64.b64decode(document["files"][relative]["b64"])


def save_manifest(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(document, indent=2, sort_keys=True) + "\n"
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(encoded)
    os.replace(temporary, path)


def ensure_dirs(root: Path, relative_dirs: list[str]) -> None:
    for relative in relative_dirs:
        path = root / relative
        path.mkdir(parents=True, exist_ok=True)
        fsync_dir(path)


def write_initial(root: Path, document: dict) -> None:
    directories = ["sessions", "memory", "settings", "history", "empty"]
    ensure_dirs(root, directories)
    document["directories"] = directories

    session = b"".join(session_line(i) for i in range(INITIAL_SESSION_LINES))
    append_bytes(root / "sessions" / "active.jsonl", session)
    store_file(document, "sessions/active.jsonl", session)

    memory = b"".join(memory_block(i) for i in range(4))
    append_bytes(root / "memory" / "notes.txt", memory)
    store_file(document, "memory/notes.txt", memory)

    settings = settings_bytes(1)
    atomic_replace(root / "settings" / "app.json", settings)
    store_file(document, "settings/app.json", settings)

    for index in range(INITIAL_HISTORY):
        relative = f"history/h{index:04d}"
        body = history_bytes(index)
        write_bytes(root / relative, body)
        store_file(document, relative, body)

    draft = root / "draft.txt"
    write_bytes(draft, b"draft-before-rename\n")
    renamed = root / "renamed.txt"
    os.replace(draft, renamed)
    fsync_dir(root)
    store_file(document, "renamed.txt", b"draft-before-rename\n")

    truncated = root / "truncated.bin"
    fd = os.open(truncated, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd, b"\x00" * 4096)
        os.fsync(fd)
        os.ftruncate(fd, 100)
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(root)
    store_file(document, "truncated.bin", b"\x00" * 100)

    gone = root / "gone.txt"
    write_bytes(gone, b"deleted\n")
    gone.unlink()
    fsync_dir(root)

    # POSIX beyond plain files (docs/MOUNT.md, POSIX semantics). A hard link: both names must read
    # the same bytes now and after a remount, and stay one entry (docs/FORMAT.md, entries and merging).
    os.link(root / "history" / "h0000", root / "history" / "link0000")
    store_file(document, "history/link0000", history_bytes(0))
    # Checked on the new name: a client may still show the old name's cached attributes.
    if os.stat(root / "history" / "link0000").st_nlink < 2:
        raise SystemExit("a hard link did not raise the link count")
    # A fifo exists while mounted; it is removed again here, so the manifest never lists it.
    os.mkfifo(root / "pipe")
    if not stat.S_ISFIFO(os.lstat(root / "pipe").st_mode):
        raise SystemExit("mkfifo did not make a fifo")
    os.unlink(root / "pipe")
    # O_EXCL: the second attempt must fail.
    fd = os.open(root / "excl.txt", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        os.write(fd, b"exclusive\n")
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.close(os.open(root / "excl.txt", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))
        raise SystemExit("O_EXCL did not refuse an existing file")
    except FileExistsError:
        pass
    store_file(document, "excl.txt", b"exclusive\n")
    # Writing on after the name is gone; a lock around an append; atime and mtime set apart.
    with open(root / "unlinked.txt", "w") as fh:
        fh.write("keep")
        fh.flush()
        os.unlink(root / "unlinked.txt")
        fh.write("more")
    with open(root / "memory" / "notes.txt", "ab") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.write(b"locked line\n")
        fh.flush()
        os.fsync(fh.fileno())
        fcntl.flock(fh, fcntl.LOCK_UN)
    store_file(document, "memory/notes.txt", memory + b"locked line\n")
    os.utime(root / "excl.txt", ns=(1_600_000_000_000_000_000, 1_650_000_000_000_000_000))
    st = os.stat(root / "excl.txt")
    if (st.st_atime_ns, st.st_mtime_ns) != (1_600_000_000_000_000_000, 1_650_000_000_000_000_000):
        raise SystemExit(f"atime / mtime were not set apart: {st.st_atime_ns} {st.st_mtime_ns}")

    # A file that `continue` overwrites in place (a database page, not a rewrite).
    inplace = bytes((i * 7) % 251 for i in range(1 << 20))
    write_bytes(root / "inplace.bin", inplace)
    store_file(document, "inplace.bin", inplace)

    # A sparse file: a few bytes, then extended with ftruncate. The hole reads as zeros.
    sparse = root / "sparse.bin"
    fd = os.open(sparse, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd, b"abc")
        os.fsync(fd)
        os.ftruncate(fd, SPARSE_SIZE)
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(root)
    store_file(document, "sparse.bin", b"abc" + b"\x00" * (SPARSE_SIZE - 3))


def overwrite_at(path: Path, offset: int, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY)
    try:
        os.pwrite(fd, data, offset)
        os.fsync(fd)
    finally:
        os.close(fd)


def write_continue(root: Path, document: dict) -> None:
    start = INITIAL_SESSION_LINES
    extra = b"".join(session_line(i) for i in range(start, start + CONTINUE_SESSION_LINES))
    append_bytes(root / "sessions" / "active.jsonl", extra)
    store_file(document, "sessions/active.jsonl", file_bytes(document, "sessions/active.jsonl") + extra)

    extra_memory = memory_block(4)
    append_bytes(root / "memory" / "notes.txt", extra_memory)
    store_file(document, "memory/notes.txt", file_bytes(document, "memory/notes.txt") + extra_memory)

    settings = settings_bytes(2)
    atomic_replace(root / "settings" / "app.json", settings)
    store_file(document, "settings/app.json", settings)

    for index in range(INITIAL_HISTORY, INITIAL_HISTORY + CONTINUE_HISTORY):
        relative = f"history/h{index:04d}"
        body = history_bytes(index)
        write_bytes(root / relative, body)
        store_file(document, relative, body)

    # In-place overwrites of a file that is already in the vault: the middle and the last bytes.
    inplace = bytearray(file_bytes(document, "inplace.bin"))
    middle, tail = b"\x5a" * 1000, b"\xa5" * 100
    overwrite_at(root / "inplace.bin", 500_000, middle)
    inplace[500_000 : 500_000 + len(middle)] = middle
    overwrite_at(root / "inplace.bin", len(inplace) - len(tail), tail)
    inplace[len(inplace) - len(tail) :] = tail
    store_file(document, "inplace.bin", bytes(inplace))

    # Shrink the sparse file, then write past the cut.
    fd = os.open(root / "sparse.bin", os.O_WRONLY)
    try:
        os.ftruncate(fd, 1000)
        os.pwrite(fd, b"\x11" * 2000, 1000)
        os.fsync(fd)
    finally:
        os.close(fd)
    store_file(document, "sparse.bin", b"abc" + b"\x00" * 997 + b"\x11" * 2000)


def write_tree(root: Path, manifest: Path, phase: str) -> None:
    refuse_private(root)
    refuse_private(manifest)
    if manifest_inside(root, manifest):
        raise SystemExit("manifest must stay outside the data directory")
    if not root.is_dir():
        raise SystemExit(f"{root} is not a directory")

    if phase == "initial":
        if manifest.exists():
            raise SystemExit(f"{manifest} already exists; use --phase continue")
        existing = [p.relative_to(root).as_posix() for p in root.rglob("*")]
        if existing:
            raise SystemExit(f"{root} is not empty")
        document = empty_tree()
        write_initial(root, document)
    elif phase == "continue":
        if not manifest.is_file():
            raise SystemExit(f"{manifest} is missing; run --phase initial first")
        document = load_manifest(manifest)
        write_continue(root, document)
    else:
        raise SystemExit(f"unknown phase {phase}")

    save_manifest(manifest, document)
    print(f"mount-harness write: ok ({phase}, {len(document['files'])} files)", flush=True)


def snapshot(root: Path) -> tuple[dict[str, tuple[str, int]], set[str]]:
    files: dict[str, tuple[str, int]] = {}
    directories: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        relative_dir = current.relative_to(root).as_posix()
        if relative_dir != ".":
            directories.add(relative_dir)
        for name in dirnames:
            child = current / name
            if child.is_symlink():
                raise SystemExit(f"unexpected symlink directory: {child.relative_to(root).as_posix()}")
        for name in filenames:
            # macOS keeps extended attributes beside files as `._name` over NFSv3 and writes
            # `.DS_Store` for Finder; neither is the program's data.
            if name.startswith("._") or name == ".DS_Store":
                continue
            path = current / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                raise SystemExit(f"unexpected symlink: {relative}")
            data = path.read_bytes()
            files[relative] = (hashlib.sha256(data).hexdigest(), len(data))
    return files, directories


def read_tree(root: Path, manifest: Path, *, report: bool = True) -> int:
    refuse_private(root)
    refuse_private(manifest)
    if manifest_inside(root, manifest):
        raise SystemExit("manifest must stay outside the data directory")
    if not root.is_dir():
        print(f"{root} is not a directory", file=sys.stderr)
        return 1
    document = load_manifest(manifest)
    for relative, entry in document["files"].items():
        body = base64.b64decode(entry["b64"])
        digest = hashlib.sha256(body).hexdigest()
        if digest != entry["sha256"] or len(body) != entry["size"]:
            print(f"manifest inconsistent: {relative}", file=sys.stderr)
            return 1

    found, directories = snapshot(root)
    problems: list[str] = []
    expected = document["files"]
    for relative, entry in sorted(expected.items()):
        actual = found.get(relative)
        if actual is None:
            problems.append(f"missing {relative}")
            continue
        digest, size = actual
        if size != entry["size"] or digest != entry["sha256"]:
            problems.append(f"mismatch {relative}")
    for relative in sorted(set(found) - set(expected)):
        problems.append(f"extra file {relative}")
    # The hard link made in the write phase is still a hard link: two names of one entry on
    # every mount after the one that made it. Only the link count is compared.
    holder, alias = root / "history" / "h0000", root / "history" / "link0000"
    if holder.exists() and alias.exists():
        a, b = os.stat(holder), os.stat(alias)
        if a.st_nlink < 2 or b.st_nlink < 2:
            problems.append(f"history/link0000 is no longer a hard link of history/h0000 (nlink {a.st_nlink}/{b.st_nlink})")
    expected_dirs = set(document["directories"])
    for relative in sorted(expected_dirs - directories):
        problems.append(f"missing directory {relative}")
    for relative in sorted(directories - expected_dirs):
        problems.append(f"extra directory {relative}")
    for relative in document["absent"]:
        if (root / relative).exists() or (root / relative).is_symlink():
            problems.append(f"still present {relative}")

    if problems:
        if report:
            for line in problems[:20]:
                print(line, file=sys.stderr)
            if len(problems) > 20:
                print(f"... {len(problems) - 20} more", file=sys.stderr)
            print(f"mount-harness read: failed ({len(problems)})", file=sys.stderr)
        return 1
    print(f"mount-harness read: ok ({len(found)} files)", flush=True)
    return 0


def self_check() -> None:
    with tempfile.TemporaryDirectory(prefix="cmvlt-mount-harness-") as temporary:
        root = Path(temporary)
        data = root / "data"
        manifest = root / "expected.json"
        data.mkdir()
        write_tree(data, manifest, "initial")
        if read_tree(data, manifest) != 0:
            raise SystemExit("self-check: initial read failed")
        write_tree(data, manifest, "continue")
        if read_tree(data, manifest) != 0:
            raise SystemExit("self-check: continue read failed")

        notes = data / "memory" / "notes.txt"
        original = notes.read_bytes()
        notes.write_bytes(original[:-1] + bytes([(original[-1] + 1) % 256]))
        if read_tree(data, manifest, report=False) == 0:
            raise SystemExit("self-check: corrupted file was accepted")
        print("mount-harness self-check: corrupted file rejected", flush=True)
        notes.write_bytes(original)
        if read_tree(data, manifest) != 0:
            raise SystemExit("self-check: restored file did not match")

        extra = data / "extra.txt"
        extra.write_bytes(b"extra\n")
        if read_tree(data, manifest, report=False) == 0:
            raise SystemExit("self-check: extra file was accepted")
        print("mount-harness self-check: extra file rejected", flush=True)
        extra.unlink()

        try:
            write_tree(data, data / "inside.json", "initial")
        except SystemExit as error:
            if "outside" not in str(error):
                raise
        else:
            raise SystemExit("self-check: manifest inside the data directory was accepted")

        for private in (Path.home(), Path.home() / ".crymovault", Path.home() / ".ssh" / "keys", Path.home() / "Library"):
            try:
                refuse_private(private)
            except SystemExit:
                pass
            else:
                raise SystemExit(f"self-check: {private} was not refused")
        refuse_private(Path(temporary))
    print("mount-harness self-check: ok")


def main() -> None:
    parser = argparse.ArgumentParser(description="CrymoMount stand-in for an application that does not know about the vault")
    sub = parser.add_subparsers(dest="command", required=True)

    write = sub.add_parser("write", help="issue the application workload and write a manifest outside the directory")
    write.add_argument("--dir", required=True, type=Path)
    write.add_argument("--manifest", required=True, type=Path)
    write.add_argument("--phase", choices=("initial", "continue"), default="initial")

    read = sub.add_parser("read", help="read only the directory and compare it with the manifest")
    read.add_argument("--dir", required=True, type=Path)
    read.add_argument("--manifest", required=True, type=Path)

    sub.add_parser("self-check", help="run write and read against a plain temporary directory (no mount)")

    args = parser.parse_args()
    if args.command == "write":
        write_tree(args.dir, args.manifest, args.phase)
    elif args.command == "read":
        raise SystemExit(read_tree(args.dir, args.manifest))
    elif args.command == "self-check":
        self_check()


if __name__ == "__main__":
    main()
