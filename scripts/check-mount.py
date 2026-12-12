#!/usr/bin/env python3
"""CrymoMount integration check: migrate a temp directory, run mount-harness on a crymomount mount (its own
NFSv3 server and macOS's NFS client), and protect / mount / unprotect a temp directory end to
end.

Run by `make verify-mount`; not part of `make test`. Needs macOS and a built `cmvlt` / `crymomount` (release, or `CRYMOMOUNT_TARGET`
pointing at a debug directory).
"""

import errno
import glob
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.environ.get("CRYMOMOUNT_TARGET", os.path.join(REPO, "target", "release"))
CMVLT = os.path.join(TARGET, "cmvlt")
CRYMOMOUNT = os.path.join(TARGET, "crymomount")
HARNESS = os.path.join(REPO, "scripts", "mount-harness.py")
ENV = dict(os.environ, CMV_PASSWORD="pw")


def run(args, **kwargs):
    result = subprocess.run(args, env=ENV, text=True, **kwargs)
    if result.returncode != 0:
        raise SystemExit(f"{' '.join(args)} failed ({result.returncode})")
    return result


def mounted(path):
    needle = f" on {os.path.realpath(path)} "
    result = subprocess.run(["mount"], capture_output=True, text=True)
    return needle in result.stdout


def start_mount(vault, state, cache, mountpoint):
    mountpoint = os.path.realpath(mountpoint)
    proc = subprocess.Popen(
        [CRYMOMOUNT, "-v", vault, "--state", state, "--cache", cache, "--not-synced", "mount", mountpoint],
        env=ENV,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    for _ in range(100):
        if proc.poll() is not None:
            raise SystemExit(f"crymomount exited before mounting:\n{proc.stderr.read()}")
        if mounted(mountpoint):
            return proc, mountpoint
        time.sleep(0.1)
    raise SystemExit("timed out waiting for the mount")


def stop_mount(proc, mountpoint, force=False):
    mountpoint = os.path.realpath(mountpoint)
    if proc.poll() is None:
        if force:
            subprocess.run(["umount", "-f", mountpoint], check=False, capture_output=True)
        else:
            subprocess.run(["umount", mountpoint], check=False, capture_output=True)
            if mounted(mountpoint):
                subprocess.run(["umount", "-f", mountpoint], check=False, capture_output=True)
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    err = proc.stderr.read() if proc.stderr is not None else ""
    deadline = time.time() + 5
    while mounted(mountpoint) and time.time() < deadline:
        subprocess.run(["umount", "-f", mountpoint], check=False, capture_output=True)
        time.sleep(0.1)
    if mounted(mountpoint):
        raise SystemExit(f"still mounted: {mountpoint}\n{err}")
    time.sleep(0.3)


def wait_for(condition, what, proc=None, seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return
        if proc is not None and proc.poll() is not None:
            raise SystemExit(f"crymomount exited while waiting for {what}:\n{proc.stdout.read()}\n{proc.stderr.read()}")
        time.sleep(0.1)
    raise SystemExit(f"timed out waiting for {what}")


def tree(root):
    """Relative path -> (kind, SHA-256 or symlink target, mode, mtime in ms)."""
    found = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            # Finder's .DS_Store and the `._name` AppleDouble files macOS keeps for extended
            # attributes over NFSv3 are not the directory's data.
            if name == ".DS_Store" or name.startswith("._"):
                continue
            path = os.path.join(dirpath, name)
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                value = ("link", os.readlink(path), None)
            elif stat.S_ISDIR(st.st_mode):
                value = ("dir", None, stat.S_IMODE(st.st_mode))
            else:
                with open(path, "rb") as fh:
                    value = ("file", hashlib.sha256(fh.read()).hexdigest(), stat.S_IMODE(st.st_mode))
            found[os.path.relpath(path, root)] = (*value, st.st_mtime_ns // 1_000_000)
    return found


def check_protect(root):
    """protect -> mount -> unprotect with HOME in the temp directory (never the real ~/.crymovault)."""
    home = os.path.join(root, "home")
    os.mkdir(home)
    env = dict(ENV, HOME=home)
    vaults = os.path.join(home, "Library", "Application Support", "CrymoVault", "Vaults")

    def crymomount(*args, check=True):
        result = subprocess.run([CRYMOMOUNT, *args], env=env, text=True, capture_output=True, stdin=subprocess.DEVNULL)
        if check and result.returncode != 0:
            raise SystemExit(f"crymomount {' '.join(args)} failed:\n{result.stdout}\n{result.stderr}")
        return result

    def background(*args):
        return subprocess.Popen(
            [CRYMOMOUNT, *args], env=env, text=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )

    data = os.path.realpath(os.path.join(root, "AppData"))
    os.makedirs(os.path.join(data, "sessions"))
    os.makedirs(os.path.join(data, "history"))
    os.makedirs(os.path.join(data, "empty"))
    with open(os.path.join(data, "sessions", "active.jsonl"), "w") as fh:
        fh.write("".join(f'{{"n": {n}}}\n' for n in range(500)))
    for n in range(300):
        with open(os.path.join(data, "history", f"h{n:04d}"), "w") as fh:
            fh.write(f"history {n}\n")
    with open(os.path.join(data, "big.bin"), "wb") as fh:
        fh.write(os.urandom(9 << 20))
    with open(os.path.join(data, ".DS_Store"), "wb") as fh:
        fh.write(b"finder")
    # Symlinks (relative, absolute, to a directory), modes, and old modification times.
    os.symlink("sessions/active.jsonl", os.path.join(data, "latest"))
    os.symlink("/nonexistent/elsewhere", os.path.join(data, "absolute"))
    os.symlink("history", os.path.join(data, "history-link"))
    with open(os.path.join(data, "run.sh"), "w") as fh:
        fh.write("#!/bin/sh\necho hi\n")
    os.chmod(os.path.join(data, "run.sh"), 0o750)
    os.utime(os.path.join(data, "run.sh"), ns=(1_600_000_000_123_000_000, 1_600_000_000_123_000_000))
    os.chmod(os.path.join(data, "sessions"), 0o700)
    os.utime(os.path.join(data, "sessions"), ns=(1_500_000_000_000_000_000, 1_500_000_000_000_000_000))
    expected = tree(data)
    dir_mode = stat.S_IMODE(os.stat(data).st_mode)

    # Refused before anything is created: a socket, and no way to confirm the recovery key.
    import socket
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(os.path.join(data, "sock"))
    if crymomount("protect", data, "--recovery-key-out", os.path.join(root, "k0"), check=False).returncode == 0:
        raise SystemExit("protect accepted a socket")
    sock.close()
    os.remove(os.path.join(data, "sock"))
    if crymomount("protect", data, check=False).returncode == 0:
        raise SystemExit("protect ran without a terminal or --recovery-key-out")
    if glob.glob(os.path.join(vaults, "*")) or os.path.exists(os.path.join(root, "k0")):
        raise SystemExit("a refused protect created something")

    key = os.path.join(root, "recovery.txt")
    proc = background("protect", data, "--recovery-key-out", key)
    started = [(proc, data)]
    try:
        wait_for(lambda: mounted(data) and not glob.glob(data + ".crymo-backup-*"), "protect to finish", proc)
        got = tree(data)
        if got != expected:
            diff = {k: (expected.get(k), got.get(k)) for k in set(expected) | set(got) if expected.get(k) != got.get(k)}
            raise SystemExit(f"the protected directory does not match the original: {diff}")
        if len(glob.glob(os.path.join(vaults, "AppData-*"))) != 1 or not os.path.getsize(key):
            raise SystemExit("protect did not create one vault and the recovery key file")
        with open(os.path.join(data, "sessions", "active.jsonl"), "a") as fh:
            fh.write('{"n": "after"}\n')
        # Through the mount: a new symlink, chmod, utime, and a rename over an existing file.
        os.symlink("run.sh", os.path.join(data, "run-link"))
        os.chmod(os.path.join(data, "big.bin"), 0o600)
        os.utime(os.path.join(data, "big.bin"), ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
        with open(os.path.join(data, "run.sh.tmp"), "w") as fh:
            fh.write("#!/bin/sh\necho replaced\n")
        os.rename(os.path.join(data, "run.sh.tmp"), os.path.join(data, "run.sh"))
        stop_mount(proc, data)
        started.clear()
        if os.listdir(data):
            raise SystemExit("the unmounted directory is not empty")
        if stat.S_IMODE(os.stat(data).st_mode) != 0o555:
            raise SystemExit("the unmounted directory is not read-only")
        try:
            open(os.path.join(data, "plaintext.txt"), "w").close()
            raise SystemExit("a program could write into the unmounted directory")
        except PermissionError:
            pass
        if crymomount("protect", data, "--recovery-key-out", os.path.join(root, "k1"), check=False).returncode == 0:
            raise SystemExit("protect ran twice")

        proc = background("mount", data)
        started.append((proc, data))
        wait_for(lambda: mounted(data), "mount", proc)
        expected = tree(data)
        if expected["run-link"][:2] != ("link", "run.sh") or expected["big.bin"][2:] != (0o600, 1_700_000_000_000):
            raise SystemExit(f"changes made through the mount were lost: {expected['run-link']} {expected['big.bin']}")
        with open(os.path.join(data, "run.sh")) as fh:
            if fh.read() != "#!/bin/sh\necho replaced\n":
                raise SystemExit("the rename over run.sh was lost")
        stop_mount(proc, data)
        started.clear()

        crymomount("unprotect", data)
        with open(os.path.join(data, "sessions", "active.jsonl")) as fh:
            if not fh.read().endswith('{"n": "after"}\n'):
                raise SystemExit("a line appended through the mount was lost")
        got = tree(data)
        if mounted(data) or got != expected:
            diff = {k: (expected.get(k), got.get(k)) for k in set(expected) | set(got) if expected.get(k) != got.get(k)}
            raise SystemExit(f"unprotect did not restore the directory: {diff}")
        if stat.S_IMODE(os.stat(data).st_mode) != dir_mode:
            raise SystemExit("unprotect did not restore the directory's mode")
        # The stable lock inode remains usable by existing waiters. No state or vault remains.
        states = [name for name in os.listdir(os.path.join(home, ".crymovault"))
                  if name.endswith((".cbor", ".mount", ".migrate", ".pages")) and name != "mounts.cbor"]
        if os.listdir(vaults) or states:
            raise SystemExit("unprotect left the vault or its state")
        if crymomount("mount", data, check=False).returncode == 0:
            raise SystemExit("mount accepted an unprotected directory")

        empty = os.path.realpath(os.path.join(root, "Empty"))
        os.mkdir(empty)
        proc = background("protect", empty, "--recovery-key-out", os.path.join(root, "k2"))
        started.append((proc, empty))
        wait_for(lambda: mounted(empty), "protect of an empty directory", proc)
        with open(os.path.join(empty, "new.txt"), "w") as fh:
            fh.write("new\n")
        stop_mount(proc, empty)
        started.clear()
        crymomount("unprotect", empty)
        with open(os.path.join(empty, "new.txt")) as fh:
            if fh.read() != "new\n":
                raise SystemExit("unprotect lost a file written through the mount")
        print(f"protect / mount / unprotect: ok ({sum(1 for v in expected.values() if v[0] == 'file')} files)")
    finally:
        for proc, point in reversed(started):
            stop_mount(proc, point, force=True)


def check_recover(root):
    """protect whose check does not finish, and protect killed with the mount up: both resume."""
    home = os.path.join(root, "home-recover")
    os.mkdir(home)
    env = dict(ENV, HOME=home)

    def crymomount(*args, check=True, extra=None):
        result = subprocess.run(
            [CRYMOMOUNT, *args],
            env=dict(env, **(extra or {})),
            text=True,
            capture_output=True,
            stdin=subprocess.DEVNULL,
        )
        if check and result.returncode != 0:
            raise SystemExit(f"crymomount {' '.join(args)} failed:\n{result.stdout}\n{result.stderr}")
        return result

    def background(*args, extra=None):
        return subprocess.Popen(
            [CRYMOMOUNT, *args],
            env=dict(env, **(extra or {})),
            text=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def fill(name, read_only=False):
        data = os.path.realpath(os.path.join(root, name))
        os.makedirs(os.path.join(data, "nested"))
        for n in range(20):
            with open(os.path.join(data, "nested", f"f{n:02d}"), "w") as fh:
                fh.write(f"file {n}\n")
        with open(os.path.join(data, "big.bin"), "wb") as fh:
            fh.write(os.urandom(1 << 20))
        if read_only:
            # A directory without its owner write bit must not keep the backup from being deleted.
            os.chmod(os.path.join(data, "nested"), 0o555)
        return data, tree(data)

    started = []
    try:
        # 1. The comparison does not finish: the mount comes down, the backup stays, nothing is
        #    deleted; running protect again compares and finishes.
        data, expected = fill("Incomplete", read_only=True)
        key = os.path.join(root, "k-incomplete")
        result = crymomount("protect", data, "--recovery-key-out", key, check=False,
                        extra={"CRYMOMOUNT_TEST_AFTER_COMPARE": "stop"})
        if result.returncode == 0 or "did not finish" not in result.stderr:
            raise SystemExit(f"an unfinished check did not stop protect:\n{result.stdout}\n{result.stderr}")
        if mounted(data):
            raise SystemExit("an unfinished check left the mount up")
        backups = glob.glob(data + ".crymo-backup-*")
        if len(backups) != 1 or tree(backups[0]) != expected:
            raise SystemExit("an unfinished check did not keep the backup")
        proc = background("protect", data)
        started.append((proc, data))
        wait_for(lambda: mounted(data) and not glob.glob(data + ".crymo-backup-*"), "protect to finish", proc)
        if tree(data) != expected:
            raise SystemExit("the resumed protect does not match the original")
        stop_mount(proc, data)
        started.clear()

        # 1b. unprotect that stops right after the export was verified and registered
        #     (`swapped`); the export is then deleted by hand. The next unprotect exports
        #     again instead of deleting the vault.
        result = crymomount("unprotect", data, check=False, extra={"CRYMOMOUNT_TEST_STOP_AT_SWAPPED": "1"})
        if result.returncode == 0:
            raise SystemExit("unprotect did not stop at swapped")
        exports = glob.glob(data + ".crymo-export-*")
        if len(exports) != 1 or mounted(data) or os.listdir(data):
            raise SystemExit(f"unexpected state at swapped: {exports} {os.listdir(data)}")
        for dirpath, dirnames, _ in os.walk(exports[0]):
            for name in dirnames:
                os.chmod(os.path.join(dirpath, name), 0o755)
        shutil.rmtree(exports[0])
        crymomount("unprotect", data)
        if glob.glob(data + ".crymo-export-*") or tree(data) != expected:
            raise SystemExit("unprotect after a lost export did not restore the directory")
        if glob.glob(os.path.join(home, "Library", "Application Support", "CrymoVault", "Vaults", "*")):
            raise SystemExit("unprotect left the vault")

        # 2. protect is killed while the mount is up and the check is not done: the next
        #    protect clears the dead mount, compares and finishes.
        data, expected = fill("Killed")
        key = os.path.join(root, "k-killed")
        proc = background("protect", data, "--recovery-key-out", key, extra={"CRYMOMOUNT_TEST_AFTER_COMPARE": "hang"})
        started.append((proc, data))
        wait_for(lambda: mounted(data), "the hanging protect to mount", proc)
        time.sleep(1.0)
        # Checking is read-only even after the kernel has mounted the directory.
        for path, mode in (("big.bin", "wb"), ("new", "xb")):
            try:
                with open(os.path.join(data, path), mode) as fh:
                    fh.write(b"early")
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError as error:
                if error.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
                    raise
            else:
                raise SystemExit("protect accepted a write before the comparison was committed")
        # While that protect holds the directory, a second protect or an unprotect of the
        # same directory is refused at once instead of starting a second migration.
        for args in (("protect", data, "--recovery-key-out", os.path.join(root, "k-second")), ("unprotect", data)):
            result = crymomount(*args, check=False)
            if result.returncode == 0 or "another CrymoMount process" not in result.stderr:
                raise SystemExit(f"crymomount {args[0]} ran alongside a protect of the same directory:\n{result.stderr}")
        if os.path.exists(os.path.join(root, "k-second")):
            raise SystemExit("the refused protect created a recovery key file")
        os.kill(proc.pid, 9)
        proc.wait(timeout=5)
        started.clear()
        # The mount may go down with the process or linger as a dead mount; when it lingers,
        # the next protect has to clear it. Both are exercised by whatever happens here.
        lingered = mounted(data)
        if not glob.glob(data + ".crymo-backup-*"):
            raise SystemExit("the killed protect had already deleted the backup")
        proc = background("protect", data)
        started.append((proc, data))
        wait_for(lambda: mounted(data) and not glob.glob(data + ".crymo-backup-*"), "protect to resume", proc)
        if tree(data) != expected:
            raise SystemExit("the protect resumed over a dead mount does not match the original")
        stop_mount(proc, data)
        started.clear()
        # A reserved directory must never be treated as disposable Finder metadata.
        data, _ = fill("Reserved")
        os.mkdir(os.path.join(data, ".DS_Store"))
        child = os.path.join(data, ".DS_Store", "child")
        with open(child, "wb") as fh:
            fh.write(b"keep")
        key = os.path.join(root, "k-reserved")
        result = crymomount("protect", data, "--recovery-key-out", key, check=False)
        if result.returncode == 0 or os.path.exists(key) or not os.path.isfile(child):
            raise SystemExit("reserved directory was not refused at preflight")

        # A mismatch cannot decide which copy to destroy. Abandoning restores the
        # changed backup but leaves the vault with its original content available.
        data, _ = fill("Diverged")
        key = os.path.join(root, "k-diverged")
        headers = lambda: set(glob.glob(os.path.join(home, "Library", "Application Support",
                                                     "CrymoVault", "Vaults", "*", "main.crymovault")))
        before = headers()
        result = crymomount("protect", data, "--recovery-key-out", key, check=False,
                            extra={"CRYMOMOUNT_TEST_AFTER_COMPARE": "stop"})
        backup, = glob.glob(data + ".crymo-backup-*")
        header, = headers() - before
        with open(os.path.join(backup, "big.bin"), "wb") as fh:
            fh.write(b"changed")
        result = crymomount("protect", data, check=False, extra={"CRYMOMOUNT_TEST_AFTER_COMPARE": "stop"})
        if result.returncode == 0 or not os.path.isdir(backup) or not os.path.isfile(header):
            raise SystemExit("mismatch lost a copy")
        crymomount("unprotect", data)
        with open(os.path.join(data, "big.bin"), "rb") as fh:
            if fh.read() != b"changed" or not os.path.isfile(header):
                raise SystemExit("abandoning lost a copy")
        # Stop the real CLI at each reported stage. The Rust sweep separately
        # stops inside the filesystem operations, independent of pipe timing.
        import json
        for stage in ("creating", "importing", "verifying", "switching", "mounting", "comparing", "cleaning"):
            data, expected = fill("Stop-" + stage)
            key = os.path.join(root, "key-" + stage)
            proc = background("--json", "protect", data, "--recovery-key-out", key)
            started.append((proc, data))
            for line in proc.stdout:
                event = json.loads(line)
                if event["event"] == "stage" and event["stage"] == stage:
                    proc.kill()
                    proc.wait(timeout=10)
                    break
                if event["event"] in ("protected", "error"):
                    raise SystemExit(f"protect did not reach {stage}")
            else:
                raise SystemExit(f"protect stopped before {stage}")
            stop_mount(proc, data, force=True)
            started.clear()
            proc = background("protect", data, "--recovery-key-out", key + "-retry")
            started.append((proc, data))
            wait_for(lambda: mounted(data) and not glob.glob(data + ".crymo-backup-*"),
                     f"recovery after {stage}", proc)
            if tree(data) != expected:
                raise SystemExit(f"mount differed after {stage}")
            stop_mount(proc, data)
            started.clear()
            crymomount("unprotect", data)
            if tree(data) != expected:
                raise SystemExit(f"export differed after {stage}")
            print(f"protect interruption at {stage}: ok", flush=True)
        print(f"protect recovery: ok (read-only directory, unfinished check, lost export, second crymomount refused, kill -9; mount lingered: {lingered})")
    finally:
        for proc, point in reversed(started):
            stop_mount(proc, point, force=True)


def check_xattr(root):
    """Extended attributes travel as `._name` files that follow their file
    during a mount, and are not kept after it."""
    home = os.path.join(root, "home-xattr")
    os.mkdir(home)
    env = dict(ENV, HOME=home)
    data = os.path.realpath(os.path.join(root, "Tagged"))
    os.mkdir(data)
    proc = subprocess.Popen(
        [CRYMOMOUNT, "protect", data, "--recovery-key-out", os.path.join(root, "k-xattr")],
        env=env, text=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        wait_for(lambda: mounted(data), "protect of the tagged directory", proc)
        with open(os.path.join(data, "doc.txt"), "w") as fh:
            fh.write("tagged\n")
        subprocess.run(["xattr", "-w", "com.example.tag", "blue", os.path.join(data, "doc.txt")], check=True)
        os.rename(os.path.join(data, "doc.txt"), os.path.join(data, "renamed.txt"))
        got = subprocess.run(["xattr", "-p", "com.example.tag", os.path.join(data, "renamed.txt")],
                             capture_output=True, text=True).stdout.strip()
        if got != "blue":
            raise SystemExit(f"the extended attribute did not follow the rename: {got!r}")
        if os.path.exists(os.path.join(data, "._doc.txt")):
            raise SystemExit("the old sidecar stayed behind")
        # Extended attributes are not kept: the sidecar never enters the vault,
        # so after a remount the file is there without its attribute.
        stop_mount(proc, data)
        proc = subprocess.Popen([CRYMOMOUNT, "mount", data], env=env, text=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        wait_for(lambda: mounted(data), "remount of the tagged directory", proc)
        with open(os.path.join(data, "renamed.txt")) as fh:
            if fh.read() != "tagged\n":
                raise SystemExit("the file did not survive the remount")
        if os.path.exists(os.path.join(data, "._renamed.txt")):
            raise SystemExit("the sidecar was kept in the vault")
        if subprocess.run(["xattr", "-p", "com.example.tag", os.path.join(data, "renamed.txt")],
                          capture_output=True).returncode == 0:
            raise SystemExit("the extended attribute was kept across a remount")
        os.remove(os.path.join(data, "renamed.txt"))
        stop_mount(proc, data)
        print("appledouble pairing, not kept: ok")
    finally:
        stop_mount(proc, data, force=True)


def check_json(root):
    """The machine interface for integrating applications: --json events, --password-stdin, status, unmount."""
    import json
    import signal

    home = os.path.join(root, "json-home")
    os.mkdir(home)
    env = dict(os.environ, HOME=home)
    env.pop("CMV_PASSWORD", None)

    def start(*args, password="pw\n"):
        proc = subprocess.Popen(
            [CRYMOMOUNT, "--json", "--password-stdin", *args],
            env=env, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        proc.stdin.write(password)
        proc.stdin.flush()
        return proc

    def events_until(proc, name, seen):
        for line in proc.stdout:
            event = json.loads(line)
            seen.append(event)
            if event["event"] == "recovery_key":
                proc.stdin.write("confirm\n")
                proc.stdin.flush()
            if event["event"] in (name, "error"):
                return event
        raise SystemExit(f"crymomount exited before {name}: {seen}\n{proc.stderr.read()}")

    def run_json(*args, password=None):
        command = [CRYMOMOUNT, "--json", *args] + (["--password-stdin"] if password else [])
        result = subprocess.run(command, env=env, text=True, input=password, capture_output=True)
        return result.returncode, [json.loads(line) for line in result.stdout.splitlines()]

    def status_proc():
        return subprocess.Popen([CRYMOMOUNT, "--json", "status"], env=env, text=True, stdout=subprocess.PIPE)

    data = os.path.realpath(os.path.join(root, "JsonData"))
    os.makedirs(os.path.join(data, "logs"))
    for n in range(50):
        with open(os.path.join(data, "logs", f"l{n}"), "w") as fh:
            fh.write(f"line {n}\n")

    proc = start("protect", data)
    started = [(proc, data)]
    try:
        seen = []
        done = events_until(proc, "protected", seen)
        if done["event"] != "protected":
            raise SystemExit(f"protect failed: {done}")
        stages = [e["stage"] for e in seen if e["event"] == "stage"]
        for expected in ["checking", "creating", "importing", "verifying", "mounting", "comparing", "cleaning"]:
            if expected not in stages:
                raise SystemExit(f"no {expected} stage: {stages}")
        if not any(e["event"] == "recovery_key" and len(e["key"]) > 40 for e in seen):
            raise SystemExit("no recovery key event")
        if not any(e["event"] == "progress" and e["stage"] == "importing" and e["done"] == 50 for e in seen):
            raise SystemExit("no import progress")
        code, folders = run_json("status")
        if code != 0 or folders != [{"event": "folder", "dir": data, "stage": "protected", "mounted": True, "in_use": True}]:
            raise SystemExit(f"status while mounted: {folders}")

        # The caller quits: its end of the pipe closes. The mount keeps serving.
        proc.stdout.close()
        proc.stdin.close()
        with open(os.path.join(data, "logs", "after-caller-quit"), "w") as fh:
            fh.write("still here\n")
        code, events = run_json("unmount", data)
        if code != 0 or events[-1]["event"] != "unmounted":
            raise SystemExit(f"unmount: {events}")
        if proc.wait(timeout=30) != 0:
            raise SystemExit(f"the mount process failed after its caller quit: {proc.stderr.read()}")
        started.clear()
        code, folders = run_json("status")
        if folders[0]["mounted"] or folders[0]["in_use"]:
            raise SystemExit(f"status after unmount: {folders}")
        # Checking whether a vault is in use must not make it look in use: concurrent status
        # calls must not take each other's check for a mount process.
        for _ in range(5):
            probes = [status_proc() for _ in range(8)]
            for probe in probes:
                out, _ = probe.communicate(timeout=30)
                if '"in_use":true' in out:
                    raise SystemExit(f"concurrent status saw a holder: {out}")

        code, events = run_json("mount", data, password="wrong\n")
        if code == 0 or events[-1].get("code") != "wrong_password":
            raise SystemExit(f"wrong password: {events}")

        # Shutdown sends SIGTERM: the mount commits and goes away.
        proc = start("mount", data)
        started.append((proc, data))
        if events_until(proc, "mounted", [])["event"] != "mounted":
            raise SystemExit("mount did not report mounted")
        with open(os.path.join(data, "logs", "before-term"), "w") as fh:
            fh.write("term\n")
        proc.send_signal(signal.SIGTERM)
        if proc.wait(timeout=30) != 0:
            raise SystemExit(f"SIGTERM: {proc.stderr.read()}")
        started.clear()
        wait_for(lambda: not mounted(data), "unmount after SIGTERM", seconds=10)
        cache_snaps = glob.glob(os.path.join(home, ".crymovault", "*.mount", "cache.snap"))
        if cache_snaps:
            raise SystemExit("SIGTERM left the write cache uncommitted")

        proc = start("mount", data)
        started.append((proc, data))
        events_until(proc, "mounted", [])
        for name, text in [("after-caller-quit", "still here\n"), ("before-term", "term\n"), ("l7", "line 7\n")]:
            with open(os.path.join(data, "logs", name)) as fh:
                if fh.read() != text:
                    raise SystemExit(f"{name} was lost")
        code, events = run_json("unmount", data)
        proc.wait(timeout=30)
        started.clear()
        # A status check running alongside does not keep unprotect out of the vault.
        probes = [status_proc() for _ in range(4)]
        code, events = run_json("unprotect", data, password="pw\n")
        for probe in probes:
            probe.communicate(timeout=30)
        if code != 0 or events[-1]["event"] != "unprotected":
            raise SystemExit(f"unprotect: {events}")
        logs = [name for name in os.listdir(os.path.join(data, "logs")) if not name.startswith("._")]
        if len(logs) != 52:
            raise SystemExit(f"unprotect lost files: {len(logs)}")
        print("json interface: ok")
    finally:
        for proc, point in reversed(started):
            stop_mount(proc, point, force=True)


def harness(*args):
    run([sys.executable, HARNESS, *args])


def main():
    for path in (CMVLT, CRYMOMOUNT):
        if not os.path.isfile(path):
            raise SystemExit(f"missing {path}; build it first")
    with tempfile.TemporaryDirectory(prefix="crymomount-check-") as root:
        vault = os.path.join(root, "vault")
        state = os.path.join(root, "state.cbor")
        cache = os.path.join(root, "cache")
        mountpoint = os.path.join(root, "mnt")
        os.mkdir(vault)
        os.mkdir(mountpoint)
        run([CMVLT, "-v", vault, "--state", state, "create"], stdout=subprocess.DEVNULL)

        nested_state = os.path.join(cache, "state.cbor")
        os.mkdir(cache)
        shutil.copyfile(state, nested_state)
        overlap = subprocess.run(
            [CRYMOMOUNT, "-v", vault, "--state", nested_state, "--cache", cache, "--not-synced", "mount", mountpoint],
            env=ENV, capture_output=True, text=True, timeout=15,
        )
        if overlap.returncode == 0 or "separate paths" not in overlap.stderr:
            raise SystemExit("mount did not reject a device state inside the cache")
        os.remove(nested_state)

        started = []
        try:
            proc, mountpoint = start_mount(vault, state, cache, mountpoint)
            started.append((proc, mountpoint))
            manifest = os.path.join(root, "expected.json")
            harness("write", "--dir", mountpoint, "--manifest", manifest, "--phase", "initial")
            os.kill(proc.pid, 9)
            proc.wait(timeout=5)
            stop_mount(proc, mountpoint, force=True)

            proc, mountpoint = start_mount(vault, state, cache, mountpoint)
            started.append((proc, mountpoint))
            harness("read", "--dir", mountpoint, "--manifest", manifest)
            stop_mount(proc, mountpoint)
            if os.path.exists(os.path.join(cache, "cache.snap")):
                raise SystemExit("unmount left the write cache in place")
            if glob.glob(os.path.join(cache, "cache.*.data")):
                raise SystemExit("unmount left the write cache's data file in place")

            proc, mountpoint = start_mount(vault, state, cache, mountpoint)
            started.append((proc, mountpoint))
            harness("read", "--dir", mountpoint, "--manifest", manifest)
            harness("write", "--dir", mountpoint, "--manifest", manifest, "--phase", "continue")
            stop_mount(proc, mountpoint)
            proc, mountpoint = start_mount(vault, state, cache, mountpoint)
            started.append((proc, mountpoint))
            harness("read", "--dir", mountpoint, "--manifest", manifest)
            stop_mount(proc, mountpoint)
            # Small files share blocks across directories (docs/MOUNT.md, commits), and the
            # maintenance run after each unmount compacts under-filled blocks and reclaims
            # superseded pages (docs/FORMAT.md, maintenance): the whole harness (69 small files, their
            # sidecars, a 1 MiB and a 64 KiB file, over four sessions) ends with a couple of
            # 8 MiB blocks and the live metadata pages plus one run's residue.
            block_count = sum(len(files) for _, _, files in os.walk(os.path.join(vault, "b")))
            page_count = sum(len(files) for _, _, files in os.walk(os.path.join(vault, "o")))
            print(f"blocks after the harness: {block_count}, pages: {page_count}")
            if block_count > 4:
                raise SystemExit(f"too many blocks for the harness: {block_count}")
            if page_count > 64:
                raise SystemExit(f"too many metadata pages left for the harness: {page_count}")

            source = os.path.join(root, "source")
            work = os.path.join(root, "migrate-work")
            os.mkdir(source)
            os.mkdir(os.path.join(source, "nested"))
            with open(os.path.join(source, "nested", "a.txt"), "w") as fh:
                fh.write("alpha\n")
            os.mkdir(os.path.join(source, "empty"))
            vault2 = os.path.join(root, "vault2")
            state2 = os.path.join(root, "state2.cbor")
            os.mkdir(vault2)
            run([CMVLT, "-v", vault2, "--state", state2, "create"], stdout=subprocess.DEVNULL)
            run([CRYMOMOUNT, "-v", vault2, "--state", state2, "--not-synced", "migrate", "--source", source, "--work", work])
            cache2 = os.path.join(root, "cache2")
            proc, mount2 = start_mount(vault2, state2, cache2, source)
            started.append((proc, mount2))
            with open(os.path.join(mount2, "nested", "a.txt")) as fh:
                if fh.read() != "alpha\n":
                    raise SystemExit("migrated file did not match through the mount")
            if os.listdir(os.path.join(mount2, "empty")):
                raise SystemExit("migrated empty directory is not empty")
            stop_mount(proc, mount2)
            run([CRYMOMOUNT, "-v", vault2, "--state", state2, "rollback", "--work", work])
            with open(os.path.join(source, "nested", "a.txt")) as fh:
                if fh.read() != "alpha\n":
                    raise SystemExit("rollback did not restore the source")
        finally:
            for proc, point in reversed(started):
                stop_mount(proc, point, force=True)
        check_protect(root)
        check_recover(root)
        check_xattr(root)
        check_json(root)
    print("check-mount: ok")


if __name__ == "__main__":
    main()
