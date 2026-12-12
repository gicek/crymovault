"""Exercise real ENOSPC and reopen a copy of a live APFS image on macOS."""
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

BIN = Path(__file__).resolve().parents[1] / "target" / "release"
MIB = 1024 * 1024


def run(*args, **options):
    return subprocess.run(args, check=True, stdout=subprocess.DEVNULL, timeout=90, **options)


@contextmanager
def attached(image, point):
    point.mkdir(exist_ok=True)
    run("hdiutil", "attach", "-nobrowse", "-mountpoint", point, image)
    try:
        if not point.is_mount() or shutil.disk_usage(point).total > 160 * MIB:
            raise RuntimeError("expected a small, independent test volume")
        yield
    finally:
        run("hdiutil", "detach", point)


def fill(volume):
    # Never follow a remounted path onto the host volume or allocate unbounded space.
    filler = volume / "filler"
    with filler.open("xb", buffering=0) as f:
        if os.fstat(f.fileno()).st_dev == volume.parent.stat().st_dev:
            raise RuntimeError("test volume not mounted")
        for size in (MIB, 4096):
            block = os.urandom(size)
            while f.tell() < 160 * MIB:
                try:
                    f.write(block)
                    os.fsync(f.fileno())
                except OSError as error:
                    if error.errno != errno.ENOSPC:
                        raise
                    break
            else:
                raise RuntimeError("did not reach ENOSPC")
    return filler


def check(root):
    volume = root / "volume"
    image = root / "test.dmg"
    frozen = root / "frozen.dmg"
    home = root / "home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), CMV_PASSWORD="pw", CMV_DEVICE_NAME="test")
    run("hdiutil", "create", "-size", "128m", "-fs", "APFS", "-volname", "CrymoTest", image)
    with attached(image, volume):
        vault = volume / "vault"
        state = volume / "state"
        source = volume / "source"
        work = volume / "work"
        vault.mkdir()
        source.mkdir()
        data = os.urandom(MIB)
        with (source / "item").open("xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        args = ["-v", vault, "--state", state]
        run(BIN / "cmvlt", *args, "create", env=env)
        migrate = [BIN / "crymomount", *args, "--not-synced", "migrate", "--source", source, "--work", work]
        work.mkdir()
        filler = fill(volume)
        result = subprocess.run(migrate, env=env, capture_output=True, timeout=60)
        if not result.returncode or (source / "item").read_bytes() != data:
            raise RuntimeError("failed migration did not keep the original")
        print("APFS full, migration stopped:", result.stderr.decode().strip())
        filler.unlink()
        run(*migrate, env=env)
        backup, = volume.glob("source.crymo-backup-*")
        if (backup / "item").read_bytes() != data:
            raise RuntimeError("backup differs after retry")
        # Clone the backing file before a clean detach can flush pending writes.
        run("cp", "-c", image, frozen)
        run(BIN / "crymomount", *args, "rollback", "--work", work, env=env)
        if (source / "item").read_bytes() != data:
            raise RuntimeError("rollback did not restore the original")
    with attached(frozen, volume):
        candidates = [source, *volume.glob("source.crymo-backup-*")]
        if not any((p / "item").is_file() and (p / "item").read_bytes() == data for p in candidates):
            raise RuntimeError("no intact original on cold image")
        restored = root / "restored"
        run(BIN / "cmvlt", *args, "get", "/item", restored, env=env)
        if restored.read_bytes() != data:
            raise RuntimeError("vault on cold image did not reproduce the original")
        print("APFS live image clone reopened with matching original and decrypted vault file")
        if not (work / "migrate.cbor").is_file():
            raise RuntimeError("missing migration state on cold image")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="crymomount-faults-") as tmp:
        check(Path(tmp).resolve())
