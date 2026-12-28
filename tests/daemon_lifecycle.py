"""Exercise real Unix sockets and shutdown, with only kernel sources mocked."""
import json
import os
import pathlib
import signal
import socket
import stat
import subprocess
import tempfile
import time

binary = "./build-test-daemon-lifecycle"
with tempfile.TemporaryDirectory(prefix="lnmgr-") as directory:
    path = pathlib.Path(directory) / "control.sock"
    lock = pathlib.Path(str(path) + ".lock")
    config = pathlib.Path(directory) / "config.json"
    config.write_text(json.dumps({"version": 1, "nodes": [
        {"id": "test", "type": "netdev", "enabled": True, "auto": False}
    ]}))
    env = dict(os.environ, LNMGR_TEST_SOCKET=str(path))
    children = []

    def start(fault=""):
        p = subprocess.Popen([binary, str(config)],
                             env=dict(env, LNMGR_TEST_FAULT=fault),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        children.append(p)
        return p

    def finish(p, expected, diagnostic=None):
        out, err = p.communicate(timeout=5)
        assert p.returncode == expected, (p.returncode, out, err)
        if diagnostic is not None:
            assert diagnostic in err, (diagnostic, err)

    def connect():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3)
        try:
            s.connect(str(path))
        except BaseException:
            s.close()
            raise
        return s

    def disconnected(s):
        try:
            assert s.recv(1) == b""
        except ConnectionResetError:
            pass  # peer closed with unread input

    def ready(p):
        for _ in range(100):
            assert p.poll() is None, p.communicate()
            try:
                s = connect()
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(.02)
                continue
            with s:
                s.sendall(b"STATUS test\n")
                with s.makefile("rb") as f:
                    assert json.loads(f.readline())["type"] == "status"
            return
        raise AssertionError("daemon not ready")

    try:
        # A regular file or symlink is never removed.
        path.write_text("keep")
        finish(start(), 1, b"/run/lnmgr.sock exists; refusing to remove it")
        assert path.read_text() == "keep"
        path.unlink()
        path.symlink_to(config)
        finish(start(), 1, b"/run/lnmgr.sock exists; refusing to remove it")
        assert path.is_symlink()
        path.unlink()

        # An older daemon without the lock is also protected.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as old:
            old.bind(str(path))
            old.listen()
            inode = path.stat().st_ino
            finish(start(), 1, b"/run/lnmgr.sock is already in use")
            assert path.stat().st_ino == inode
        # The closed socket is stale and may safely be adopted.
        first = start()
        ready(first)
        assert stat.S_IMODE(path.stat().st_mode) == 0o666
        inode = path.stat().st_ino
        lock_inode = lock.stat().st_ino
        finish(start(), 1, b"another instance is already running")
        assert path.stat().st_ino == inode
        ready(first)
        # Keep a WAIT, WATCH and incomplete command open through shutdown.
        with connect() as waiter, connect() as watcher, connect() as pending:
            waiter.sendall(b"WAIT test never\n")
            watcher.sendall(b"SUBSCRIBE test\n")
            pending.sendall(b"HEL")
            with watcher.makefile("rb") as f:
                assert json.loads(f.readline())["type"] == "snapshot"
            first.send_signal(signal.SIGTERM)
            finish(first, 0)
            disconnected(waiter)
            disconnected(watcher)
            disconnected(pending)
        assert not path.exists()
        assert lock.stat().st_ino == lock_inode

        # A replacement path must survive shutdown of the original owner.
        first = start()
        ready(first)
        path.rename(pathlib.Path(directory) / "old.sock")
        path.write_text("replacement")
        first.send_signal(signal.SIGINT)
        finish(first, 0)
        assert path.read_text() == "replacement"
        path.unlink()

        for failure in ("netlink", "epoll", "hangup"):
            finish(start(failure), 1)
            assert not path.exists(), failure
        first = start("accept")
        for _ in range(100):
            try:
                s = connect()
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(.02)
        else:
            raise AssertionError("accept failure daemon not listening")
        with s:
            finish(first, 1)
        assert not path.exists()

        # SIGKILL leaves a stale socket but releases the advisory lock.
        first = start()
        ready(first)
        first.kill()
        finish(first, -signal.SIGKILL)
        assert path.exists()
        second = start()
        ready(second)
        second.terminate()
        finish(second, 0)
        assert not path.exists()
        assert lock.stat().st_ino == lock_inode
    finally:
        for p in children:
            if p.poll() is None:
                p.kill()
                p.communicate(timeout=5)
print("daemon lifecycle and control socket ownership: OK")
