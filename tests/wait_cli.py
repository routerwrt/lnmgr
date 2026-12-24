"""Exercise the CLI's actual command and response logic over a socketpair."""
import os
import socket
import subprocess

OK = b'{ "type": "wait", "result": "ok" }\n'

def test(args, command, reply, success):
    server, client = socket.socketpair()
    with server, client:
        env = dict(os.environ, LNMGR_TEST_FD=str(client.fileno()))
        with subprocess.Popen(["./build-test-wait-cli", "wait", *args],
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,
                              env=env, pass_fds=(client.fileno(),)) as proc:
            client.close()
            server.settimeout(3)
            with server.makefile("rb") as stream:
                assert stream.readline() == b"HELLO\n"
                server.sendall(b'{ "type": "hello", "version": 1 }\n')
                assert stream.readline() == command
                assert proc.poll() is None
                if reply:
                    server.sendall(reply[:10])
                    assert proc.poll() is None
                    server.sendall(reply[10:])
            server.close()
            out, err = proc.communicate(timeout=3)
            assert (proc.returncode == 0) == success, (out, err)
            assert not out
            if success:
                assert not err

test(["wan"], b"WAIT wan up\n", OK, True)
test(["wan", "carrier"], b"WAIT wan carrier\n", OK, True)
test(["missing"], b"WAIT missing up\n", b'{ "error": "unknown node" }\n', False)
test(["wan"], b"WAIT wan up\n", b"", False)
test(["wan"], b"WAIT wan up\n", OK[:-1], False)
print("wait CLI: OK")
