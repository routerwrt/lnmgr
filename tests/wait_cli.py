"""Exercise the CLI's actual command and response logic over a socketpair."""
import os
import socket
import subprocess
import tempfile
from pathlib import Path

OK = b'{ "type": "wait", "result": "ok" }\n'

def test(args, command, reply, success, verb="wait", exit_code=None):
    server, client = socket.socketpair()
    with server, client:
        env = dict(os.environ, LNMGR_TEST_FD=str(client.fileno()))
        with subprocess.Popen(["./build-test-wait-cli", verb, *args],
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
            assert proc.returncode == (exit_code if exit_code is not None else (0 if success else 1)), (out, err)
            assert out == (reply if success and verb != "wait" else b"")
            if success:
                assert not err

test(["wan"], b"WAIT wan up\n", OK, True)
test(["wan", "carrier"], b"WAIT wan carrier\n", OK, True)
test(["missing"], b"WAIT missing up\n", b'{ "error": "unknown node" }\n', False)
test(["wan"], b"WAIT wan up\n", b"", False)
test(["wan"], b"WAIT wan up\n", OK[:-1], False)
print("wait CLI: OK")

ADD_OK = b'{ "type": "add", "result": "ok" }\n'
DELETE_OK = b'{ "type": "delete", "result": "ok" }\n'
node = '{"id":"wan.35","type":"vlan","parent":"wan","vid":35,"enabled":true}'
test([node], b"ADD " + node.encode() + b"\n", ADD_OK, True, "add")
pretty = "{\n" + " " * 300 + node[1:]
test([pretty], b"ADD " + pretty.replace("\n", " ").encode() + b"\n",
     ADD_OK, True, "add")
test([node], b"ADD " + node.encode() + b"\n",
     b'{ "error": "node exists" }\n', False, "add")
test(["wan.35"], b"DELETE wan.35\n", DELETE_OK, True, "delete")
test(["wan"], b"DELETE wan\n", b'{ "error": "node is referenced" }\n',
     False, "delete")
test(["wan"], b"DELETE wan\n", b"", False, "delete")
test(["wan"], b"DELETE wan\n", DELETE_OK[:-1], False, "delete")
print("runtime node CLI: OK")

FLUSH_OK = b'{ "type": "flush", "result": "ok" }\n'
test([], b"FLUSH\n", FLUSH_OK, True, "flush")
test([], b"FLUSH\n", b'{ "error": "permission denied" }\n', False, "flush")
test([], b"FLUSH\n", FLUSH_OK[:-1], False, "flush")
proc = subprocess.run(["./build-test-wait-cli", "flush", "extra"],
                      capture_output=True, timeout=3)
assert proc.returncode == 1 and not proc.stdout and b"usage:" in proc.stderr
print("flush CLI: OK")

# File input uses exactly the same ADD wire request and acknowledgement.
with tempfile.TemporaryDirectory() as directory:
    path = Path(directory) / "node with spaces.json"
    content = b' {\r\n "id": "wan.35", "type": "vlan", "parent": "wan", "vid": 35,\n "alias": "test VLAN"\n }\n'
    path.write_bytes(content)
    command = b"ADD " + content.replace(b"\r", b" ").replace(b"\n", b" ") + b"\n"
    test(["-f", str(path)], command, ADD_OK, True, "add")
    test(["-f", str(path)], command, b'{ "error": "node exists" }\n', False, "add")

    escaped = b'{"id":"a","alias":"a \\"quoted\\" name\\n","type":"dummy"}\n'
    path.write_bytes(escaped)
    test(["-f", str(path)], b"ADD " + escaped.replace(b"\n", b" ") + b"\n",
         b'{ "error": "invalid node or configuration" }\n', False, "add")

    fragment = b'{\n "version": 1, "nodes": [\n {"id":"port","type":"ethernet","master":"br-test"},\n {"id":"br-test","type":"bridge"}\n ]\n}\n'
    path.write_bytes(fragment)
    test(["-f", str(path)], b"ADD " + fragment.replace(b"\n", b" ") + b"\n",
         ADD_OK, True, "add")
    test(["-f", str(path)], b"ADD " + fragment.replace(b"\n", b" ") + b"\n",
         b'{ "error": "dependency cycle" }\n', False, "add")

    replacement = b'{\n "version": 1, "flush": true, "nodes": []\n}\n'
    path.write_bytes(replacement)
    test(["-f", str(path)], b"ADD " + replacement.replace(b"\n", b" ") + b"\n",
         ADD_OK, True, "add")

    # Exact maximum request size (the ADD prefix uses four bytes).
    content = node.encode() + b" " * (16384 - 4 - len(node))
    path.write_bytes(content)
    test(["-f", str(path)], b"ADD " + content + b"\n", ADD_OK, True, "add")

    # All local errors must be rejected before attempting to connect.
    def rejected(args, message):
        proc = subprocess.run(["./build-test-wait-cli", "add", *args],
                              capture_output=True, timeout=3)
        assert proc.returncode == 1 and not proc.stdout and message in proc.stderr, proc.stderr

    rejected(["-f"], b"usage:")
    rejected(["-f", str(path), "extra"], b"usage:")
    rejected(["-f", str(path) + ".missing"], b".missing")
    for data, message in (
        (b"", b"empty JSON file"),
        (content + b" ", b"exceeds command limit"),
        (b'{"id":"wan"}\0\n', b"NUL in JSON file"),
        (b'{"id":"wan\n0"}', b"newline inside JSON string"),
        (b'{"id":"wan\r0"}', b"newline inside JSON string"),
    ):
        path.write_bytes(data)
        rejected(["-f", str(path)], message)
print("runtime ADD file CLI: OK")

REPLACE_OK = b'{ "type": "replace", "result": "ok" }\n'
test([node], b"REPLACE " + node.encode() + b"\n", REPLACE_OK, True, "replace")
test([pretty], b"REPLACE " + pretty.replace("\n", " ").encode() + b"\n",
     REPLACE_OK, True, "replace")
test([node], b"REPLACE " + node.encode() + b"\n",
     b'{ "error": "unknown node" }\n', False, "replace")
test([node], b"REPLACE " + node.encode() + b"\n", b"", False, "replace")
test([node], b"REPLACE " + node.encode() + b"\n", REPLACE_OK[:-1], False, "replace")
print("runtime replace CLI: OK")

SNAPSHOT = b'{ "type": "snapshot", "nodes": [] }\n'
EVENT = b'{ "type": "event", "change": "add", "id": "wan.35" }\n'
test([], b"SUBSCRIBE\n", SNAPSHOT + EVENT, True, "watch")
test(["wan.35"], b"SUBSCRIBE wan.35\n", SNAPSHOT + EVENT, True, "watch")
for args in (["wan", "wan.35"], [""], ["a b"], ["a" * 64]):
    proc = subprocess.run(["./build-test-wait-cli", "watch", *args],
                          capture_output=True, timeout=3)
    assert proc.returncode != 0 and b"usage:" in proc.stderr, proc.stderr
print("selective watch CLI: OK")


def signal_reply(node, name, value, changed):
    return ('{ "type": "signal", "node": "%s", "signal": "%s", "value": %s, "changed": %s }\n'
            % (node, name, value, changed)).encode()

args = ["wan", "gateway_reachable", "true"]
cmd = b"SIGNAL wan gateway_reachable true\n"
reply = signal_reply("wan", "gateway_reachable", "true", "true")
test(args, cmd, reply, True, "signal")
test(args, cmd, signal_reply("wan", "gateway_reachable", "true", "false"), True, "signal")
test(["wan", "gateway_reachable", "false"], b"SIGNAL wan gateway_reachable false\n",
     signal_reply("wan", "gateway_reachable", "false", "true"), True, "signal")
test(args, cmd, b'{ "error": "permission denied" }\n', False, "signal")
test(args, cmd, b'{ "error": "read-only signal" }\n', False, "signal")
test(args, cmd, b"", False, "signal")
test(args, cmd, reply[:-1], False, "signal")
test(args, cmd, signal_reply("other", "gateway_reachable", "true", "true"), False, "signal")
test(args, cmd, signal_reply("wan", "gateway_reachable", "false", "true"), False, "signal")
node, name = "a" * 63, "b" * 63
test([node, name, "true"], ("SIGNAL %s %s true\n" % (node, name)).encode(),
     signal_reply(node, name, "true", "true"), True, "signal")
for changed in ("true", "false"):
    test(["wan", "gateway_reachable", "unset"], b"SIGNAL wan gateway_reachable unset\n",
         signal_reply("wan", "gateway_reachable", "null", changed), True, "signal")
test(["wan", "gateway_reachable", "unset"], b"SIGNAL wan gateway_reachable unset\n",
     signal_reply("wan", "gateway_reachable", "false", "true"), False, "signal")
for args in (["wan", "custom"], ["wan", "custom", "01"], ["wan", "custom", "0"],
             ["wan", "custom", "1"], ["wan", "custom", "null"],
             ["wan", "custom", "true", "extra"], ["wan", "bad name", "true"],
             ["wan", 'bad"name', "true"], ["wan", "bad\\name", "true"],
             ["wan", "a" * 64, "true"], ["", "custom", "true"]):
    proc = subprocess.run(["./build-test-wait-cli", "signal", *args],
                          capture_output=True, timeout=3)
    assert proc.returncode != 0 and b"usage:" in proc.stderr, proc.stderr
print("signal CLI: OK")

# Exercise the read buffer across HELLO and subsequent frames, including
# graphs larger than any fixed 8 KiB line-buffer.
def frames(verb, command, hello_chunks, reply_chunks, expected, success):
    server, client = socket.socketpair()
    with server, client:
        env = dict(os.environ, LNMGR_TEST_FD=str(client.fileno()))
        with subprocess.Popen(["./build-test-wait-cli", verb],
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=env,
                              pass_fds=(client.fileno(),)) as proc:
            client.close()
            server.settimeout(3)
            with server.makefile("rb") as stream:
                assert stream.readline() == b"HELLO\n"
                for chunk in hello_chunks:
                    server.sendall(chunk)
                if command:
                    assert stream.readline() == command
                    for chunk in reply_chunks:
                        server.sendall(chunk)
                server.shutdown(socket.SHUT_WR)
            out, err = proc.communicate(timeout=3)
            assert (proc.returncode == 0) == success, (out, err)
            assert out == expected, (len(out), len(expected), err)

HELLO = b'{ "type": "hello", "version": 1 }\n'
BIG = b'{"type":"status","nodes":[' + b','.join(
    b'{"id":"wan%d"}' % i for i in range(1200)) + b']}\n'
frames("status", b"STATUS\n", [HELLO[:4], HELLO[4:] + BIG[:80]],
       [BIG[80:4096], BIG[4096:-1], BIG[-1:]], BIG, True)
frames("status", b"STATUS\n", [HELLO], [BIG[:-1]], b"", False)
frames("status", None, [HELLO[:-1]], [], b"", False)
frames("watch", b"SUBSCRIBE\n", [HELLO + SNAPSHOT[:7]],
       [SNAPSHOT[7:] + EVENT + EVENT[:-1]], SNAPSHOT + EVENT, False)
frames("watch", b"SUBSCRIBE\n", [HELLO], [SNAPSHOT + EVENT],
       SNAPSHOT + EVENT, True)
error = b'{ "error": "unknown node" }\n'
frames("status", b"STATUS\n", [HELLO], [error], error, False)
print("CLI stream framing: OK")

STATS = b'{ "type": "stats", "nodes": [] }\n'
frames("stats", b"STATS\n", [HELLO], [STATS[:10], STATS[10:]], STATS, True)
frames("stats", b"STATS\n", [HELLO], [STATS[:-1]], b"", False)
frames("stats", b"STATS\n", [HELLO], [error], error, False)
# Exercise the selected-node CLI form using the same socketpair protocol.
test(["wan"], b"STATS wan\n",
     b'{ "type": "stats", "id": "wan", "stats": null }\n', True, "stats")
for args in (["wan", "extra"], [""], ["a b"], ["a" * 64]):
    proc = subprocess.run(["./build-test-wait-cli", "stats", *args],
                          capture_output=True, timeout=3)
    assert proc.returncode != 0 and b"usage:" in proc.stderr, proc.stderr
print("stats CLI: OK")


TIMEOUT = b'{ "type": "wait", "result": "timeout" }\n'
test(["wan", "up", "--timeout", "5"], b"WAIT wan up --timeout 5\n",
     TIMEOUT, False, exit_code=124)
test(["wan", "--timeout", "0"], b"WAIT wan up --timeout 0\n",
     OK, True)
test(["wan", "ipv4_changed", "--timeout", "4294967295"],
     b"WAIT wan ipv4_changed --timeout 4294967295\n", OK, True)
test(["wan", "--timeout", "0002"], b"WAIT wan up --timeout 2\n",
     TIMEOUT, False, exit_code=124)
test(["wan", "--timeout", "5"], b"WAIT wan up --timeout 5\n",
     b'{ "error": "unknown node" }\n', False)
test(["wan", "--timeout", "5"], b"WAIT wan up --timeout 5\n",
     TIMEOUT[:-1], False)
test(["wan", "--timeout", "5"], b"WAIT wan up --timeout 5\n", b"", False)
test(["wan"], b"WAIT wan up\n", TIMEOUT, False)
for args in (["wan", "--timeout"], ["wan", "--timeout", ""],
             ["wan", "--timeout", "-1"], ["wan", "--timeout", "+1"],
             ["wan", "--timeout", "1.5"], ["wan", "--timeout", "4294967296"],
             ["wan", "up", "--timeout", "1", "extra"],
             ["wan", "up", "--timeout", "1", "--timeout", "2"]):
    proc = subprocess.run(["./build-test-wait-cli", "wait", *args],
                          capture_output=True, timeout=3)
    assert proc.returncode == 1 and b"usage:" in proc.stderr, proc.stderr
print("wait timeout CLI: OK")
