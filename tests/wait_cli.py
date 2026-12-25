"""Exercise the CLI's actual command and response logic over a socketpair."""
import os
import socket
import subprocess

OK = b'{ "type": "wait", "result": "ok" }\n'

def test(args, command, reply, success, verb="wait"):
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
            assert (proc.returncode == 0) == success, (out, err)
            assert out == (reply if success and verb != "wait" else b"")
            if success and verb != "watch":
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
