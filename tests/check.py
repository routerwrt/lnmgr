"""Offline check shares startup validation and never opens netlink/control sockets."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]


def run(command, success, diagnostic=None, **kwargs):
    result = subprocess.run(command, capture_output=True, text=True,
                            timeout=5, **kwargs)
    assert result.returncode == (0 if success else 1), result
    if success:
        assert "configuration OK" in result.stdout, result
    if diagnostic:
        assert diagnostic in result.stderr, result
    assert "attempted kernel I/O" not in result.stderr, result
    assert "Invalid argument" not in result.stderr, result


def obj(name, kind="ethernet", **options):
    return {"id": name, "type": kind, "enabled": True, **options}


def config(*nodes):
    return json.dumps({"version": 1, "nodes": nodes})


with tempfile.TemporaryDirectory(prefix="lnmgr check ") as tmp:
    work = Path(tmp)
    # Exercise the actual CLI exec path with a daemon that fails on I/O.
    cli = work / "lnmgr"
    daemon = work / "lnmgrd"
    shutil.copy2(root / "lnmgr", cli)
    shutil.copy2(root / "build-test-check", daemon)
    env = dict(os.environ, PATH=str(work) + ":" + os.environ.get("PATH", ""),
               LNMGR_MAX_LISTENERS="invalid")  # irrelevant in check mode

    for example in (root / "examples").glob("*.json"):
        run(["lnmgr", "check", str(example)], True, cwd="/", env=env)

    file = work / "config with spaces.json"

    def check(content, success, diagnostic=None):
        file.write_text(content)
        run([str(cli), "check", str(file)], success, diagnostic, env=env)
        run([str(daemon), "--check", str(file)], success, diagnostic, env=env)

    # Order-independent references, missing physical interfaces, empty graph.
    check(config(obj("missing.7", "vlan", parent="missing", vid=7, auto=True,
                     addresses=["192.0.2.1/24", "fd00::1/64"]),
                 obj("missing", auto=True)), True)
    check(config(obj("wan", auto=True, offload={
        "gro": False, "gso": False, "tso": False, "lro": False,
        "rx": True, "tx": True, "rxvlan": True, "txvlan": True, "sg": True})), True)
    check(config(obj("wan", offload={"gro": "off"})), False, "invalid field 'offload'")
    check(config(obj("wan", offload={"gros": False})), False, "invalid field 'offload'")
    check(config(obj("svc", "monitor", offload={"gro": False})), False, "invalid feature 'offload'")
    check(config(obj("wan", auto=True, channels={"tx": 1},
                     rings={"rx": 256, "rx-mini": 0, "rx-jumbo": 0, "tx": 256},
                     pause={"autoneg": False, "rx": False, "tx": True})), True)
    check(config(obj("wan", channels={"tx": -1})), False, "invalid field 'channels'")
    check(config(obj("wan", rings={"rx": 4294967296})), False, "invalid field 'rings'")
    check(config(obj("wan", pause={"rx": 1})), False, "invalid field 'pause'")
    check(config(), True)
    # Exercise multiple token-buffer growth steps and the original limit.
    check(config(*(obj(f"eth{i}") for i in range(250))), True)
    check(config(*(obj(f"eth{i}") for i in range(300))), False,
          "configuration exceeds JSON token limit")
    check('{"version":1,"nodes":[{"id":"a","type":"ethernet"}'
          '{"id":"b","type":"ethernet"},],}', True)
    check(config(obj("a", requires=["b"]), obj("b")), True)

    check("", False, "invalid JSON structure")
    check('{"version":1,"nodes":[', False, "invalid JSON structure")
    check(config() + '{}', False, "invalid JSON structure")
    check('{"version":1,"version":1,"nodes":[]}', False, "invalid JSON structure")
    check('{"version":1,"nodes":[{"id"}]}', False, "invalid JSON structure")
    check('{"version":1}', False, "expected version 1 and a nodes array")
    check('{"version":2,"nodes":[]}', False, "expected version 1")
    check('{"version":1,"nodes":[],"typo":1}', False, "unknown top-level field")
    check(config(obj("a", "unknown")), False, "invalid field 'type'")
    check(config(obj("a", typo=True)), False, "invalid field 'typo'")
    check(config(obj("a"), obj("a")), False, "duplicate id")
    check(config(obj("bad name")), False, "invalid or duplicate id")
    check(config(obj("x", "vlan", parent="missing", vid=7)), False,
          "cannot resolve parent 'missing'")
    check(config(obj("x", master="missing")), False, "cannot resolve master 'missing'")
    check(config(obj("x", requires=["missing"])), False, "cannot resolve requires 'missing'")
    check(config(obj("x", "vlan", parent="x", vid=4095)), False, "invalid field 'vid'")
    check(config(obj("x", "vlan", parent="missing")), False, "cannot resolve parent")
    check(config(obj("x", addresses=["192.0.2.1/33"])), False, "invalid field 'addresses'")
    check(config(obj("x", addresses=["fd00::1/129"])), False, "invalid field 'addresses'")
    check(config(obj("br", "bridge", bridge={"vlan_filtering": True,
          "vlans": [{"vid": 100, "pvid": True}, {"vid": 200, "pvid": True}]})),
          False, "invalid feature 'bridge'")
    check(config(obj("a", requires=["a"])), False, "dependency cycle")
    check(config(obj("a", requires=["b"]), obj("b", requires=["a"])),
          False, "dependency cycle")
    check(config(obj("a", "vlan", parent="b", vid=1),
                 obj("b", "vlan", parent="a", vid=2)), False, "dependency cycle")
    check(config(obj("br", "bridge", requires=["port"]), obj("port", master="br")),
          False, "dependency cycle")
    check(config(obj("a", requires=["v"]), obj("v", "vlan", parent="a", vid=7)),
          False, "dependency cycle")

    # Locations in partial and successfully tokenized multi-line input.
    check('{\n  "version": 1,\n  "nodes": [\n    {\n      "id": "wlan0",\n      "type": "wifi"\n  ]\n}\n',
          False, ":7:3: nodes[0] (node 'wlan0'): invalid JSON structure")
    check('{\n  "version":1,\n  "nodes":[\n    {"id":"wan", "type":"ethernet"},\n    {"id":"wlan0", "type":wifi}\n  ]\n}\n',
          False, ":5:27: nodes[1] (node 'wlan0'): invalid JSON structure")
    check('{\n  "version": 1,\n  "nodes": [\n    {\n      "id": "wlan0"\n      "type": "wifi"\n    }\n  ]\n}\n',
          False, ":6:7: nodes[0] (node 'wlan0'): invalid JSON structure")
    check('{\n  "version": 1,\n  "nodes": [\n    {\n      "id": "wan.7",\n      "type": "vlan",\n      "vid": 4095\n    }\n  ]\n}\n',
          False, ":7:7: node 'wan.7': invalid field 'vid'")
    check('{\n  "version": 1,\n  "nodes": [\n    {\n      "id": "wlan0",\n      "type": "wifi"\n',
          False, "incomplete JSON; unclosed '{' at 4:5")
    check('{\n  "version": 1,\n  "nodes": [\n    {"id": "wlan0", "type": "wifi"}\n  ]\n',
          False, "incomplete JSON; unclosed '{' at 1:1")

    run([str(cli), "check", str(work / "does not exist")], False, "No such file")
    run([str(cli), "check"], False, "usage:")
    run([str(daemon), "--check"], False, "usage:")

print("offline configuration check: OK")
