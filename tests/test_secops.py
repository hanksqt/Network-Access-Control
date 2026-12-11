"""Secops: User-ID from accounting, the mock firewall and the quarantine playbook (phase 10)."""

import json
import socket
import threading
import xml.etree.ElementTree as ET

import pytest

from nac.authn import coa
from nac.radius import packet as rp
from nac.secops import playbook, services, useridd
from tests.test_coa import SECRET as COA_SECRET
from tests.test_coa import build as build_sessions

NAS = "10.80.10.2"
LAPTOP_CLASS = "0x" + b"cert:corp-device".hex()
ALICE_CLASS = "0x" + b"group:employees".hex()
MAB_CLASS = "0x" + b"mab:printer-lobby".hex()


def acct(status, user="alice", mac="02-00-00-00-00-22", ip="", sid="SW1-0000000A", klass=ALICE_CLASS, cause="",
         nas=NAS, port="eth2", ts=1800000000):
    return f"acct|{status}|{user}|{mac}|{ip}|{nas}|{port}|{sid}|{klass}|{cause}|{ts}"


def kinds(events):
    return [(e.kind, e.user, e.ip) for e in events]


# 1


def test_login_only_once_the_ip_is_known_then_logout_on_stop():
    t = useridd.Tracker()
    assert t.feed(acct("Start")) == []
    assert kinds(t.feed(acct("Interim-Update", ip="10.80.20.101"))) == [("login", "nac\\alice", "10.80.20.101")]
    assert t.feed(acct("Interim-Update", ip="10.80.20.101")) == []  # once
    (s,) = t.sessions()
    assert s["userid"] == "nac\\alice" and s["mac"] == "02-00-00-00-00-22" and s["klass"] == "group:employees"
    assert (s["session_id"], s["nas_ip"], s["port"], s["ip"]) == ("SW1-0000000A", NAS, "eth2", "10.80.20.101")
    assert kinds(t.feed(acct("Stop", ip="10.80.20.101", cause="User-Request"))) == [
        ("logout", "nac\\alice", "10.80.20.101")]
    assert t.sessions() == []


def test_a_start_with_an_ip_logs_in_at_once():
    t = useridd.Tracker()
    assert kinds(t.feed(acct("Start", ip="10.80.20.101"))) == [("login", "nac\\alice", "10.80.20.101")]


def test_stop_for_an_unknown_session_is_harmless():
    assert useridd.Tracker().feed(acct("Stop", ip="10.80.20.101")) == []


# 2


def test_mab_devices_are_never_mapped():
    t = useridd.Tracker()
    mab = {"user": "02-00-00-00-00-33", "mac": "02-00-00-00-00-33", "klass": MAB_CLASS, "port": "eth3"}
    assert t.feed(acct("Start", **mab)) == []
    assert t.feed(acct("Interim-Update", ip="10.80.40.113", **mab)) == []
    (s,) = t.sessions()
    assert s["userid"] is None and s["ip"] == "10.80.40.113"
    # A MAC-shaped name is skipped even without the mab: Class.
    assert t.feed(acct("Start", user="020000000044", mac="02-00-00-00-00-44", klass="", ip="10.80.30.5",
                       sid="SW1-0000000C")) == []


# 3


@pytest.mark.parametrize("user, klass, expected", [
    ("host/laptop1.corp.nac.test", "cert:corp-device", "nac\\laptop1$"),
    ("alice", "group:employees", "nac\\alice"),
    ("bob", "", "nac\\bob"),
    ("02-00-00-00-00-33", "mab:printer-lobby", None),
    ("cam1", "mab:camera", None),
    ("02:00:00:00:00:33", "", None),
    ("aabbccddeeff", "", None),
    ("anonymous@nac.test", "", None),
    ("evil<x>", "", None),
    ("", "", None),
])
def test_userid_names(user, klass, expected):
    assert useridd.userid_name(user, klass) == expected


def test_laptop_maps_to_a_machine_account():
    t = useridd.Tracker()
    events = t.feed(acct("Start", user="host/laptop1.corp.nac.test", mac="02-00-00-00-00-11", klass=LAPTOP_CLASS,
                         ip="10.80.20.179", port="eth1"))
    assert kinds(events) == [("login", "nac\\laptop1$", "10.80.20.179")]


# 4


def test_an_ip_change_sends_logout_then_login():
    t = useridd.Tracker()
    t.feed(acct("Start", ip="10.80.20.101"))
    assert kinds(t.feed(acct("Interim-Update", ip="10.80.50.120"))) == [
        ("logout", "nac\\alice", "10.80.20.101"), ("login", "nac\\alice", "10.80.50.120")]


def test_a_user_change_on_the_same_session_moves_the_mapping():
    t = useridd.Tracker()
    t.feed(acct("Start", ip="10.80.20.101"))
    assert kinds(t.feed(acct("Interim-Update", user="bob", ip="10.80.20.101"))) == [
        ("logout", "nac\\alice", "10.80.20.101"), ("login", "nac\\bob", "10.80.20.101")]


# 5


def test_accounting_on_clears_that_nas_only():
    t = useridd.Tracker()
    t.feed(acct("Start", ip="10.80.20.101"))
    t.feed(acct("Start", user="carol", mac="02-00-00-00-00-77", ip="10.80.20.150", sid="SW9-00000001",
                nas="10.80.10.9"))
    events = t.feed(acct("Accounting-On", user="", mac="", sid="SW1-00000000", klass="", port=""))
    assert kinds(events) == [("logout", "nac\\alice", "10.80.20.101")]
    assert [s["user"] for s in t.sessions()] == ["carol"]
    events = t.feed(acct("Accounting-Off", user="", mac="", sid="SW9-00000000", klass="", port="", nas="10.80.10.9"))
    assert kinds(events) == [("logout", "nac\\carol", "10.80.20.150")]


# 6


@pytest.mark.parametrize("line", [
    "",
    "garbage",
    acct("Start") + "|extra",
    acct("Start").replace("alice", "ali|ce"),
    acct("Bogus-Status"),
    acct("Start", mac="02:00:00:00:00:22"),
    acct("Start", ip="10.80.20.300"),
    acct("Start", nas="not-an-ip"),
    acct("Start", sid=""),
    acct("Start", sid="SW1 0000000A"),
    acct("Start", klass="0xzz"),
    acct("Start", ts="yesterday"),
    acct("Start", user="a" * 300),
    acct("Start", user="bad\x00name"),
    "auth|Access-Maybe|alice|02-00-00-00-00-22|10.80.10.2|eth2|PEAP|20||" + ALICE_CLASS + "|1800000000",
])
def test_garbage_lines_are_dropped_and_counted(line):
    t = useridd.Tracker()
    assert t.feed(line) == []
    assert t.stats["dropped"] == 1 and t.sessions() == []


def test_auth_lines_record_the_last_result_per_mac():
    t = useridd.Tracker()
    line = f"auth|Access-Accept|alice|02-00-00-00-00-22|{NAS}|eth2|PEAP|20||{ALICE_CLASS}|1800000000"
    assert t.feed(line) == []
    t.feed(f"auth|Access-Reject|eve|02-00-00-00-00-22|{NAS}|eth2|PEAP||||1800000005")
    assert t.auth()["02-00-00-00-00-22"]["result"] == "Access-Reject"
    assert t.auth()["02-00-00-00-00-22"]["user"] == "eve"
    assert t.stats["dropped"] == 0


# 7


def test_uid_message_has_the_pan_os_shape():
    xml = useridd.uid_message([("nac\\alice", "10.80.20.101", 60)], [("nac\\bob", "10.80.20.102")])
    root = ET.fromstring(xml)
    assert root.tag == "uid-message"
    assert root.findtext("version") == "1.0" and root.findtext("type") == "update"
    (login,) = root.find("payload").findall("login/entry")
    assert login.attrib == {"name": "nac\\alice", "ip": "10.80.20.101", "timeout": "60"}
    (logout,) = root.find("payload").findall("logout/entry")
    assert logout.attrib == {"name": "nac\\bob", "ip": "10.80.20.102"}
    assert ET.fromstring(useridd.uid_message([("a<&\"b", "10.0.0.1", 60)], [])).find(
        "payload/login/entry").attrib["name"] == 'a<&"b'
    assert ET.fromstring(useridd.uid_message([], [("x", "10.0.0.1")])).find("payload/login") is None


# 8


def test_quarantine_list_add_remove_idempotent(tmp_path):
    path = tmp_path / "quarantine"
    path.write_text("")
    q = playbook.QuarantineList(path)
    assert q.add("02:00:00:00:00:22") is True
    assert q.add("02-00-00-00-00-22") is False
    q.add("02000000aa01")
    assert path.read_text() == "02-00-00-00-00-22\n02-00-00-00-AA-01\n"
    assert oct(path.stat().st_mode & 0o777) == "0o644"  # FreeRADIUS reads it as freerad
    assert q.contains("02:00:00:00:00:22")
    assert q.remove("02-00-00-00-00-22") is True and q.remove("02-00-00-00-00-22") is False
    assert path.read_text() == "02-00-00-00-AA-01\n"
    with pytest.raises(ValueError):
        q.add("not-a-mac")


def test_rewrites_keep_the_owner_of_the_file_or_its_directory(tmp_path, monkeypatch):
    # secops runs as root; files it leaves in build/live must stay the lab user's (make dirs touches them).
    calls = []
    monkeypatch.setattr(playbook.os, "chown", lambda path, uid, gid: calls.append((uid, gid)))
    path = tmp_path / "quarantine"
    path.write_text("")
    playbook.QuarantineList(path).add("02:00:00:00:00:22")
    playbook.record(tmp_path, {"id": "x1"})
    st = tmp_path.stat()
    assert calls == [(path.stat().st_uid, path.stat().st_gid), (st.st_uid, st.st_gid)]


def test_record_writes_an_incident(tmp_path):
    incident = {"id": "20261210-120000-abcdef", "ip": "10.80.20.101", "timeline": []}
    path = playbook.record(tmp_path, incident)
    assert path.name == "20261210-120000-abcdef.json" and json.loads(path.read_text()) == incident
    with pytest.raises(ValueError):
        playbook.record(tmp_path, {"id": "../escape"})


# 9


def test_playbook_coa_over_real_udp_applies_quarantine():
    sessions = build_sessions()
    cfg = coa.CoaConfig("127.0.0.1", "sw1.nac.test", {"127.0.0.1": COA_SECRET})
    nas = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    nas.bind(("127.0.0.1", 0))
    nas.settimeout(5)
    port = nas.getsockname()[1]

    def serve():
        data, src = nas.recvfrom(4096)
        import time
        result = coa.handle(data, src, sessions, cfg, {}, time.time())
        nas.sendto(result.reply, src)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        pkt, data = playbook.build_coa(COA_SECRET, nas_ip="127.0.0.1", mac="02:00:00:00:00:11",
                                       session_id="SW1-0000000A", filter_id="QUARANTINE")
        assert pkt.attrs[0][0] == rp.MESSAGE_AUTHENTICATOR and rp.verify_request_acct(data, COA_SECRET, require_ma=True)
        assert playbook.send_coa(data, pkt, "127.0.0.1", port, COA_SECRET) == {"result": "CoA-ACK"}
        assert sessions["eth1"].status()["acl"] == "QUARANTINE"
    finally:
        thread.join(5)
        nas.close()


def test_build_coa_variants_and_reply_text():
    pkt, _ = playbook.build_coa(COA_SECRET, nas_ip=NAS, mac="02:00:00:00:00:22", command="reauthenticate")
    assert rp.cisco_avpairs(pkt) == ["subscriber:command=reauthenticate"] and pkt.code == rp.COA_REQUEST
    assert pkt.get_str(rp.CALLING_STATION_ID) == "02-00-00-00-00-22" and pkt.get_int(rp.EVENT_TIMESTAMP)
    pkt, _ = playbook.build_coa(COA_SECRET, nas_ip=NAS, session_id="SW1-0000000A", disconnect=True)
    assert pkt.code == rp.DISCONNECT_REQUEST and pkt.get(rp.FILTER_ID) is None
    with pytest.raises(ValueError):
        playbook.build_coa(COA_SECRET, nas_ip=NAS, filter_id="QUARANTINE")  # no session identification
    with pytest.raises(ValueError):
        playbook.build_coa(COA_SECRET, nas_ip=NAS, mac="02:00:00:00:00:22", filter_id="X", command="reauthenticate")
    assert playbook.result_text({"result": "CoA-NAK", "error": 503}) == "CoA-NAK error 503"
    assert playbook.result_text({"result": "Disconnect-ACK"}) == "Disconnect-ACK"


def test_send_coa_without_an_answer_says_no_reply():
    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sink.bind(("127.0.0.1", 0))
    try:
        pkt, data = playbook.build_coa(COA_SECRET, nas_ip=NAS, mac="02:00:00:00:00:22", filter_id="QUARANTINE")
        result = playbook.send_coa(data, pkt, "127.0.0.1", sink.getsockname()[1], COA_SECRET, timeout=0.2, tries=2)
        assert result == {"result": "no reply"}
    finally:
        sink.close()


# 10


def test_mockpan_accepts_login_and_logout_with_the_right_key():
    pan = services.MockPan("Key0001", clock=lambda: 1000.0)
    status, body = pan.api({"type": ["user-id"], "key": ["Key0001"]},
                           useridd.uid_message([("nac\\alice", "10.80.20.101", 60)], []).encode())
    assert status == 200 and 'status="success"' in body
    assert pan.mappings() == {"10.80.20.101": "nac\\alice"}
    pan.api({"type": ["user-id"], "key": ["Key0001"]},
            useridd.uid_message([], [("nac\\alice", "10.80.20.101")]).encode())
    assert pan.mappings() == {}


def test_mockpan_refuses_a_wrong_key_and_bad_xml():
    pan = services.MockPan("Key0001")
    body = useridd.uid_message([("nac\\alice", "10.80.20.101", 60)], []).encode()
    status, text = pan.api({"type": ["user-id"], "key": ["wrong"]}, body)
    assert status == 403 and 'status="error"' in text and pan.mappings() == {}
    assert pan.api({"type": ["user-id"]}, body)[0] == 403
    assert pan.api({"type": ["user-id"], "key": ["Key0001"]}, b"<uid-message><payload>")[0] == 400
    assert pan.api({"type": ["config"], "key": ["Key0001"]}, body)[0] == 400


def test_mockpan_logout_of_another_user_keeps_the_mapping_and_timeouts_expire():
    now = [1000.0]
    pan = services.MockPan("k", clock=lambda: now[0])
    q = {"type": ["user-id"], "key": ["k"]}
    pan.api(q, useridd.uid_message([("nac\\alice", "10.80.20.101", 1)], []).encode())
    pan.api(q, useridd.uid_message([], [("nac\\bob", "10.80.20.101")]).encode())
    assert pan.mappings() == {"10.80.20.101": "nac\\alice"}
    now[0] += 61
    assert pan.mappings() == {}


def test_mockpan_over_http():
    pan = services.MockPan("Key0001")
    server = services.serve(services.mockpan_routes(pan), "127.0.0.1", 0)
    try:
        port = server.server_address[1]
        body = useridd.uid_message([("nac\\alice", "10.80.20.101", 60)], []).encode()
        pusher = useridd.Pusher(f"http://127.0.0.1:{port}/api/", "Key0001")
        assert pusher.push_xml(body) is True
        status, data = services.http_json("GET", f"http://127.0.0.1:{port}/mappings")
        assert status == 200 and data == {"10.80.20.101": "nac\\alice"}
        assert useridd.Pusher(f"http://127.0.0.1:{port}/api/", "wrong").push_xml(body) is False
    finally:
        server.shutdown()
        server.server_close()


# 11


def test_tailer_reads_complete_lines_only_and_follows_rotation(tmp_path):
    log = tmp_path / "radius1.log"
    tail = useridd.Tailer([str(log), str(tmp_path / "radius2.log")])
    assert tail.poll() == []  # files may not exist yet
    log.write_text("acct|one\nacct|tw")
    assert tail.poll() == ["acct|one"]
    assert tail.poll() == []
    with log.open("a") as fh:
        fh.write("o\n")
    assert tail.poll() == ["acct|two"]
    log.unlink()
    log.write_text("acct|after-rotation\n")
    assert tail.poll() == ["acct|after-rotation"]
    log.write_text("x\n")  # truncated in place
    assert tail.poll() == ["x"]


def test_tailer_spots_a_new_file_that_reuses_the_inode_and_is_already_longer(tmp_path):
    # Seen on the CI runner: unlink, recreate, the filesystem hands back the same inode number, and the
    # new file has grown past the old offset before the next poll. Size and inode alone can't tell.
    log = tmp_path / "radius1.log"
    log.write_text("acct|one\nacct|two\n")
    tail = useridd.Tailer([str(log)])
    assert tail.poll() == ["acct|one", "acct|two"]
    log.write_text("acct|after-rotation\n")  # same inode, 20 bytes > offset 18
    assert tail.poll() == ["acct|after-rotation"]


def test_useridd_pushes_events_in_order(monkeypatch):
    sent = []
    pusher = useridd.Pusher("http://127.0.0.1:1/api/", "k")
    monkeypatch.setattr(pusher, "push_xml", lambda body: sent.append(ET.fromstring(body)) or True)
    events = [useridd.UidEvent("login", "nac\\a", "10.0.0.1"), useridd.UidEvent("logout", "nac\\a", "10.0.0.1"),
              useridd.UidEvent("login", "nac\\a", "10.0.0.2")]
    pusher.push(events)
    assert [(m.find("payload/login") is not None, m.find("payload/logout") is not None) for m in sent] == [
        (True, False), (False, True), (True, False)]
    assert pusher.stats == {"pushed": 3, "push_errors": 0}


def test_failed_pushes_are_retried():
    pusher = useridd.Pusher("http://127.0.0.1:1/api/", "k")
    results = iter([False, True])
    pusher.push_xml = lambda body: next(results)
    pusher.push([useridd.UidEvent("login", "nac\\a", "10.0.0.1")])
    assert pusher.stats == {"pushed": 0, "push_errors": 1} and len(pusher.queue) == 1
    pusher.push([])
    assert pusher.stats == {"pushed": 1, "push_errors": 1} and pusher.queue == []


# 12


class FakeCoa:
    def __init__(self, result):
        self.result = result
        self.sent = []

    def __call__(self, **kw):
        self.sent.append(kw)
        return self.result


def make_playbook(tmp_path, sessions, result=None):
    (tmp_path / "quarantine").write_text("")
    (tmp_path / "incidents").mkdir()
    fake = FakeCoa(result or {"result": "CoA-ACK"})
    pb = playbook.Playbook(lookup=lambda **q: [s for s in sessions if all(s[k] == v for k, v in q.items())],
                           coa=fake, quarantine=playbook.QuarantineList(tmp_path / "quarantine"),
                           incidents=tmp_path / "incidents")
    return pb, fake


ALICE = {"session_id": "SW1-0000000A", "user": "alice", "mac": "02-00-00-00-00-22", "nas_ip": NAS, "port": "eth2",
         "ip": "10.80.20.101", "klass": "group:employees", "last_seen": 1800000000, "userid": "nac\\alice"}


def test_alert_quarantines_and_records_an_incident(tmp_path):
    pb, fake = make_playbook(tmp_path, [ALICE])
    status, body = pb.alert({"ip": "10.80.20.101", "reason": "C2 beacon"})
    assert status == 200 and body["coa"] == {"result": "CoA-ACK"}
    assert (tmp_path / "quarantine").read_text() == "02-00-00-00-00-22\n"
    assert fake.sent == [{"nas_ip": NAS, "mac": "02-00-00-00-00-22", "session_id": "SW1-0000000A",
                          "filter_id": "QUARANTINE"}]
    (path,) = (tmp_path / "incidents").glob("*.json")
    incident = json.loads(path.read_text())
    assert incident["id"] == body["id"] and incident["reason"] == "C2 beacon" and incident["user"] == "nac\\alice"
    assert [step["step"] for step in incident["timeline"]] == ["alert", "session", "quarantine-list", "coa"]


def test_alert_for_an_unknown_ip_is_404(tmp_path):
    pb, fake = make_playbook(tmp_path, [ALICE])
    status, body = pb.alert({"ip": "10.80.20.222", "reason": "x"})
    assert status == 404 and fake.sent == [] and (tmp_path / "quarantine").read_text() == ""


def test_alert_with_a_nak_is_502(tmp_path):
    pb, _ = make_playbook(tmp_path, [ALICE], {"result": "CoA-NAK", "error": 503})
    status, body = pb.alert({"ip": "10.80.20.101", "reason": "x"})
    assert status == 502 and body["coa"]["error"] == 503
    assert (tmp_path / "quarantine").read_text() == "02-00-00-00-00-22\n"  # still listed: the next Accept has it


@pytest.mark.parametrize("bad", [{}, {"ip": "nope"}, {"ip": 5}, {"ip": "10.80.20.101", "reason": "x" * 1000}, []])
def test_alert_validates_its_input(tmp_path, bad):
    pb, fake = make_playbook(tmp_path, [ALICE])
    assert pb.alert(bad)[0] == 400 and fake.sent == []


def test_release_removes_and_reauthenticates(tmp_path):
    pb, fake = make_playbook(tmp_path, [ALICE])
    pb.alert({"ip": "10.80.20.101", "reason": "x"})
    status, body = pb.release({"mac": "02:00:00:00:00:22"})
    assert status == 200 and (tmp_path / "quarantine").read_text() == ""
    assert fake.sent[-1] == {"nas_ip": NAS, "mac": "02-00-00-00-00-22", "session_id": "SW1-0000000A",
                             "command": "reauthenticate"}
    assert pb.release({"mac": "02:00:00:00:00:99"})[0] == 404
    assert pb.release({"mac": "junk"})[0] == 400


def test_playbook_over_http_rejects_bad_json_and_big_bodies(tmp_path):
    pb, _ = make_playbook(tmp_path, [ALICE])
    server = services.serve(services.playbook_routes(pb), "127.0.0.1", 0)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        assert services.http_json("GET", base + "/health") == (200, {"ok": True})
        assert services.http_json("POST", base + "/alert", raw=b"{not json")[0] == 400
        assert services.http_json("POST", base + "/alert", raw=b"x" * 70000)[0] == 413
        assert services.http_json("POST", base + "/alert", {"ip": "10.80.20.101", "reason": "x"})[0] == 200
        assert services.http_json("GET", base + "/nope")[0] == 404
    finally:
        server.shutdown()
        server.server_close()


def test_useridd_http_api():
    t = useridd.Tracker()
    t.feed(acct("Start", ip="10.80.20.101"))
    t.feed(acct("Start", user="bob", mac="02-00-00-00-00-23", ip="10.80.20.102", sid="SW1-0000000B", port="eth3"))
    t.feed("garbage")
    pusher = useridd.Pusher("http://127.0.0.1:1/api/", "k")
    server = services.serve(services.useridd_routes(t, pusher, threading.Lock()), "127.0.0.1", 0)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        status, body = services.http_json("GET", base + "/sessions?ip=10.80.20.101")
        assert status == 200 and [s["user"] for s in body] == ["alice"]
        assert [s["user"] for s in services.http_json("GET", base + "/sessions?mac=02:00:00:00:00:23")[1]] == ["bob"]
        assert len(services.http_json("GET", base + "/sessions")[1]) == 2
        assert services.http_json("GET", base + "/stats")[1] == {"dropped": 1, "pushed": 0, "push_errors": 0}
        assert services.http_json("GET", base + "/auth") == (200, {})
    finally:
        server.shutdown()
        server.server_close()


def test_only_http_urls_are_fetched():
    with pytest.raises(ValueError):
        useridd.Pusher("file:///etc/passwd", "k")
    with pytest.raises(ValueError):
        services.http_json("GET", "ftp://127.0.0.1/x")


def test_mockpan_refuses_dtds():
    pan = services.MockPan("k")
    body = b'<!DOCTYPE x [<!ENTITY a "aaaa">]><uid-message><payload/></uid-message>'
    assert pan.api({"type": ["user-id"], "key": ["k"]}, body)[0] == 400


def test_lines_from_both_logs_are_fed_in_time_order():
    stop = acct("Stop", ip="10.80.20.101", ts=1800000100)
    interim = acct("Interim-Update", ip="10.80.20.101", ts=1800000050)
    assert useridd.by_time([stop, "garbage", interim]) == ["garbage", interim, stop]
    t = useridd.Tracker()
    for line in useridd.by_time([stop, interim]):
        t.feed(line)
    assert t.sessions() == []
