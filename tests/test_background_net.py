"""core.background_net: nothing in the background without a yes, and a log of it."""
from __future__ import annotations

import json
import os
import stat
import threading

import pytest

from core import background_net as BN


class Store:
    def __init__(self):
        self.values = {}
        self.legacy = {}

    def gate(self, tmp_path):
        return BN.Gate(self.values.get, self.values.__setitem__, BN.ConnectionLog(tmp_path / "bg.log"),
                       legacy=self.legacy.get)


class Asker:
    def __init__(self):
        self.shown = []
        self.dismissed = []

    def __call__(self, pid, answer, window):
        self.shown.append((pid, answer))
        return lambda: self.dismissed.append(pid)


@pytest.fixture
def setup(tmp_path):
    store = Store()
    gate = store.gate(tmp_path)
    asker = Asker()
    gate.set_asker(asker)
    return store, gate, asker


def results(gate):
    return [(e["purpose"], e["result"]) for e in gate.log.entries()]


def test_nothing_runs_before_the_answer(setup):
    _store, gate, asker = setup
    ran = []
    gate.request("update_check", lambda: ran.append(1))
    assert ran == [] and [p for p, _a in asker.shown] == ["update_check"]


def test_yes_is_for_this_one_time(setup):
    store, gate, asker = setup
    ran = []
    gate.request("update_check", lambda: ran.append(1))
    asker.shown[0][1](BN.ONCE)
    assert ran == [1] and store.values == {}
    gate.request("update_check", lambda: ran.append(2))
    assert ran == [1] and len(asker.shown) == 2


def test_always_is_remembered(setup):
    store, gate, asker = setup
    ran = []
    gate.request("update_check", lambda: ran.append(1))
    asker.shown[0][1](BN.ALWAYS)
    assert store.values == {"update_check": BN.ALLOW}
    gate.request("update_check", lambda: ran.append(2))
    assert ran == [1, 2] and len(asker.shown) == 1


def test_no_refuses_logs_and_asks_again(setup):
    store, gate, asker = setup
    ran, refused = [], []
    gate.request("update_check", lambda: ran.append(1), on_refused=lambda: refused.append(1))
    asker.shown[0][1](BN.NO)
    assert ran == [] and refused == [1] and store.values == {}
    assert results(gate) == [("update_check", "refused: answered no")]
    gate.request("update_check", lambda: ran.append(2))
    assert len(asker.shown) == 2


def test_a_second_answer_of_one_question_does_nothing(setup):
    _store, gate, asker = setup
    ran = []
    gate.request("update_check", lambda: ran.append(1))
    answer = asker.shown[0][1]
    answer(BN.NO)
    answer(BN.ONCE)
    assert ran == []


def test_one_question_at_a_time(setup):
    _store, gate, asker = setup
    ran = []
    gate.request("update_check", lambda: ran.append("u"))
    gate.request("companion_check", lambda: ran.append("c"))
    gate.request("update_check", lambda: ran.append("u2"))
    assert [p for p, _a in asker.shown] == ["update_check"]
    asker.shown[0][1](BN.ONCE)
    assert [p for p, _a in asker.shown] == ["update_check", "companion_check"]
    asker.shown[1][1](BN.ONCE)
    assert ran == ["u2", "c"] and len(asker.shown) == 2


def test_never_is_refused_without_a_question_and_logged_once(setup):
    store, gate, asker = setup
    store.values["update_check"] = BN.NEVER
    ran = []
    gate.request("update_check", lambda: ran.append(1))
    gate.request("update_check", lambda: ran.append(1))
    assert ran == [] and asker.shown == []
    assert results(gate) == [("update_check", "refused: set to never")]


def test_without_a_window_only_an_allowed_purpose_runs(tmp_path, caplog):
    store = Store()
    gate = store.gate(tmp_path)
    ran = []
    with caplog.at_level("INFO"):
        gate.request("update_check", lambda: ran.append(1))
        gate.request("update_check", lambda: ran.append(1))
    assert ran == [] and results(gate) == [("update_check", "refused: no window to ask in")]
    assert len([r for r in caplog.records if "no window" in r.getMessage()]) == 1
    store.values["update_check"] = BN.ALLOW
    gate.request("update_check", lambda: ran.append(2))
    assert ran == [2]


def test_an_asker_that_cannot_show_is_no_window(setup):
    _store, gate, _asker = setup
    gate.set_asker(lambda pid, answer, window: None)
    ran = []
    gate.request("update_check", lambda: ran.append(1))
    assert ran == [] and results(gate) == [("update_check", "refused: no window to ask in")]


def test_a_policy_changed_while_asked_settles_the_question(setup):
    _store, gate, asker = setup
    ran = []
    gate.request("update_check", lambda: ran.append("u"))
    gate.request("companion_check", lambda: ran.append("c"))
    gate.set_policy("update_check", BN.ALLOW)
    assert ran == ["u"] and asker.dismissed == ["update_check"]
    assert [p for p, _a in asker.shown] == ["update_check", "companion_check"]
    gate.set_policy("companion_check", BN.NEVER)
    assert ran == ["u"]


def test_a_failing_asker_or_job_does_not_stop_the_queue(setup):
    _store, gate, asker = setup
    ran = []

    def boom():
        raise RuntimeError("x")

    gate.request("update_check", boom)
    gate.request("companion_check", lambda: ran.append("c"))
    asker.shown[0][1](BN.ONCE)
    asker.shown[1][1](BN.ONCE)
    assert ran == ["c"]


def test_the_legacy_setting_counts_until_a_policy_is_stored(setup):
    store, gate, _asker = setup
    store.legacy["update_check"] = BN.NEVER
    assert gate.policy("update_check") == BN.NEVER
    store.values["update_check"] = BN.ASK
    assert gate.policy("update_check") == BN.ASK


def test_a_broken_stored_value_asks(setup):
    store, gate, _asker = setup
    store.values["update_check"] = "yes please"
    assert gate.policy("update_check") == BN.ASK


def test_the_session_logs_host_port_result_and_bytes(tmp_path):
    log = BN.ConnectionLog(tmp_path / "bg.log")
    with BN.session(log, "update_check"):
        BN.contacted("https://api.github.com/repos/o/r/releases/latest?token=SECRET")
        BN.received(100)
        BN.received(23)
        BN.contacted("https://release-assets.githubusercontent.com/x/axross.bin")
    entries = log.entries()
    assert [(e["host"], e["port"], e["result"], e["bytes"]) for e in entries] == [
        ("api.github.com", 443, "ok", 123),
        ("release-assets.githubusercontent.com", 443, "ok", 0)]
    text = (tmp_path / "bg.log").read_text()
    for secret in ("SECRET", "releases/latest", "axross.bin", "repos"):
        assert secret not in text


def test_a_failed_session_names_the_kind_of_error_only(tmp_path):
    log = BN.ConnectionLog(tmp_path / "bg.log")
    with pytest.raises(OSError):
        with BN.session(log, "update_check"):
            BN.contacted("https://api.github.com/x")
            raise OSError("/home/me/secret.txt")
    assert log.entries()[0]["result"] == "failed: OSError"
    assert "secret" not in (tmp_path / "bg.log").read_text()


def test_outside_a_session_nothing_is_recorded(tmp_path):
    BN.contacted("https://api.github.com/x")
    BN.received(3)
    seen = []
    log = BN.ConnectionLog(tmp_path / "bg.log")
    with BN.session(log, "update_check"):
        other = threading.Thread(target=lambda: (BN.contacted("https://evil.example/"), seen.append(1)))
        other.start()
        other.join()
    assert seen == [1] and log.entries() == []


def test_the_log_is_private_bounded_and_can_be_cleared(tmp_path):
    log = BN.ConnectionLog(tmp_path / "d" / "bg.log", max_entries=50)
    for n in range(400):
        log.add("reconnect", f"h{n}.example", 22, "ok")
    path = tmp_path / "d" / "bg.log"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert len(path.read_text().splitlines()) <= 50 + 25
    assert log.entries()[-1]["host"] == "h399.example"
    log.clear()
    assert log.entries() == []


def test_the_log_takes_no_url_path_or_odd_text_as_host(tmp_path):
    log = BN.ConnectionLog(tmp_path / "bg.log")
    log.add("reconnect", "user:pw@host.example/path/file name\n{", 22, "ok")
    assert log.entries()[0]["host"] == "host.example"


def test_loopback_is_not_logged_as_unattended(tmp_path):
    gate = Store().gate(tmp_path)
    for host in ("localhost", "127.0.0.1", "::1"):
        gate.note("llm_check", host, 11434, "ok")
    assert gate.log.entries() == []
    gate.note("reconnect", "server.example", 22, "ok")
    assert results(gate) == [("reconnect", "ok")]


def test_broken_lines_and_links_in_the_log(tmp_path):
    path = tmp_path / "bg.log"
    path.write_text('not json\n[1]\n{"purpose": "reconnect", "time": 1}\n')
    assert len(BN.ConnectionLog(path).entries()) == 1
    target = tmp_path / "other"
    target.write_text("keep")
    link = tmp_path / "link.log"
    link.symlink_to(target)
    BN.ConnectionLog(link).add("reconnect", "a.example", 22, "ok")
    assert target.read_text() == "keep"


def test_an_unwritable_log_never_raises(tmp_path):
    (tmp_path / "file").write_text("")
    BN.ConnectionLog(tmp_path / "file" / "bg.log").add("reconnect", "a.example", 22, "ok")


def test_an_odd_port_never_breaks_the_caller(tmp_path):
    gate = Store().gate(tmp_path)
    gate.note("reconnect", "server.example", object(), "ok")
    gate.log.add("reconnect", "server.example", "22x", "ok")
    assert [e["port"] for e in gate.log.entries()] == [0, 0]
