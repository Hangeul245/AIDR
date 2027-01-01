import json
import types

import pytest

from aidr import detonate as d


class FakeVBox:
    def __init__(self, report=None, cable="off", nic="nat"):
        self.calls = []
        self.report = report if report is not None else {"started": True, "processes": []}
        self.cable, self.nic = cable, nic

    def __call__(self, argv, **kw):
        self.calls.append(argv[1:])
        a = argv[1:]
        out = ""
        if a[0] == "showvminfo":
            out = f'VMState="poweroff"\nnic1="{self.nic}"\ncableconnected1="{self.cable}"\nnic2="none"\n'
        elif a[:2] == ["snapshot", "vm"] and a[2] == "list":
            out = 'SnapshotName="aidr-clean"\nSnapshotUUID="x"\n'
        elif a[0] == "guestcontrol" and a[2] == "run" and "powershell.exe" in a:
            out = "잡음\nAIDR-REPORT-BEGIN\n" + json.dumps(self.report) + "\nAIDR-REPORT-END\n"
        return types.SimpleNamespace(returncode=0, stdout=out.encode("utf-8"), stderr=b"")


@pytest.fixture
def ready(tmp_path, monkeypatch):
    vbox = tmp_path / "VBoxManage.exe"
    vbox.write_bytes(b"")
    pw = tmp_path / "pw.txt"
    pw.write_text("secret-pass", encoding="utf-8")
    monkeypatch.setattr(d, "VBOX", vbox)
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ test")
    cfg = {"vm": "vm", "snapshot": "aidr-clean", "user": "aidr", "passfile": str(pw)}
    return cfg, sample


def test_connected_network_is_refused_before_start(ready):
    cfg, sample = ready
    fake = FakeVBox(cable="on")
    with pytest.raises(d.SandboxError):
        d.run(sample, cfg, runner=fake, sleep=lambda s: None)
    assert not any(c[0] == "startvm" for c in fake.calls)


def test_run_reports_decoy_change_as_malicious_and_restores(ready):
    cfg, sample = ready
    fake = FakeVBox(report={"started": True, "decoys_changed": 3, "processes": [{"name": "s.exe", "cmd": "s.exe"}]})
    r = d.run(sample, cfg, runner=fake, sleep=lambda s: None)
    assert r["grade"] == "악성" and "미끼 파일 3개를 바꾸거나 지움" in r["reasons"]
    assert fake.calls[-1][:3] == ["snapshot", "vm", "restore"]
    flat = " ".join(" ".join(c) for c in fake.calls)
    assert "secret-pass" not in flat and "--passwordfile" in flat


def test_non_executable_is_refused(ready, tmp_path):
    cfg, _ = ready
    f = tmp_path / "a.txt"
    f.write_text("x", encoding="utf-8")
    with pytest.raises(d.SandboxError):
        d.run(f, cfg, runner=FakeVBox(), sleep=lambda s: None)


def test_missing_report_markers_fail():
    with pytest.raises(d.SandboxError):
        d.parse_report("그냥 출력")


def test_judge_persistence_is_suspicious():
    g, reasons, _ = d.judge({"run_keys_added": ["HKCU:\\...\\Run\\x = c:\\x.exe"]})
    assert g == "의심" and reasons[0].startswith("시작 프로그램 등록")


def test_judge_nothing_is_normal_and_shadow_delete_is_malicious():
    assert d.judge({"processes": []})[0] == "정상"
    g, reasons, _ = d.judge({"processes": [{"name": "cmd.exe", "cmd": "vssadmin delete shadows /all /quiet"}]})
    assert g == "악성" and "위험 명령 실행: 섀도 복사본 삭제 명령" in reasons


def test_judge_two_weak_signals_are_suspicious():
    g, _, signals = d.judge({"processes": [{"name": "powershell.exe", "cmd": "powershell.exe -enc AAAA"}],
                             "connections": ["10.0.0.1:443"]})
    assert g == "의심" and len(signals) == 2
