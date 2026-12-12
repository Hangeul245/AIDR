import json

from aidr.audit_log import AuditLog, verify
from aidr.supervisor import Supervisor


def fake(*answers):
    it = iter(answers)
    return lambda messages: next(it)


def lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def test_chain_verifies(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p, clock=lambda: 1.0)
    for i in range(3):
        log.write("e", {"i": i})
    assert verify(p) == (True, None)


def test_continues_after_reopen(tmp_path):
    p = tmp_path / "audit.jsonl"
    AuditLog(p).write("a")
    AuditLog(p).write("b")
    assert verify(p) == (True, None)
    assert [json.loads(l)["seq"] for l in lines(p)] == [0, 1]


def test_edited_line_is_caught(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    for g in ("의심", "악성", "의심"):
        log.write("on_end", {"result": g})
    rows = lines(p)
    rows[1] = rows[1].replace("악성", "정상")
    p.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert verify(p) == (False, 1)


def test_deleted_line_is_caught(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    for i in range(3):
        log.write("e", {"i": i})
    rows = lines(p)
    p.write_text(rows[0] + "\n" + rows[2] + "\n", encoding="utf-8")
    assert verify(p) == (False, 1)


def test_supervisor_run_is_logged_without_content(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    sup = Supervisor(fake("비밀 계획 내용", "의심"), hooks=log.hooks())
    out = sup.run("정상", {})
    assert out["grade"] == "의심"
    events = [json.loads(l)["event"] for l in lines(p)]
    assert events == ["before_llm", "after_llm", "before_llm", "after_llm", "on_end"]
    assert "비밀" not in p.read_text(encoding="utf-8")
    assert verify(p) == (True, None)


def test_log_failure_means_review(tmp_path):
    log = AuditLog(tmp_path / "없는폴더" / "audit.jsonl")
    out = Supervisor(fake("계획", "정상"), hooks=log.hooks()).run("정상", {})
    assert out["grade"] == "검토 필요"
    assert out["reason"] == "훅 실패: before_llm"
