import json

import pytest

from aidr import confirm
from aidr.confirm import AllowOnce, ConfirmError, Requests, valid_id

SHA = "ab" * 32   # 가짜 해시 64자


def _result(path="C:\\Users\\someone\\secret_folder\\evil.exe", verdict="악성"):
    return {"path": path, "sha256": SHA, "verdict": verdict, "reasons": ["하나", "둘", "셋", "넷"]}


@pytest.fixture
def clock():
    """가짜 시계: clock.now[0]을 바꾸면 시간이 흐른 것처럼"""
    now = [1000.0]
    f = lambda: now[0]
    f.now = now
    return f


@pytest.fixture
def allow(tmp_path, clock):
    return AllowOnce(tmp_path / "allow_once.json", clock=clock)


@pytest.fixture
def requests(tmp_path, allow, clock):
    return Requests(tmp_path / "confirm", tmp_path / confirm.LOG_NAME, allow, clock=clock)


def test_valid_id():
    assert valid_id("0123456789abcdef") is True
    assert valid_id("../allow_once") is False
    assert valid_id("ABCDEF0123456789") is False  # 대문자 불가
    assert valid_id("0123456789abcde") is False   # 15자 불가
    assert valid_id(None) is False                # None 불가
    # "../allow_once" , "ABCDEF0123456789"(대문자), 15자, None → False


def test_allow_once_is_single_use(allow):
    allow.grant(SHA)
    assert allow.consume(SHA) is True
    assert allow.consume(SHA) is False
    # grant(SHA) → consume(SHA) True → 한 번 더 consume False


def test_allow_once_expires(allow, clock):
    allow.grant(SHA)
    clock.now[0] += 61
    assert allow.consume(SHA) is False  
    # grant → clock.now[0] += 61 → consume False


def test_broken_allow_file_allows_nothing(allow):
    allow.path.write_text("{깨짐", encoding="utf-8")
    assert allow.consume(SHA) is False 
     # allow.path에 "{깨짐" 쓰기 → consume False (에러 안 나야 함)


def test_request_has_no_path(requests, tmp_path):
    req_id = requests.create(_result())
    r = (tmp_path / "confirm" / f"{req_id}.json").read_text(encoding="utf-8")
    assert "secret_folder" not in r
    info = requests.show(req_id)
    assert info["name"] == "evil.exe"
    assert "sha256" not in info    
    # 저장된 파일 글자에 "secret_folder"가 없고, show 결과 name이 "evil.exe", 키에 "sha256" 없음


def test_answer_run_once_grants_and_deletes_request(requests, allow):
    req_id = requests.create(_result())
    assert requests.answer(req_id, "run_once") == "run_once"
    assert allow.consume(SHA) is True
    # create → answer(id, "run_once") == "run_once" → allow.consume(SHA) True
    with pytest.raises(ConfirmError):
        requests.answer(req_id, "run_once")
    # 같은 id로 다시 answer → pytest.raises(ConfirmError)


def test_cancel_grants_nothing(requests, allow):
    req_id = requests.create(_result())
    assert requests.answer(req_id, "cancel")
    assert allow.consume(SHA) is False  
     # create → answer(id, "cancel") → allow.consume(SHA) False


def test_bad_choice_and_bad_id(requests):
    req_id = requests.create(_result())
    with pytest.raises(ConfirmError):
        requests.answer(req_id, "always")
    with pytest.raises(ConfirmError):
        requests.show("../x")
    # answer(id, "always") → ConfirmError (영구 허용 같은 건 없음)     
    # show("../x") → ConfirmError


def test_old_request_is_rejected(requests, clock):
    req_id = requests.create(_result())
    clock.now[0] += (confirm.REQUEST_SECONDS + 1) 
    with pytest.raises(ConfirmError):
        requests.show(req_id)

    with pytest.raises(ConfirmError):
        requests.answer(req_id, "run_once")
    # create → clock.now[0] += confirm.REQUEST_SECONDS + 1
    # show, answer 둘 다 ConfirmError


def test_answer_logs_first(requests, allow, tmp_path):
    req_id = requests.create(_result())
    requests.answer(req_id, "run_once")
    log_file = tmp_path / confirm.LOG_NAME
    lines = requests.log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    allow = json.loads(lines[0])
    assert allow["data"] == {"sha256": SHA[:12], "choice": "run_once"}
    # run_once 답 → 로그 파일 줄을 json.loads로 읽어서 data == {"sha256": SHA[:12], "choice": "run_once"}
    assert "evil.exe" not in lines[0]  
    # 로그 줄 전체 글자에 "evil.exe" 없음


def test_no_log_no_allow(tmp_path, allow, clock):
    fresh_allow = AllowOnce(tmp_path / "allow_once.json", clock=clock)
    (tmp_path / "log").mkdir()
    r = Requests(tmp_path / "confirm", tmp_path / "log", allow, clock=clock)
    req_id = r.create(_result())
    with pytest.raises(ConfirmError):
        r.answer(req_id, "run_once")
    assert allow.consume(SHA) is False
    # 로그 경로를 폴더로 만들어 둠: (tmp_path / "log").mkdir()
    # r = Requests(tmp_path / "confirm", tmp_path / "log", allow, clock=clock)
    # create → answer(id, "run_once") → ConfirmError
    # allow.consume(SHA) False (로그 못 남기면 허용도 없음)