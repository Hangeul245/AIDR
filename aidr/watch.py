"""폴더 감시: 새로 생기거나 바뀐 파일을 쓰기가 끝난 뒤 한 번 검사한다 (사용자 모드, 실행을 막지는 못함).

- 이벤트가 오면 대기열에 넣고, SETTLE_SECONDS 동안 조용하고 크기가 그대로일 때 검사한다
- 관찰자 스레드는 대기열에 넣기만 하고, 검사는 tick()을 부르는 쪽(메인 스레드)에서 한다
- AIDR 자신의 폴더는 무시한다 (격리·캐시가 만든 이벤트로 무한 반복하지 않게)
- 미끼 파일(decoy)은 검사하지 않고, 바뀌거나 없어지면 관찰자 스레드에서 바로 알린다 (긴 검사 중에도)
- 로그에는 파일 이름만 남긴다 (전체 경로·내용 없음)
"""
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from aidr import decoy, quarantine
from aidr.grades import ORDER

SETTLE_SECONDS = 2
MAX_PENDING = 1000
SAVE_SECONDS = 60
POLL_SECONDS = 0.5
DECOY_ALERT_SECONDS = 10
PROC_WINDOW = 30   # 미끼가 바뀌기 전 몇 초 안에 시작한 프로세스를 후보로 볼지
TEMP_SUFFIXES = {".crdownload", ".part", ".partial", ".tmp", ".download"}
OWN_DIRS = [Path(r"C:\airm") / name for name in ("quarantine", "cache", "rules", "models", "feeds")]


def _size(path):
    """파일 크기. 없어졌으면 None, 다른 이유로 못 읽으면 -1 (검사로 넘겨서 검토 필요가 되게)."""
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return None
    except OSError:
        return -1


class Watcher:
    """scan(path) → scan_file 결과. cache는 주기적으로 저장할 결과 캐시 (없어도 됨)."""

    def __init__(self, scan, log_path, cache=None, quarantine_malicious=False, own_dirs=None, clock=time.monotonic,
                 decoys=None, review=None, procs=None):
        self.scan = scan
        self.log_path = Path(log_path)
        self.cache = cache
        self.quarantine_malicious = quarantine_malicious
        self.own_dirs = [Path(d).resolve() for d in (OWN_DIRS if own_dirs is None else own_dirs)]
        self.clock = clock
        self.pending = {}   # 경로 → (마지막 이벤트 시각, 마지막으로 본 크기)
        self.lock = threading.Lock()
        self.counts = {grade: 0 for grade in ORDER}
        self.dropped = 0
        self.dropped_logged = 0
        self.saved_at = clock()
        self.decoys = decoys
        self.review = review
        self.procs = procs   # proc_watch.Recent (watch --procs), 판정에는 안 쓰고 알림에 후보로만
        self.alerted = {}   # 미끼 경로 → 마지막 알림 시각
        self.log_lock = threading.Lock()

    def on_file(self, path):
        """파일 이벤트 하나를 대기열에 넣는다 (관찰자 스레드에서 불림)."""
        path = Path(path)
        if self.decoys and self.decoys.is_decoy(path):
            status = self.decoys.status(path)
            if status != decoy.SAME:
                self._alert(path, status)
            return
        if path.suffix.lower() in TEMP_SUFFIXES:
            return
        real = path.resolve()
        if any(real.is_relative_to(d) for d in self.own_dirs):
            return
        with self.lock:
            if path not in self.pending and len(self.pending) >= MAX_PENDING:
                self.dropped += 1
                return
            self.pending[path] = (self.clock(), _size(path))

    def on_gone(self, path, what):
        """삭제·이름 바꾸기로 사라진 경로. 미끼였으면 알리고 True."""
        hit = self.decoys.under(path) if self.decoys else []
        for p in hit:
            self._alert(p, what)
        return bool(hit)

    def check_decoys(self):
        """감시를 시작할 때: 꺼져 있던 동안 바뀐 미끼를 알린다."""
        for path, status in self.decoys.check():
            if status != decoy.SAME:
                self._alert(path, status)

    def _alert(self, path, what):
        now = self.clock()
        if now - self.alerted.get(path, float("-inf")) >= DECOY_ALERT_SECONDS:
            self.alerted[path] = now
            note = ""
            if self.procs is not None:
                names = [p.name for p in self.procs.since(PROC_WINDOW)][-3:]
                if names:
                    note = " | 최근 시작: " + ", ".join(names)
            self._log(f"{path.name} | 미끼 파일 {what}{note}")

    def on_lost(self):
        """Windows 쪽 버퍼가 넘쳐 이벤트가 사라짐. 몇 개인지는 알 수 없어 1로 센다."""
        with self.lock:
            self.dropped += 1

    def tick(self):
        """쓰기가 끝난 파일을 검사한다. 주기적으로 부른다."""
        for path in self._settled():
            self._check(path)
            self._save_if_due()
        self._save_if_due()
        dropped = self.dropped
        if dropped > self.dropped_logged:
            self._log(f"이벤트 {dropped - self.dropped_logged}개 이상 버림, 검사 안 된 파일이 있을 수 있음")
            self.dropped_logged = dropped

    def _settled(self):
        now = self.clock()
        ready = []
        with self.lock:
            for path, (last, size) in list(self.pending.items()):
                if now - last < SETTLE_SECONDS:
                    continue
                current = _size(path)
                if current is not None and current != size:
                    self.pending[path] = (now, current)
                    continue
                del self.pending[path]
                if current is not None and not path.is_symlink():
                    ready.append(path)
        return ready

    def _check(self, path):
        try:
            result = self.scan(path)
            verdict, reasons = result["verdict"], result["reasons"]
            if self.review is not None:
                self.review.remember([result])
        except Exception as e:   # 파일 하나 때문에 감시가 멈추면 안 된다
            verdict, reasons = "검토 필요", [f"검사 실패: {type(e).__name__}"]
        self.counts[verdict] += 1
        if verdict == "정상":
            return
        note = ""
        if verdict == "악성" and self.quarantine_malicious:
            try:
                quarantine.quarantine(path, quarantine.DEFAULT_DIR, reason="; ".join(reasons))
                note = " | 격리함"
            except Exception:   # 오류 문자열에는 전체 경로가 들어갈 수 있어 옮기지 않는다
                note = " | 격리 실패"
        self._log(f"{path.name} | {verdict} | {reasons[0] if reasons else ''}{note}")

    def _log(self, text):
        # 파일 이름의 제어 문자·글자 방향 문자로 로그를 속이지 못하게
        text = "".join(c if c.isprintable() else "?" for c in text)
        line = f"{datetime.now():%Y-%m-%d %H:%M:%S} {text}"
        with self.log_lock:
            print(line, flush=True)
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                print("watch.log에 쓰지 못함", file=sys.stderr)

    def _save_if_due(self):
        if self.cache is not None and self.clock() - self.saved_at >= SAVE_SECONDS:
            self.cache.save()
            self.saved_at = self.clock()


class _Handler(FileSystemEventHandler):
    def __init__(self, watcher, root):
        self.watcher = watcher
        self.root = Path(root).resolve()

    def _file(self, path):
        # 새 폴더가 다른 곳을 가리키는 링크면 링크 너머 파일의 이벤트까지 온다. 감시 폴더 밖이면 받지 않는다
        if Path(path).resolve().is_relative_to(self.root):
            self.watcher.on_file(path)

    def on_created(self, event):
        if not event.is_directory:
            self._file(event.src_path)

    on_modified = on_created
    on_attrib = on_created   # 복사한 파일은 수정 시각이 원본 값이라 마지막 쓰기가 attrib으로 온다

    def on_deleted(self, event):
        self.watcher.on_gone(event.src_path, decoy.GONE)

    def on_moved(self, event):
        was_decoy = event.src_path and self.watcher.on_gone(event.src_path, "이름 바뀜")
        if not was_decoy and not event.is_directory:
            self._file(event.dest_path)

    def on_events_lost(self, event):
        self.watcher.on_lost()


def run(watcher, folders, check_decoys=False):
    """Ctrl+C까지 감시한다. 감시가 저절로 끊기면(폴더가 지워짐 등) False."""
    if sys.platform == "win32":   # 이 모듈은 다른 OS에서 import가 안 된다
        from watchdog.observers.winapi import FILE_NOTIFY_CHANGE_LAST_ACCESS, WATCHDOG_FILE_NOTIFY_FLAGS
        # 접근 시각 알림을 빼지 않으면 검사하느라 읽은 것이 다시 이벤트가 된다
        observer = Observer(notify_filter=WATCHDOG_FILE_NOTIFY_FLAGS & ~FILE_NOTIFY_CHANGE_LAST_ACCESS)
    else:
        observer = Observer()
    for folder in folders:
        observer.schedule(_Handler(watcher, folder), str(folder), recursive=True)
    observer.start()
    try:
        if check_decoys:   # 감시가 시작된 뒤에 봐야 그 사이에 바뀐 것을 놓치지 않는다
            watcher.check_decoys()
        while all(e.is_alive() for e in observer.emitters):
            watcher.tick()
            time.sleep(POLL_SECONDS)
        return False
    except KeyboardInterrupt:
        return True
    finally:
        observer.stop()
        observer.join()
        if watcher.cache is not None:
            watcher.cache.save()
