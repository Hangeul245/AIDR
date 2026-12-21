import ctypes
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import PureWindowsPath

PROVIDER = "Microsoft-Windows-Kernel-Process"
GUID = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"
@dataclass(frozen=True)
class ProcStart:
    time: float
    pid: int
    ppid: int
    name: str

def parse(event, now) -> ProcStart | None:
    if not isinstance(event, tuple) or len(event) != 2:
        return None
    event_id, data = event                     
    if event_id != 1 or not isinstance(data, dict):
        return None
    try:
        pid = int(data.get("ProcessID"))               # 키 이름 (출력에서 대문자 ID 쪽)
        ppid = int(data.get("ParentProcessID"))
    except (TypeError, ValueError):            # 키가 없으면 None → TypeError, 숫자가 아니면 ValueError
        return None
    image = data.get("ImageName")
    if not isinstance(image, str):
        return None
    return ProcStart(time=now, pid=pid, ppid=ppid, name=PureWindowsPath(image).name)
    
        

class Recent:
    def __init__(self, keep_seconds=60, max_items=500, clock=time.monotonic):
        self.keep = keep_seconds 
        self.clock = clock 
        self.items = deque(maxlen=max_items) 
        self.lock = threading.Lock()

    def add(self, p):
        with self.lock:
            self.items.append(p)


    def since(self, seconds):
        with self.lock: 
            now = self.clock()
            result = []
            for p in self.items:
                if now - p.time <= seconds:
                    result.append(p)
            return result

def is_admin():
    if sys.platform != "win32":
        return False
    return bool(ctypes.windll.shell32.IsUserAnAdmin())

class EtwSource:
    def __init__(self, recent):
        self.recent = recent
        self.job = None

    def start(self):
        import etw                             # 여기서 import (CI ubuntu 보호)
        providers = [etw.ProviderInfo(PROVIDER, etw.GUID(GUID))]
        self.job = etw.ETW(providers=providers, event_callback=self._on_event, task_name_filters="PROCESSSTART")
        self.job.start()

    def _on_event(self, x):
        p = parse(x, time.monotonic())
        if p is not None:
            self.recent.add(p)

    def stop(self):
        if self.job is not None:
            self.job.stop()