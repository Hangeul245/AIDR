"""큰 PE 파일 처리 (12/19, 기획 검토 안건 1).

- layout: PE 헤더와 섹션 표만 고정 구조로 읽어서 본체(섹션 끝)와 덧붙은 데이터(오버레이)를 나눈다.
  pefile 같은 파서를 본 프로세스에서 돌리지 않으려고, 정해진 위치의 숫자 몇 개만 범위를 확인하며 읽는다
- looks_empty: 큰 영역을 띄엄띄엄 몇 블록만 읽어서 거의 한 가지 바이트로 채워졌는지 본다.
  설치 파일의 덧붙은 데이터는 압축된 설치 데이터라 꽉 차 있고, 크기를 부풀린 악성코드는 비어 있다 (MITRE T1027.001)
- 기준 숫자는 결과에 남기지 않는다
"""
import os
import struct
from collections import Counter

MAX_SECTIONS = 96
SAMPLES = 16
BLOCK = 64 * 1024
EMPTY_BYTE_SHARE = 0.9     # 블록 안에서 가장 흔한 바이트가 이 비율 이상이면 빈 블록
EMPTY_BLOCK_SHARE = 0.9    # 샘플 블록 중 이 비율 이상이 비면 빈 영역
BIG_REGION = 32 * 1024 * 1024


def layout(f, size):
    """열린 파일 → {"body_end", "sections": [(시작, 크기), ...], "overlay": (시작, 크기)} 또는 None (PE가 아니거나 구조가 이상함)."""
    f.seek(0)
    head = f.read(64)
    if len(head) < 64 or head[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    if e_lfanew + 24 > size:
        return None
    f.seek(e_lfanew)
    pe = f.read(24)
    if len(pe) < 24 or pe[:4] != b"PE\0\0":
        return None
    nsec, = struct.unpack_from("<H", pe, 6)
    opt_size, = struct.unpack_from("<H", pe, 20)
    if not 0 < nsec <= MAX_SECTIONS:
        return None
    table = e_lfanew + 24 + opt_size
    f.seek(table)
    raw = f.read(40 * nsec)
    if len(raw) < 40 * nsec:
        return None
    sections, body_end = [], table + 40 * nsec
    for i in range(nsec):
        rsize, rptr = struct.unpack_from("<II", raw, 40 * i + 16)
        if rsize == 0:
            continue
        if rptr >= size:
            return None
        rsize = min(rsize, size - rptr)
        sections.append((rptr, rsize))
        body_end = max(body_end, rptr + rsize)
    body_end = min(body_end, size)
    return {"body_end": body_end, "sections": sections, "overlay": (body_end, size - body_end)}


def looks_empty(f, start, length, samples=SAMPLES, block=BLOCK):
    """영역 [start, start+length)를 고르게 samples블록만 읽어 거의 비었는지."""
    if length <= 0:
        return False
    block = min(block, length)
    step = max(1, (length - block) // max(1, samples - 1))
    empty = n = 0
    for i in range(samples):
        off = start + min(i * step, length - block)
        f.seek(off)
        data = f.read(block)
        if not data:
            break
        n += 1
        top = Counter(data).most_common(1)[0][1]
        empty += top >= EMPTY_BYTE_SHARE * len(data)
    return n > 0 and empty >= EMPTY_BLOCK_SHARE * n


def inspect(path):
    """큰 PE → {"body_end", "overlay_bytes", "inflated": 부풀린 것으로 보이는 영역 크기(바이트) 또는 0}. PE가 아니면 None."""
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        lay = layout(f, size)
        if lay is None:
            return None
        regions = [lay["overlay"], *lay["sections"]]
        inflated = sum(n for s, n in regions if n >= BIG_REGION and looks_empty(f, s, n))
    return {"body_end": lay["body_end"], "overlay_bytes": lay["overlay"][1], "inflated": inflated}
