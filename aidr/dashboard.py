"""대시보드 (5주차 검사·리포트 화면, 12/17 2차: IDS 관리자 화면 참고). 검사 기록 → 개요 / 탐지 / 검사 기록 세 화면.

- 같은 JS(APP_JS)로 두 가지를 만든다
  1. 정적 HTML 하나 (python -m aidr dashboard --out 파일.html): 데이터를 페이지 안에 넣고 브라우저로 연다
  2. Tauri 앱 화면 (python -m aidr dashboard --build-ui ui/dist): 데이터는 앱이 파이썬을 불러 받아 온다
- 화면에 넣는 글자는 전부 textContent로만 넣는다 (innerHTML 안 씀). 그래프도 SVG 요소를 직접 만든다
- 외부 파일·라이브러리·네트워크 없음. 정적 HTML은 CSP에 스크립트 해시만 허용
- 2차에서 늘린 것 (Wazuh·Security Onion·CrowdStrike 콘솔 참고)
  - 엔진 상태 줄: 해시 목록 수, YARA 규칙 수, ML 모델, AI 분석, 마지막 검사 (임계값 숫자는 넣지 않음)
  - 등급별 쌓은 막대 그래프, 등급 분포, 탐지 엔진별 개수
  - 탐지 화면: 정상이 아닌 파일만 모은 목록. 등급 필터, 이름·근거 검색
  - 검사 기록 화면: 검사 한 번이 한 줄. 누르면 그 검사의 탐지만
"""
import base64
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

RISK = ("악성", "의심")
GRADES = ("악성", "의심", "검토 필요", "정상")
RANK = {"정상": 0, "검토 필요": 1, "의심": 2, "악성": 3}
ENGINES = ("해시", "YARA", "ML", "스크립트", "매크로", "AI", "오류")
ENGINE_PREFIX = (("악성 해시", "해시"), ("YARA", "YARA"), ("ML", "ML"), ("스크립트", "스크립트"), ("매크로", "매크로"))
MAX_ALERTS = 300
MAX_SCANS = 50


def engines_of(item):
    """근거 문장 → 어느 검사에서 나왔는지. '약한 신호 N개가 겹침'은 엔진이 아니라 빼고, 실패 문장은 '오류'."""
    out = set()
    for text in item.get("found", []):
        if "실패" in text:
            out.add("오류")
            continue
        for prefix, name in ENGINE_PREFIX:
            if text.startswith(prefix):
                out.add(name)
                break
    ai = item.get("ai") or {}
    if ai.get("failed"):
        out.add("오류")
    elif RANK.get(ai.get("grade"), -1) > RANK.get(item.get("scan_grade"), 0):
        out.add("AI")
    return [e for e in ENGINES if e in out]


def build(records, days=7, now=None, status=None):
    """history.load() 결과 → 화면 데이터 dict. status는 엔진 상태(engine_status 결과, 없으면 None)."""
    now = now or datetime.now().astimezone()
    today = now.date()
    dates = [today - timedelta(days=i) for i in range(days - 1, -1, -1)]
    per_day = {d: {"date": d.strftime("%m/%d"), "files": 0, "risky": 0, "review": 0, "ai": 0} for d in dates}
    stack = {d: dict({"date": d.strftime("%m/%d")}, **{g: 0 for g in GRADES}) for d in dates}
    totals = {"scans": 0, "files": 0, "악성": 0, "의심": 0, "검토 필요": 0, "정상": 0, "ai": 0, "ai_cached": 0}
    findings = Counter()
    engines = Counter()
    alerts, scans = [], []
    for idx, rec in enumerate(records):
        when = datetime.fromisoformat(rec["scanned_at_iso"]).astimezone(now.tzinfo)
        d = when.date()
        if d not in per_day:
            continue
        s = rec.get("summary", {})
        ai = rec.get("ai", {})
        day = per_day[d]
        day["files"] += rec.get("total", 0)
        day["risky"] += sum(s.get(g, 0) for g in RISK)
        day["review"] += s.get("검토 필요", 0)
        day["ai"] += ai.get("files", 0)
        for g in GRADES:
            stack[d][g] += s.get(g, 0)
            totals[g] += s.get(g, 0)
        totals["scans"] += 1
        totals["files"] += rec.get("total", 0)
        totals["ai"] += ai.get("files", 0)
        totals["ai_cached"] += ai.get("cached", 0)
        short = when.strftime("%m/%d %H:%M")
        scans.append({"id": idx, "time": short, "root": rec.get("root"), "total": rec.get("total", 0),
                      "summary": {g: s.get(g, 0) for g in GRADES}, "llm": bool(rec.get("llm")),
                      "ai": ai.get("files", 0)})
        for item in rec.get("items", []):
            if item.get("grade") == "정상":
                continue
            findings.update(set(item.get("found", [])))
            eng = engines_of(item)
            engines.update(eng)
            alerts.append(dict(item, time=short, root=rec.get("root"), scan=idx, engines=eng))
    latest = None
    if records:
        last = records[-1]
        latest = {"root": last.get("root"), "scanned_at": last.get("scanned_at"), "llm": bool(last.get("llm")),
                  "summary": last.get("summary", {}), "items": last.get("items", [])}
    alerts.sort(key=lambda a: (-a["scan"], -RANK.get(a.get("grade"), 0), a.get("name", "")))
    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M"),
        "period": days,
        "days": [per_day[d] for d in dates],
        "stack": [stack[d] for d in dates],
        "totals": totals,
        "latest": latest,
        "findings": findings.most_common(8),
        "engines": [[e, engines[e]] for e in ENGINES if engines[e]],
        "alerts": alerts[:MAX_ALERTS],
        "alerts_total": len(alerts),
        "scans": list(reversed(scans))[:MAX_SCANS],
        "status": status,
    }


RULE_LINE = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+\w+", re.M)


def engine_status(hash_paths, rules_path, models_path, feed_path=None):
    """엔진 상태 줄에 쓸 값. 숫자는 개수만 (해시 값, 규칙 내용, 임계값은 넣지 않는다)."""
    from aidr.hashes import load_hash_list
    bad = set()
    for p in hash_paths:
        try:
            bad |= set(load_hash_list(p))
        except (OSError, ValueError):
            continue
    rules = None
    for rp in ([rules_path] if isinstance(rules_path, (str, Path)) else rules_path):   # 저장소 규칙 + 저장소 밖 규칙(있으면)
        try:
            n = len(RULE_LINE.findall(Path(rp).read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
        rules = (rules or 0) + n
    feed = None
    if feed_path:
        try:
            feed = datetime.fromtimestamp(Path(feed_path).stat().st_mtime).strftime("%m/%d %H:%M")
        except OSError:
            feed = None
    return {"hashes": len(bad), "feed_updated": feed, "rules": rules,
            "ml": (Path(models_path) / "thresholds.json").exists()}


STYLE = """
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0;background:#09090b;color:#e4e4e7;font:13px/1.5 system-ui,-apple-system,"Segoe UI","Malgun Gothic",sans-serif}
.app{display:flex;min-height:100vh}
nav{width:208px;flex:none;border-right:1px solid #1f1f23;padding:14px 10px;display:flex;flex-direction:column;gap:2px;background:#0b0b0d}
.brand{font-weight:700;font-size:16px;padding:4px 10px 16px;letter-spacing:.3px}.brand span{color:#71717a;font-weight:400;font-size:12px;margin-left:6px}
.sect{color:#52525b;font-size:11px;padding:10px 10px 4px}
.menu{padding:7px 10px;border-radius:6px;color:#a1a1aa;cursor:pointer;display:flex;justify-content:space-between}.menu:hover{background:#141417}
.menu.on{background:#18181b;color:#fafafa}.menu.off{color:#52525b;cursor:default}.menu.off:hover{background:none}
.menu small{color:#52525b}.menu .cnt{color:#a1a1aa;font-size:11px;background:#1f1f23;border-radius:9px;padding:0 7px}
.navfoot{margin-top:auto;padding:10px;color:#71717a;font-size:12px;border-top:1px solid #1f1f23}
main{flex:1;min-width:0}
header{display:flex;align-items:center;gap:12px;padding:10px 22px;border-bottom:1px solid #1f1f23;min-height:54px}
header h1{font-size:15px;margin:0;font-weight:600}header .where{color:#71717a;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.scan{display:flex;gap:8px;align-items:center}.scan input[type=text]{width:280px;background:#111113;border:1px solid #27272a;color:#eee;border-radius:6px;padding:6px 10px}
button{background:#e4e4e7;color:#09090b;border:0;border-radius:6px;padding:6px 14px;font:inherit;font-weight:600;cursor:pointer}
button:disabled{opacity:.45;cursor:default}button.ghost{background:#18181b;color:#a1a1aa;border:1px solid #27272a;font-weight:500}
.pill{border:1px solid #27272a;border-radius:6px;padding:5px 10px;color:#a1a1aa;white-space:nowrap}
.wrap{padding:18px 22px;display:flex;flex-direction:column;gap:14px}
.panel{border:1px solid #1f1f23;border-radius:10px;background:#0c0c0e;min-width:0}
.ph{display:flex;justify-content:space-between;align-items:center;padding:10px 14px;border-bottom:1px solid #1f1f23;color:#71717a;font-size:12px}.ph b{color:#e4e4e7;font-size:13px}
.ph a{color:#a1a1aa;cursor:pointer}.ph a:hover{color:#fafafa}
.status{display:grid;grid-template-columns:repeat(5,1fr)}
.st{padding:10px 14px;border-right:1px solid #1f1f23;min-width:0}.st:last-child{border-right:0}.st .t{color:#71717a;font-size:11px}
.st .v{font-weight:600;margin-top:2px;display:flex;align-items:center;gap:6px}.st .s{color:#52525b;font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dot{width:7px;height:7px;border-radius:50%;background:#52525b;display:inline-block}.dot.ok{background:#22c55e}.dot.bad{background:#ef4444}
.cards{display:grid;grid-template-columns:repeat(4,1fr)}
.card{padding:13px 16px;border-right:1px solid #1f1f23;cursor:pointer}.card:last-child{border-right:0}
.card.on{background:#131316;box-shadow:inset 0 -2px 0 #e4e4e7}.card .t{color:#a1a1aa;font-size:12px;display:flex;align-items:center;gap:6px}
.card .v{font-size:28px;font-weight:600;margin-top:2px}.card .s{color:#71717a;font-size:12px}
.sw{width:8px;height:8px;border-radius:2px;display:inline-block;flex:none}
.c0{background:#ef4444}.c1{background:#f97316}.c2{background:#eab308}.c3{background:#3f3f46}.cai{background:#3b82f6}
.g0{color:#f87171}.g1{color:#fb923c}.g2{color:#facc15}.g3{color:#71717a}
.chartrow{display:grid;grid-template-columns:1fr 260px;border-top:1px solid #1f1f23}
.chart{padding:10px 14px 4px;min-width:0}.chart svg{width:100%;height:210px;display:block}
.legend{display:flex;gap:12px;color:#71717a;font-size:11px;padding:0 14px 8px}.legend span{display:flex;align-items:center;gap:5px}
.dist{border-left:1px solid #1f1f23;padding:12px 14px}.dist .k{color:#71717a;font-size:11px;margin-bottom:8px}
.bar{margin:8px 0}.bar .l{display:flex;justify-content:space-between;font-size:12px;color:#a1a1aa}.bar .l b{color:#e4e4e7;font-weight:500}
.track{height:6px;background:#18181b;border-radius:3px;margin-top:4px;overflow:hidden}.fill{height:100%;border-radius:3px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.list{padding:4px 14px 8px}.li{display:flex;justify-content:space-between;gap:10px;padding:6px 0;border-bottom:1px solid #151518}.li:last-child{border-bottom:0}
.li .n{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#d4d4d8}.li .c{color:#a1a1aa}
table{width:100%;border-collapse:collapse;table-layout:fixed}
th{text-align:left;color:#71717a;font-weight:500;font-size:11px;padding:8px 10px;border-bottom:1px solid #1f1f23}
td{padding:8px 10px;border-bottom:1px solid #151518;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#d4d4d8}
tr.click{cursor:pointer}tr.click:hover td{background:#121215}td.m{color:#71717a}td.num{text-align:right;font-variant-numeric:tabular-nums}th.num{text-align:right}
.sev{display:inline-flex;align-items:center;gap:6px}.tag{display:inline-block;font-size:11px;color:#a1a1aa;border:1px solid #27272a;border-radius:4px;padding:0 6px;margin-right:4px}
.tag.ai{color:#93c5fd;border-color:#1e3a5f}
.tools{display:flex;gap:8px;align-items:center;padding:10px 14px;border-bottom:1px solid #1f1f23;flex-wrap:wrap}
.chip{border:1px solid #27272a;border-radius:14px;padding:3px 11px;color:#a1a1aa;cursor:pointer;display:flex;align-items:center;gap:6px}
.chip.on{background:#e4e4e7;color:#09090b;border-color:#e4e4e7}.chip b{font-weight:600}
.tools input{margin-left:auto;width:240px;background:#111113;border:1px solid #27272a;color:#eee;border-radius:6px;padding:5px 10px}
.empty{color:#52525b;padding:16px}
.drawer{position:fixed;top:0;right:0;width:440px;height:100vh;background:#0c0c0e;border-left:1px solid #27272a;padding:18px 20px;overflow:auto;display:none;box-shadow:-12px 0 30px rgba(0,0,0,.5)}
.drawer.open{display:block}.drawer h3{margin:8px 0 2px;word-break:break-all;font-size:15px}.drawer .path{color:#71717a;font-size:12px;word-break:break-all}
.drawer .meta{color:#71717a;font-size:12px;margin:8px 0}
.badge{display:inline-flex;align-items:center;font-size:12px;font-weight:600;padding:2px 8px;border-radius:4px;background:#18181b}
.step{border-top:1px solid #1f1f23;padding:8px 0}.step .k{color:#71717a;font-size:11px}.step .val{font-weight:600}
.step ul{margin:4px 0 0;padding-left:18px;color:#d4d4d8}.act{margin-top:10px;background:#131316;border-radius:6px;padding:8px 10px;color:#d4d4d8}
.resp{display:flex;gap:8px;margin-top:12px}
.note{color:#52525b;font-size:12px;margin:0}.x{float:right;background:none;color:#71717a;padding:0 4px;font-size:18px}
.err{color:#f87171}
"""

BODY = """
<div class=app>
<nav><div class=brand>AIDR<span>백신</span></div>
<div class=sect>모니터링</div>
<div class="menu on" data-view=overview>개요</div>
<div class=menu data-view=alerts>탐지<span class=cnt id=navcnt></span></div>
<div class=menu data-view=scans>검사 기록</div>
<div class=sect>대응</div>
<div class="menu off">격리함<small>준비 중</small></div><div class="menu off">검토 대기<small>6주차</small></div>
<div class=sect>관리</div>
<div class="menu off">설정<small>준비 중</small></div>
<div class=navfoot id=llm></div></nav>
<main>
<header><h1 id=title>개요</h1><div class=where id=where></div>
<div class=scan id=scanbox hidden><input type=text id=folder placeholder="검사할 폴더 (예: C:\\Users\\me\\Downloads)">
<label class=pill><input type=checkbox id=usellm> AI 분석</label><button id=go>검사 시작</button></div>
<div class=pill id=period></div></header>

<div class=wrap id=v-overview>
<div class=panel><div class=status id=status></div></div>
<div class=panel><div class=cards id=cards></div>
<div class=chartrow><div><div class=chart id=chart></div><div class=legend id=legend></div></div>
<div class=dist><div class=k>등급 분포 (파일 수)</div><div id=dist></div></div></div></div>
<div class=grid2>
<div class=panel><div class=ph><b>탐지 엔진별</b><span>정상이 아닌 파일 수</span></div><div class=list id=engines></div></div>
<div class=panel><div class=ph><b>많이 나온 근거</b><span>파일 수</span></div><div class=list id=findings></div></div>
</div>
<div class=panel><div class=ph><b>최근 탐지</b><a id=more>전체 보기 →</a></div><div id=recent></div></div>
<p class=note>최종 결과는 검사 결과와 AI 분석 결과 중 더 위험한 쪽입니다. AI는 등급을 낮출 수 없습니다.</p>
</div>

<div class=wrap id=v-alerts hidden>
<div class=panel><div class=tools id=tools></div><div id=alerttable></div></div>
<p class=note id=alertnote></p>
</div>

<div class=wrap id=v-scans hidden>
<div class=panel><div class=ph><b>검사 기록</b><span>누르면 그 검사의 탐지만 봅니다</span></div><div id=scantable></div></div>
</div>
</main></div>
<div class=drawer id=drawer></div>
"""

APP_JS = r"""
(function () {
  "use strict";
  var GRADES = ["악성", "의심", "검토 필요", "정상"];
  var CARDS = [
    {key: "files", title: "검사한 파일", total: function (t) { return t.files; }, sub: function (t) { return "검사 " + t.scans + "번"; }},
    {key: "risky", title: "위험 파일", sw: "c0", total: function (t) { return t["악성"] + t["의심"]; }, sub: function (t) { return "악성 " + t["악성"] + " · 의심 " + t["의심"]; }},
    {key: "review", title: "검토 필요", sw: "c2", total: function (t) { return t["검토 필요"]; }, sub: function () { return "정상으로 처리하지 않음"; }},
    {key: "ai", title: "AI 분석", sw: "cai", total: function (t) { return t.ai; }, sub: function (t) { return "재사용 " + t.ai_cached; }}
  ];
  var SERIES = {files: GRADES, risky: ["악성", "의심"], review: ["검토 필요"], ai: ["ai"]};
  var COLOR = {"악성": "#ef4444", "의심": "#f97316", "검토 필요": "#eab308", "정상": "#3f3f46", "ai": "#3b82f6"};
  var TITLES = {overview: "개요", alerts: "탐지", scans: "검사 기록"};
  var state = {data: null, metric: "files", view: "overview", grade: "all", query: "", scan: null};

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function gi(g) { var i = GRADES.indexOf(g); return i < 0 ? 2 : i; }
  function sev(g) {
    var s = el("span", "sev g" + gi(g));
    s.appendChild(el("span", "sw c" + gi(g)));
    s.appendChild(document.createTextNode(g));
    return s;
  }
  function fmt(n) { return Number(n || 0).toLocaleString("ko-KR"); }
  function svg(tag, attrs, text) {
    var e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text !== undefined) e.textContent = String(text);
    return e;
  }

  function show(view) {
    state.view = view;
    ["overview", "alerts", "scans"].forEach(function (v) { $("v-" + v).hidden = v !== view; });
    Array.prototype.forEach.call(document.querySelectorAll(".menu[data-view]"), function (m) {
      m.className = "menu" + (m.getAttribute("data-view") === view ? " on" : "");
    });
    $("title").textContent = TITLES[view];
    if (view === "alerts") renderAlerts();
    if (view === "scans") renderScans();
  }

  function stTile(title, value, sub, ok) {
    var t = el("div", "st");
    t.appendChild(el("div", "t", title));
    var v = el("div", "v");
    v.appendChild(el("span", "dot" + (ok === true ? " ok" : ok === false ? " bad" : "")));
    v.appendChild(document.createTextNode(value));
    t.appendChild(v);
    t.appendChild(el("div", "s", sub || ""));
    return t;
  }

  function renderStatus() {
    var box = $("status"); clear(box);
    var s = state.data.status, latest = state.data.latest;
    if (s) {
      box.appendChild(stTile("악성 해시 목록", fmt(s.hashes) + "개", s.feed_updated ? "MalwareBazaar 갱신 " + s.feed_updated : "MalwareBazaar 목록 없음", s.hashes > 0));
      box.appendChild(stTile("YARA 규칙", s.rules === null ? "없음" : fmt(s.rules) + "개", "rules/aidr.yar", s.rules ? true : false));
      box.appendChild(stTile("ML 모델", s.ml ? "준비됨" : "없음", s.ml ? "32비트 PE만 채점" : "ML 판정 생략", s.ml));
    } else {
      box.appendChild(stTile("악성 해시 목록", "-", "상태 정보 없음"));
      box.appendChild(stTile("YARA 규칙", "-", ""));
      box.appendChild(stTile("ML 모델", "-", ""));
    }
    var on = latest && latest.llm;
    box.appendChild(stTile("AI 분석", on ? "켜짐" : "꺼짐", on ? "로컬 Ollama · 회색 지대만" : "기본값 (해시·YARA·ML로 판정)", on ? true : null));
    box.appendChild(stTile("마지막 검사", latest ? latest.scanned_at : "없음", latest ? latest.root : "", latest ? true : null));
  }

  function renderCards() {
    var box = $("cards"); clear(box);
    var t = state.data.totals;
    CARDS.forEach(function (c) {
      var card = el("div", "card" + (state.metric === c.key ? " on" : ""));
      var title = el("div", "t");
      if (c.sw) title.appendChild(el("span", "sw " + c.sw));
      title.appendChild(document.createTextNode(c.title));
      card.appendChild(title);
      card.appendChild(el("div", "v", fmt(c.total(t))));
      card.appendChild(el("div", "s", c.sub(t)));
      card.addEventListener("click", function () { state.metric = c.key; renderCards(); renderChart(); });
      box.appendChild(card);
    });
  }

  function renderChart() {
    var box = $("chart"); clear(box);
    var legend = $("legend"); clear(legend);
    var days = state.data.days, stack = state.data.stack, keys = SERIES[state.metric];
    var vals = days.map(function (d, i) {
      return keys.map(function (k) { return k === "ai" ? d.ai : stack[i][k]; });
    });
    var W = 1000, H = 210, L = 40, R = 10, T = 12, B = 26;
    var max = Math.max(1, Math.max.apply(null, vals.map(function (v) { return v.reduce(function (a, b) { return a + b; }, 0); })));
    var base = Math.pow(10, Math.floor(Math.log10(max / 4) || 0));
    var tick = Math.max(1, [1, 2, 5, 10].map(function (m) { return m * base; }).filter(function (t) { return t * 4 >= max; })[0]);
    var top = tick * 4, ph = H - T - B;
    var s = svg("svg", {viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", role: "img"});
    for (var i = 0; i <= 4; i++) {
      var y = T + ph * i / 4;
      s.appendChild(svg("line", {x1: L, x2: W - R, y1: y, y2: y, stroke: "#1f1f23"}));
      s.appendChild(svg("text", {x: L - 8, y: y + 4, fill: "#52525b", "font-size": 11, "text-anchor": "end"}, tick * (4 - i)));
    }
    var n = days.length, slot = (W - L - R) / n, bw = Math.min(46, slot * 0.55);
    days.forEach(function (d, i) {
      var x = L + slot * i + (slot - bw) / 2, y0 = T + ph;
      vals[i].forEach(function (v, k) {
        if (!v) return;
        var h = ph * v / top;
        y0 -= h;
        var r = svg("rect", {x: x, y: y0, width: bw, height: h, fill: COLOR[keys[k]], rx: 2});
        r.appendChild(svg("title", {}, d.date + " · " + (keys[k] === "ai" ? "AI 분석" : keys[k]) + " " + v));
        s.appendChild(r);
      });
      s.appendChild(svg("text", {x: x + bw / 2, y: H - 8, fill: "#71717a", "font-size": 11, "text-anchor": "middle"}, d.date));
    });
    box.appendChild(s);
    keys.forEach(function (k) {
      var it = el("span");
      var sw = el("span", "sw"); sw.style.background = COLOR[k];
      it.appendChild(sw); it.appendChild(document.createTextNode(k === "ai" ? "AI 분석" : k));
      legend.appendChild(it);
    });
  }

  function barRow(label, count, total, color, cls) {
    var b = el("div", "bar");
    var l = el("div", "l");
    l.appendChild(el("span", cls || "", label));
    var pct = total ? Math.round(count * 100 / total) : 0;
    l.appendChild(el("b", "", fmt(count) + (total ? "  ·  " + pct + "%" : "")));
    b.appendChild(l);
    var tr = el("div", "track"), f = el("div", "fill");
    f.style.width = (total ? Math.max(count ? 2 : 0, count * 100 / total) : 0) + "%";
    f.style.background = color;
    tr.appendChild(f); b.appendChild(tr);
    return b;
  }

  function renderDist() {
    var box = $("dist"); clear(box);
    var t = state.data.totals;
    GRADES.forEach(function (g) { box.appendChild(barRow(g, t[g], t.files, g === "정상" ? "#71717a" : COLOR[g], "g" + gi(g))); });
  }

  function renderEngines() {
    var box = $("engines"); clear(box);
    var list = state.data.engines;
    if (!list.length) { box.appendChild(el("div", "empty", "탐지가 없습니다")); return; }
    var all = state.data.alerts_total;
    list.forEach(function (p) { box.appendChild(barRow(p[0], p[1], all, p[0] === "AI" ? "#3b82f6" : "#a1a1aa")); });
  }

  function renderFindings() {
    var box = $("findings"); clear(box);
    var f = state.data.findings;
    if (!f.length) { box.appendChild(el("div", "empty", "위험하거나 판단하지 못한 파일이 없습니다")); return; }
    f.forEach(function (pair) {
      var row = el("div", "li");
      row.appendChild(el("span", "n", pair[0]));
      row.appendChild(el("span", "c", pair[1]));
      box.appendChild(row);
    });
  }

  function tags(list) {
    var td = el("td");
    (list || []).forEach(function (e) { td.appendChild(el("span", "tag" + (e === "AI" ? " ai" : ""), e)); });
    return td;
  }

  function alertTable(rows, compact) {
    if (!rows.length) return el("div", "empty", "조건에 맞는 탐지가 없습니다");
    var tb = el("table"), head = el("tr");
    var cols = compact ? [["시각", "11%"], ["파일", "24%"], ["근거", "41%"], ["엔진", "12%"], ["최종 결과", "12%"]]
                       : [["시각", "10%"], ["파일", "19%"], ["폴더", "14%"], ["근거", "30%"], ["엔진", "11%"], ["AI", "7%"], ["최종 결과", "9%"]];
    cols.forEach(function (c) { var th = el("th", "", c[0]); th.style.width = c[1]; head.appendChild(th); });
    tb.appendChild(head);
    rows.forEach(function (a) {
      var tr = el("tr", "click");
      tr.appendChild(el("td", "m", a.time));
      tr.appendChild(el("td", "", a.name));
      if (!compact) tr.appendChild(el("td", "m", a.root));
      tr.appendChild(el("td", "", (a.found || []).join(" · ") || "찾은 것 없음"));
      tr.appendChild(tags(a.engines));
      if (!compact) tr.appendChild(el("td", "m", a.ai ? (a.ai.failed ? "실패" : (a.ai.grade || "-")) : "-"));
      var g = el("td"); g.appendChild(sev(a.grade)); tr.appendChild(g);
      tr.addEventListener("click", function () { openDrawer(a); });
      tb.appendChild(tr);
    });
    return tb;
  }

  function renderRecent() {
    var box = $("recent"); clear(box);
    box.appendChild(alertTable(state.data.alerts.slice(0, 8), true));
  }

  function filtered() {
    var q = state.query.toLowerCase();
    return state.data.alerts.filter(function (a) {
      if (state.grade !== "all" && a.grade !== state.grade) return false;
      if (state.scan !== null && a.scan !== state.scan) return false;
      if (!q) return true;
      return [a.name, a.root].concat(a.found || []).join(" ").toLowerCase().indexOf(q) >= 0;
    });
  }

  function chip(label, count, on, onclick) {
    var c = el("span", "chip" + (on ? " on" : ""));
    c.appendChild(document.createTextNode(label));
    if (count !== null) c.appendChild(el("b", "", count));
    c.addEventListener("click", onclick);
    return c;
  }

  function renderAlerts() {
    var tools = $("tools"); clear(tools);
    var all = state.data.alerts.filter(function (a) { return state.scan === null || a.scan === state.scan; });
    tools.appendChild(chip("전체", all.length, state.grade === "all", function () { state.grade = "all"; renderAlerts(); }));
    ["악성", "의심", "검토 필요"].forEach(function (g) {
      var n = all.filter(function (a) { return a.grade === g; }).length;
      tools.appendChild(chip(g, n, state.grade === g, function () { state.grade = g; renderAlerts(); }));
    });
    if (state.scan !== null) {
      var sc = state.data.scans.filter(function (s) { return s.id === state.scan; })[0];
      tools.appendChild(chip("검사 " + (sc ? sc.time : "") + "  ×", null, true, function () { state.scan = null; renderAlerts(); }));
    }
    var input = el("input");
    input.type = "text"; input.placeholder = "파일 이름·근거 검색"; input.value = state.query;
    input.addEventListener("input", function () {
      state.query = input.value;
      var t = $("alerttable"); clear(t); t.appendChild(alertTable(filtered(), false));
    });
    tools.appendChild(input);
    var t = $("alerttable"); clear(t); t.appendChild(alertTable(filtered(), false));
    var d = state.data;
    $("alertnote").textContent = "정상이 아닌 파일만 모았습니다. 최근 " + d.period + "일" +
      (d.alerts_total > d.alerts.length ? ", 최근 " + d.alerts.length + "개만 표시 (전체 " + d.alerts_total + "개)" : "") + ".";
  }

  function renderScans() {
    var box = $("scantable"); clear(box);
    var list = state.data.scans;
    if (!list.length) { box.appendChild(el("div", "empty", "아직 검사 기록이 없습니다")); return; }
    var tb = el("table"), head = el("tr");
    [["시각", "12%", ""], ["폴더", "40%", ""], ["파일", "8%", "num"], ["악성", "8%", "num"], ["의심", "8%", "num"], ["검토 필요", "10%", "num"], ["AI 분석", "14%", ""]]
      .forEach(function (c) { var th = el("th", c[2], c[0]); th.style.width = c[1]; head.appendChild(th); });
    tb.appendChild(head);
    list.forEach(function (s) {
      var tr = el("tr", "click");
      tr.appendChild(el("td", "m", s.time));
      tr.appendChild(el("td", "", s.root));
      tr.appendChild(el("td", "num", fmt(s.total)));
      tr.appendChild(el("td", "num" + (s.summary["악성"] ? " g0" : ""), s.summary["악성"]));
      tr.appendChild(el("td", "num" + (s.summary["의심"] ? " g1" : ""), s.summary["의심"]));
      tr.appendChild(el("td", "num" + (s.summary["검토 필요"] ? " g2" : ""), s.summary["검토 필요"]));
      tr.appendChild(el("td", "m", s.llm ? "켜짐 · " + s.ai + "개" : "꺼짐"));
      tr.addEventListener("click", function () { state.scan = s.id; state.grade = "all"; show("alerts"); });
      tb.appendChild(tr);
    });
    box.appendChild(tb);
  }

  function step(title, value, list, valueClass) {
    var s = el("div", "step");
    s.appendChild(el("div", "k", title));
    if (value) s.appendChild(el("div", "val " + (valueClass || ""), value));
    if (list && list.length) {
      var ul = el("ul");
      list.forEach(function (v) { ul.appendChild(el("li", "", v)); });
      s.appendChild(ul);
    }
    return s;
  }

  function openDrawer(it) {
    var d = $("drawer"); clear(d);
    var x = el("button", "x", "×");
    x.addEventListener("click", function () { d.className = "drawer"; });
    d.appendChild(x);
    var b = el("span", "badge"); b.appendChild(sev(it.grade)); d.appendChild(b);
    d.appendChild(el("h3", "", it.name));
    d.appendChild(el("div", "path", it.path));
    if (it.time) {
      var meta = el("div", "meta", "검사 " + it.time + "  ");
      (it.engines || []).forEach(function (e) { meta.appendChild(el("span", "tag" + (e === "AI" ? " ai" : ""), e)); });
      d.appendChild(meta);
    }
    d.appendChild(step("검사한 것", null, it.checks));
    d.appendChild(step("검사 결과", it.scan_grade, (it.found && it.found.length) ? it.found : ["찾은 것 없음"]));
    if (it.ai) {
      if (it.ai.failed) d.appendChild(step("AI 분석 결과", "끝내지 못함", ["그래서 정상으로 처리하지 않았습니다"]));
      else d.appendChild(step("AI 분석 결과" + (it.ai.cached ? " (이전 분석 재사용)" : ""), it.ai.grade || "알 수 없음", it.ai.reasons));
    }
    d.appendChild(step("최종 결과", it.grade, [it.headline].concat(it.notes || []), "g" + gi(it.grade)));
    d.appendChild(el("div", "act", it.action));
    var resp = el("div", "resp");
    var q = el("button", "ghost", "격리 (준비 중)"); q.disabled = true;
    var r = el("button", "ghost", "검토 대기로 보내기 (6주차)"); r.disabled = true;
    resp.appendChild(q); resp.appendChild(r); d.appendChild(resp);
    d.className = "drawer open";
  }

  function render(data) {
    state.data = data;
    var latest = data.latest;
    $("where").textContent = latest ? latest.root + " · 마지막 검사 " + latest.scanned_at : "검사 기록 없음";
    $("period").textContent = "최근 " + data.period + "일";
    $("llm").textContent = "AI 분석: " + (latest && latest.llm ? "켜짐 (로컬 Ollama)" : "꺼짐");
    $("navcnt").textContent = data.alerts_total || "";
    renderStatus(); renderCards(); renderChart(); renderDist(); renderEngines(); renderFindings(); renderRecent();
    if (state.view !== "overview") show(state.view);
  }

  Array.prototype.forEach.call(document.querySelectorAll(".menu[data-view]"), function (m) {
    m.addEventListener("click", function () {
      if (m.getAttribute("data-view") === "alerts") state.scan = null;
      show(m.getAttribute("data-view"));
    });
  });
  $("more").addEventListener("click", function () { state.scan = null; state.grade = "all"; show("alerts"); });

  function fail(msg) { $("where").textContent = ""; $("where").appendChild(el("span", "err", msg)); }

  var embedded = $("aidr-data");
  if (embedded) { render(JSON.parse(embedded.textContent)); return; }
  var tauri = window.__TAURI__ && window.__TAURI__.core;
  if (!tauri) { fail("데이터가 없습니다"); return; }
  // --confirm <요청 ID>로 켜졌으면 확인 창으로 (실행 전 확인, 7주차)
  tauri.invoke("confirm_id").then(function (id) {
    if (id) location.replace("confirm.html?id=" + encodeURIComponent(id));
    else start();
  }, start);

  function start() {
  $("scanbox").hidden = false;
  tauri.invoke("history").then(function (s) { render(JSON.parse(s)); }, function () { fail("검사 기록을 불러오지 못했습니다"); });
  $("go").addEventListener("click", function () {
    var folder = $("folder").value.trim();
    if (!folder) return;
    var btn = $("go"); btn.disabled = true; btn.textContent = "검사 중…";
    tauri.invoke("scan", {folder: folder, llm: $("usellm").checked}).then(function (s) {
      render(JSON.parse(s));
    }, function () { fail("검사하지 못했습니다. 폴더 경로를 확인하세요"); }).then(function () {
      btn.disabled = false; btn.textContent = "검사 시작";
    });
  });
  }
})();
"""


def _safe_json(data):
    """<script> 안에 넣어도 태그가 끝나지 않게 <, >, &를 \\u 형태로."""
    return (json.dumps(data, ensure_ascii=False)
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))


def _hash(js):
    return "sha256-" + base64.b64encode(hashlib.sha256(js.encode("utf-8")).digest()).decode()


def render_html(data):
    """정적 대시보드 HTML 한 장 (데이터 포함). 스크립트는 해시가 맞는 것만 실행된다."""
    csp = f"default-src 'none'; style-src 'unsafe-inline'; script-src '{_hash(APP_JS)}'"
    return ("<!DOCTYPE html><html lang=ko><head><meta charset=utf-8>"
            f"<meta http-equiv=Content-Security-Policy content=\"{csp}\">"
            f"<title>AIDR 대시보드</title><style>{STYLE}</style></head><body>{BODY}"
            f"<script id=aidr-data type=application/json>{_safe_json(data)}</script>"
            f"<script>{APP_JS}</script></body></html>")


def build_ui(dist):
    """Tauri 앱 화면 파일 (index.html + app.js). 데이터는 앱이 파이썬에서 받아 온다."""
    dist = Path(dist)
    dist.mkdir(parents=True, exist_ok=True)
    (dist / "index.html").write_text(
        "<!DOCTYPE html><html lang=ko><head><meta charset=utf-8><title>AIDR</title>"
        f"<style>{STYLE}</style></head><body>{BODY}<script src=app.js></script></body></html>", encoding="utf-8")
    (dist / "app.js").write_text(APP_JS, encoding="utf-8")
    return dist
