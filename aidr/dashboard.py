"""대시보드 (5주차 검사·리포트 화면). 검사 기록 → 숫자 카드 + 7일 그래프 + 파일 표 + 근거 Top + 파일 상세.

- 같은 JS(APP_JS)로 두 가지를 만든다
  1. 정적 HTML 하나 (python -m aidr dashboard --out 파일.html): 데이터를 페이지 안에 넣고 브라우저로 연다
  2. Tauri 앱 화면 (python -m aidr dashboard --build-ui ui/dist): 데이터는 앱이 파이썬을 불러 받아 온다
- 화면에 넣는 글자는 전부 textContent로만 넣는다 (innerHTML 안 씀). 그래프도 SVG 요소를 직접 만든다
- 외부 파일·라이브러리·네트워크 없음. 정적 HTML은 CSP에 스크립트 해시만 허용
"""
import base64
import hashlib
import json
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

RISK = ("악성", "의심")
GRADES = ("악성", "의심", "검토 필요", "정상")


def build(records, days=7, now=None):
    """history.load() 결과 → 화면 데이터 dict."""
    now = now or datetime.now().astimezone()
    today = now.date()
    dates = [today - timedelta(days=i) for i in range(days - 1, -1, -1)]
    per_day = {d: {"date": d.strftime("%m/%d"), "files": 0, "risky": 0, "review": 0, "ai": 0} for d in dates}
    totals = {"scans": 0, "files": 0, "악성": 0, "의심": 0, "검토 필요": 0, "정상": 0, "ai": 0, "ai_cached": 0}
    findings = Counter()
    for rec in records:
        d = datetime.fromisoformat(rec["scanned_at_iso"]).astimezone(now.tzinfo).date()
        if d not in per_day:
            continue
        s = rec.get("summary", {})
        ai = rec.get("ai", {})
        day = per_day[d]
        day["files"] += rec.get("total", 0)
        day["risky"] += sum(s.get(g, 0) for g in RISK)
        day["review"] += s.get("검토 필요", 0)
        day["ai"] += ai.get("files", 0)
        totals["scans"] += 1
        totals["files"] += rec.get("total", 0)
        for g in GRADES:
            totals[g] += s.get(g, 0)
        totals["ai"] += ai.get("files", 0)
        totals["ai_cached"] += ai.get("cached", 0)
        for item in rec.get("items", []):
            if item.get("grade") != "정상":
                findings.update(set(item.get("found", [])))
    latest = None
    if records:
        last = records[-1]
        latest = {"root": last.get("root"), "scanned_at": last.get("scanned_at"), "llm": bool(last.get("llm")),
                  "summary": last.get("summary", {}), "items": last.get("items", [])}
    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M"),
        "period": days,
        "days": [per_day[d] for d in dates],
        "totals": totals,
        "latest": latest,
        "findings": findings.most_common(8),
    }


STYLE = """
*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;background:#0a0a0a;color:#ededed;font:14px/1.5 system-ui,-apple-system,"Segoe UI","Malgun Gothic",sans-serif}
.app{display:flex;min-height:100vh}
nav{width:220px;border-right:1px solid #222;padding:14px 10px;display:flex;flex-direction:column;gap:2px}
.brand{font-weight:700;font-size:16px;padding:6px 10px 14px}.brand span{color:#888;font-weight:400;font-size:12px;margin-left:6px}
.menu{padding:7px 10px;border-radius:6px;color:#a1a1a1}.menu.on{background:#1a1a1a;color:#fff}.menu.off{color:#555}
.menu small{float:right;color:#555}.navfoot{margin-top:auto;padding:10px;color:#888;font-size:12px;border-top:1px solid #222}
main{flex:1;min-width:0}
header{display:flex;align-items:center;gap:12px;padding:12px 24px;border-bottom:1px solid #222}
header .where{color:#a1a1a1;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.scan{display:flex;gap:8px;align-items:center}.scan input[type=text]{width:300px;background:#111;border:1px solid #333;color:#eee;border-radius:6px;padding:6px 10px}
button{background:#ededed;color:#0a0a0a;border:0;border-radius:6px;padding:7px 14px;font-weight:600;cursor:pointer}button:disabled{opacity:.5;cursor:default}
.pill{border:1px solid #333;border-radius:6px;padding:5px 10px;color:#a1a1a1}
.wrap{padding:20px 24px;display:flex;flex-direction:column;gap:16px}
.panel{border:1px solid #222;border-radius:10px;background:#0d0d0d}
.cards{display:grid;grid-template-columns:repeat(4,1fr)}
.card{padding:14px 18px;border-right:1px solid #222;cursor:pointer}.card:last-child{border-right:0}
.card.on{background:#151515;box-shadow:inset 0 -2px 0 #ededed}.card .t{color:#a1a1a1;font-size:13px}.card .v{font-size:30px;font-weight:600;margin-top:2px}
.card .s{color:#777;font-size:12px}
.chart{padding:12px 18px 6px}.chart svg{width:100%;height:240px;display:block}
.grid2{display:grid;grid-template-columns:3fr 2fr;gap:16px}
.ph{display:flex;justify-content:space-between;padding:12px 16px;border-bottom:1px solid #222;color:#a1a1a1;font-size:13px}.ph b{color:#ededed}
.row{display:flex;justify-content:space-between;gap:10px;margin:6px 8px;padding:7px 10px;border-radius:6px;background:#141414;cursor:pointer}
.row:hover{background:#1c1c1c}.row .n{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.row.static{cursor:default}
.g0{color:#f87171}.g1{color:#fb923c}.g2{color:#d6b25e}.g3{color:#7c7c7c}
.empty{color:#666;padding:16px}
.drawer{position:fixed;top:0;right:0;width:440px;height:100vh;background:#0d0d0d;border-left:1px solid #2a2a2a;padding:18px 20px;overflow:auto;display:none}
.drawer.open{display:block}.drawer h3{margin:0 0 2px;word-break:break-all}.drawer .path{color:#777;font-size:12px;word-break:break-all}
.step{border-top:1px solid #222;padding:8px 0}.step .k{color:#a1a1a1;font-size:12px}.step .val{font-weight:600}
.step ul{margin:4px 0 0;padding-left:18px;color:#cfcfcf}.act{margin-top:10px;background:#151515;border-radius:6px;padding:8px 10px;color:#cfcfcf}
.note{color:#666;font-size:12px}.x{float:right;background:none;color:#888;padding:0 4px;font-size:18px}
.err{color:#f87171}
"""

BODY = """
<div class=app>
<nav><div class=brand>AIDR<span>백신</span></div>
<div class="menu on">대시보드</div><div class="menu off">검사 기록<small>준비 중</small></div>
<div class="menu off">격리함<small>준비 중</small></div><div class="menu off">검토 대기<small>6주차</small></div>
<div class="menu off">설정<small>준비 중</small></div>
<div class=navfoot id=llm></div></nav>
<main>
<header><div class=where id=where></div>
<div class=scan id=scanbox hidden><input type=text id=folder placeholder="검사할 폴더 (예: C:\\Users\\me\\Downloads)">
<label class=pill><input type=checkbox id=usellm> AI 분석</label><button id=go>검사 시작</button></div>
<div class=pill id=period></div></header>
<div class=wrap>
<div class=panel><div class=cards id=cards></div><div class=chart id=chart></div></div>
<div class=grid2>
<div class=panel><div class=ph><b>최근 검사 파일</b><span>최종 결과</span></div><div id=files></div></div>
<div class=panel><div class=ph><b>많이 나온 근거</b><span>파일 수</span></div><div id=findings></div></div>
</div>
<p class=note>최종 결과는 검사 결과와 AI 분석 결과 중 더 위험한 쪽입니다. AI는 등급을 낮출 수 없습니다.</p>
</div></main></div>
<div class=drawer id=drawer></div>
"""

APP_JS = r"""
(function () {
  "use strict";
  var GRADES = ["악성", "의심", "검토 필요", "정상"];
  var CARDS = [
    {key: "files", title: "검사한 파일", total: function (t) { return t.files; }, sub: function (t) { return "검사 " + t.scans + "번"; }},
    {key: "risky", title: "위험 파일", total: function (t) { return t["악성"] + t["의심"]; }, sub: function (t) { return "악성 " + t["악성"] + " · 의심 " + t["의심"]; }},
    {key: "review", title: "검토 필요", total: function (t) { return t["검토 필요"]; }, sub: function () { return "정상으로 처리하지 않음"; }},
    {key: "ai", title: "AI 분석", total: function (t) { return t.ai; }, sub: function (t) { return "재사용 " + t.ai_cached; }}
  ];
  var state = {data: null, metric: "files"};

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function gradeClass(g) { var i = GRADES.indexOf(g); return "g" + (i < 0 ? 2 : i); }

  function renderCards() {
    var box = $("cards"); clear(box);
    var t = state.data.totals;
    CARDS.forEach(function (c) {
      var card = el("div", "card" + (state.metric === c.key ? " on" : ""));
      card.appendChild(el("div", "t", c.title));
      card.appendChild(el("div", "v", c.total(t)));
      card.appendChild(el("div", "s", c.sub(t)));
      card.addEventListener("click", function () { state.metric = c.key; renderCards(); renderChart(); });
      box.appendChild(card);
    });
  }

  function svg(tag, attrs, text) {
    var e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text !== undefined) e.textContent = String(text);
    return e;
  }

  function renderChart() {
    var box = $("chart"); clear(box);
    var days = state.data.days, key = state.metric;
    var W = 1000, H = 240, L = 40, R = 16, T = 14, B = 28;
    var max = Math.max(1, Math.max.apply(null, days.map(function (d) { return d[key]; })));
    var base = Math.pow(10, Math.floor(Math.log10(max / 4) || 0));
    var tick = [1, 2, 5, 10].map(function (m) { return m * base; }).filter(function (t) { return t * 4 >= max; })[0];
    tick = Math.max(1, tick);
    var top = tick * 4;
    var s = svg("svg", {viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", role: "img"});
    for (var i = 0; i <= 4; i++) {
      var y = T + (H - T - B) * i / 4;
      s.appendChild(svg("line", {x1: L, x2: W - R, y1: y, y2: y, stroke: "#222"}));
      s.appendChild(svg("text", {x: L - 8, y: y + 4, fill: "#666", "font-size": 11, "text-anchor": "end"}, tick * (4 - i)));
    }
    var n = days.length;
    var xs = days.map(function (_, i) { return L + (W - L - R) * (n === 1 ? 0.5 : i / (n - 1)); });
    var ys = days.map(function (d) { return T + (H - T - B) * (1 - d[key] / top); });
    var line = xs.map(function (x, i) { return (i ? "L" : "M") + x.toFixed(1) + " " + ys[i].toFixed(1); }).join(" ");
    var floor = (H - B).toFixed(1);
    s.appendChild(svg("path", {d: line + " L" + xs[n - 1].toFixed(1) + " " + floor + " L" + xs[0].toFixed(1) + " " + floor + " Z", fill: "rgba(59,130,246,0.12)"}));
    s.appendChild(svg("path", {d: line, fill: "none", stroke: "#3b82f6", "stroke-width": 2}));
    days.forEach(function (d, i) {
      var dot = svg("circle", {cx: xs[i], cy: ys[i], r: 3, fill: "#3b82f6"});
      dot.appendChild(svg("title", {}, d.date + " · " + d[key]));
      s.appendChild(dot);
      s.appendChild(svg("text", {x: xs[i], y: H - 8, fill: "#777", "font-size": 11, "text-anchor": "middle"}, d.date));
    });
    box.appendChild(s);
  }

  function renderFiles() {
    var box = $("files"); clear(box);
    var latest = state.data.latest;
    if (!latest || !latest.items.length) { box.appendChild(el("div", "empty", "아직 검사 기록이 없습니다")); return; }
    latest.items.slice(0, 50).forEach(function (it) {
      var row = el("div", "row");
      row.appendChild(el("span", "n", it.name));
      row.appendChild(el("span", gradeClass(it.grade), it.grade));
      row.addEventListener("click", function () { openDrawer(it); });
      box.appendChild(row);
    });
    if (latest.items.length > 50) box.appendChild(el("div", "empty", "외 " + (latest.items.length - 50) + "개"));
  }

  function renderFindings() {
    var box = $("findings"); clear(box);
    var f = state.data.findings;
    if (!f.length) { box.appendChild(el("div", "empty", "위험하거나 판단하지 못한 파일이 없습니다")); return; }
    f.forEach(function (pair) {
      var row = el("div", "row static");
      row.appendChild(el("span", "n", pair[0]));
      row.appendChild(el("span", "", pair[1]));
      box.appendChild(row);
    });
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
    d.appendChild(el("h3", "", it.name));
    d.appendChild(el("div", "path", it.path));
    d.appendChild(step("검사한 것", null, it.checks));
    d.appendChild(step("검사 결과", it.scan_grade, it.found.length ? it.found : ["찾은 것 없음"]));
    if (it.ai) {
      if (it.ai.failed) d.appendChild(step("AI 분석 결과", "끝내지 못함", ["그래서 정상으로 처리하지 않았습니다"]));
      else d.appendChild(step("AI 분석 결과" + (it.ai.cached ? " (이전 분석 재사용)" : ""), it.ai.grade || "알 수 없음", it.ai.reasons));
    }
    d.appendChild(step("최종 결과", it.grade, [it.headline].concat(it.notes || []), gradeClass(it.grade)));
    d.appendChild(el("div", "act", it.action));
    d.className = "drawer open";
  }

  function render(data) {
    state.data = data;
    var latest = data.latest;
    $("where").textContent = latest ? latest.root + " · 마지막 검사 " + latest.scanned_at : "검사 기록 없음";
    $("period").textContent = "최근 " + data.period + "일";
    $("llm").textContent = "AI 분석: " + (latest && latest.llm ? "켜짐 (로컬 Ollama)" : "꺼짐");
    renderCards(); renderChart(); renderFiles(); renderFindings();
  }

  function fail(msg) { $("where").textContent = ""; $("where").appendChild(el("span", "err", msg)); }

  var embedded = $("aidr-data");
  if (embedded) { render(JSON.parse(embedded.textContent)); return; }
  var tauri = window.__TAURI__ && window.__TAURI__.core;
  if (!tauri) { fail("데이터가 없습니다"); return; }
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
