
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
