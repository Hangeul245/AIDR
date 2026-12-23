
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
