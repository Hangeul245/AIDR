(function () {
  "use strict";
  var tauri = window.__TAURI__ && window.__TAURI__.core;
  var GRADES = ["악성", "의심", "검토 필요", "정상"];
  var TITLES = {home: "홈", scan: "검사", protect: "실시간 보호", history: "검사 기록·리포트", quarantine: "격리함", review: "검토 대기", settings: "설정"};
  var state = {data: null, view: "home", grade: "all", query: "", scan: null, watch: {running: false, folders: []}, busy: false, lastScan: null};

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
  function gi(g) { var i = GRADES.indexOf(g); return i < 0 ? 2 : i; }
  function sev(g) { var s = el("span", "sev g" + gi(g)); s.appendChild(el("span", "sw c" + gi(g))); s.appendChild(document.createTextNode(g)); return s; }
  function fmt(n) { return Number(n || 0).toLocaleString("ko-KR"); }
  function when(iso) { if (!iso) return ""; var d = new Date(iso); return isNaN(d) ? iso : d.toLocaleString("ko-KR", {month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit"}); }

  var settings = {folders: [], llm: false, days: 7, watchQuarantine: false};
  try { var saved = JSON.parse(localStorage.getItem("aidr.settings") || "null"); if (saved) settings = Object.assign(settings, saved); } catch (e) { }
  function saveSettings() { try { localStorage.setItem("aidr.settings", JSON.stringify(settings)); } catch (e) { } }

  var toastTimer = null;
  function toast(msg, bad) {
    var t = $("toast"); t.textContent = msg; t.className = "toast" + (bad ? " err" : ""); t.hidden = false;
    clearTimeout(toastTimer); toastTimer = setTimeout(function () { t.hidden = true; }, 4000);
  }

  function call(cmd, args) {
    if (!tauri) return Promise.reject("앱 안에서만 동작합니다");
    return tauri.invoke(cmd, args || {});
  }
  function withState(p) {
    return p.then(function (s) { render(JSON.parse(s)); });
  }
  function load() { return withState(call("state", {days: Number(settings.days)})).catch(function (e) { toast(String(e), true); }); }

  function show(view) {
    state.view = view;
    Object.keys(TITLES).forEach(function (v) { $("v-" + v).hidden = v !== view; });
    Array.prototype.forEach.call(document.querySelectorAll(".menu"), function (m) {
      m.classList.toggle("on", m.getAttribute("data-view") === view);
    });
    $("title").textContent = TITLES[view];
    $("drawer").className = "drawer";
    if (state.data) renderView();
  }

  function stat(title, value, sub, dotOk, small) {
    var t = el("div", "stat"), h = el("div", "t");
    if (dotOk !== undefined) h.appendChild(el("span", "dot" + (dotOk === true ? " ok" : dotOk === false ? " bad" : "")));
    h.appendChild(document.createTextNode(title)); t.appendChild(h);
    t.appendChild(el("div", "v" + (small ? " small" : ""), value));
    if (sub) t.appendChild(el("div", "s", sub));
    return t;
  }

  function tags(list) {
    var td = el("td");
    (list || []).forEach(function (e) { td.appendChild(el("span", "tag" + (e === "AI" ? " ai" : ""), e)); });
    return td;
  }

  function table(cols, rows, rowFn, emptyText) {
    if (!rows.length) return el("div", "empty", emptyText);
    var tb = el("table"), head = el("tr");
    cols.forEach(function (c) { var th = el("th", c[2] || "", c[0]); th.style.width = c[1]; head.appendChild(th); });
    tb.appendChild(head);
    rows.forEach(function (r) { tb.appendChild(rowFn(r)); });
    return tb;
  }

  function alertRow(a, compact) {
    var tr = el("tr", "click");
    tr.appendChild(el("td", "m", a.time));
    tr.appendChild(el("td", "", a.name));
    if (!compact) tr.appendChild(el("td", "m", a.root));
    tr.appendChild(el("td", "", (a.found || []).join(" · ") || "찾은 것 없음"));
    tr.appendChild(tags(a.engines));
    var g = el("td"); g.appendChild(sev(a.grade)); tr.appendChild(g);
    tr.addEventListener("click", function () { openReport(a); });
    return tr;
  }
  function alertTable(rows, compact, empty) {
    var cols = compact ? [["시각", "13%"], ["파일", "25%"], ["근거", "38%"], ["엔진", "12%"], ["최종 결과", "12%"]]
                       : [["시각", "11%"], ["파일", "20%"], ["폴더", "16%"], ["근거", "30%"], ["엔진", "11%"], ["최종 결과", "12%"]];
    return table(cols, rows, function (a) { return alertRow(a, compact); }, empty || "탐지가 없습니다");
  }

  // 홈
  function renderHome() {
    var d = state.data, dash = d.dashboard, latest = dash.latest, t = dash.totals;
    var risky = latest ? (latest.summary ? (latest.summary["악성"] || 0) + (latest.summary["의심"] || 0) : countLatest(latest)) : 0;
    var waiting = d.review_waiting.length;
    var hero = $("hero"), cls, icon, title, sub;
    // '보호 중'은 감시가 켜져 있을 때만. 엔진이 빠졌으면 기능 축소로 (1/2 감사 21, 29)
    var st0 = dash.status, missing = [];
    if (st0 && !st0.rules) missing.push("YARA 규칙");
    if (st0 && !st0.ml) missing.push("ML 모델");
    if (!latest) { cls = ""; icon = "?"; title = "아직 검사하지 않았습니다"; sub = "빠른 검사로 내 Downloads 폴더부터 확인해 보세요"; }
    else if (risky) { cls = "bad"; icon = "!"; title = "위험 파일 " + risky + "개를 찾았습니다"; sub = "검사 기록에서 근거를 보고 격리하세요 · 마지막 검사 " + latest.scanned_at; }
    else if (waiting) { cls = "warn"; icon = "?"; title = "확인할 파일이 " + waiting + "개 있습니다"; sub = "정상으로 넘기지 않은 파일입니다. 검토 대기에서 판정하세요"; }
    else if (missing.length) { cls = "warn"; icon = "!"; title = "검사 엔진 일부가 없습니다 (기능 축소)"; sub = missing.join(", ") + " 없이 검사하고 있습니다. 설치를 다시 확인하세요"; }
    else if (!state.watch.running) { cls = ""; icon = "✓"; title = "마지막 검사에서 위험 없음"; sub = "폴더 감시가 꺼져 있어 새 파일은 바로 검사하지 않습니다 · 마지막 검사 " + latest.scanned_at; }
    else { cls = "ok"; icon = "✓"; title = "보호 중"; sub = "폴더 감시 켜짐 · 마지막 검사 " + latest.scanned_at + " · 위험 파일 없음"; }
    hero.className = "hero " + cls; $("hero-icon").textContent = icon; $("hero-t").textContent = title; $("hero-s").textContent = sub;

    $("home-watch").textContent = state.watch.running ? "켜짐" : "꺼짐";
    $("home-watch").className = "pill" + (state.watch.running ? " on" : "");
    $("home-watch-s").textContent = state.watch.running ? watchFolderText() : "꺼져 있으면 새 파일을 바로 검사하지 않습니다";

    var s = dash.status, eng = clear($("engines"));
    eng.appendChild(stat("악성 해시", s ? fmt(s.hashes) + "개" : "-", s && s.feed_updated ? "갱신 " + s.feed_updated : "MalwareBazaar 목록 없음", s ? s.hashes > 0 : undefined, true));
    eng.appendChild(stat("YARA 규칙", s && s.rules ? fmt(s.rules) + "개" : "없음", "패턴 검사", s ? !!s.rules : undefined, true));
    eng.appendChild(stat("ML 모델", s && s.ml ? "준비됨" : "없음", s && s.ml ? "실행 파일 채점" : "ML 판정 생략", s ? !!s.ml : undefined, true));
    eng.appendChild(stat("AI 분석", settings.llm ? "기본 켜짐" : "기본 꺼짐", "로컬 Ollama · 애매한 파일만", settings.llm ? true : undefined, true));
    var sb = d.sandbox || {}, sbOn = sb.ready && sb.mode !== "off";
    eng.appendChild(stat("파서 격리", sbOn ? "켜짐" : "꺼짐", sbOn ? "AppContainer · 권한 0개" : "격리 없이 파일을 뜯어봄", sbOn, true));

    var c = clear($("counts"));
    c.appendChild(stat("검사한 파일", fmt(t.files), "최근 " + dash.period + "일 · 검사 " + t.scans + "번"));
    c.appendChild(stat("위험 파일", fmt(t["악성"] + t["의심"]), "악성 " + t["악성"] + " · 의심 " + t["의심"]));
    c.appendChild(stat("격리함", fmt(d.quarantine.length), "복구 가능"));
    c.appendChild(stat("검토 대기", fmt(waiting), "판정 기다림"));
    var box = clear($("home-recent"));
    box.appendChild(alertTable(dash.alerts.slice(0, 6), true, "최근 탐지가 없습니다"));
  }
  function countLatest(latest) {
    return (latest.items || []).filter(function (i) { return i.grade === "악성" || i.grade === "의심"; }).length;
  }

  // 검사
  function homeDirs() { return call("home_dirs").then(function (s) { return JSON.parse(s); }, function () { return {}; }); }
  function renderPresets() {
    var box = clear($("presets"));
    homeDirs().then(function (dirs) {
      [["다운로드", dirs.downloads], ["바탕 화면", dirs.desktop], ["문서", dirs.documents]].forEach(function (p) {
        if (!p[1]) return;
        var b = el("button", "small", p[0]);
        b.addEventListener("click", function () { $("folder").value = p[1]; });
        box.appendChild(b);
      });
    });
  }
  function runScan(folder) {
    if (state.busy) return;
    folder = (folder || "").trim();
    if (!folder) { $("scan-msg").textContent = "검사할 폴더를 적어 주세요"; return; }
    state.busy = true;
    var btns = [$("go"), $("quick")];
    btns.forEach(function (b) { b.disabled = true; });
    $("go").textContent = "검사 중…"; $("quick").textContent = "검사 중…";
    $("scan-msg").textContent = "검사 중입니다. 파일이 많으면 몇 분 걸릴 수 있습니다";
    var llm = state.view === "scan" ? $("usellm").checked : settings.llm;
    withState(call("scan", {folder: folder, llm: llm, days: Number(settings.days)})).then(function () {
      state.lastScan = state.data.dashboard.latest;
      $("scan-msg").textContent = "";
      toast("검사를 마쳤습니다");
      renderView();
    }, function (e) { $("scan-msg").textContent = String(e); toast(String(e), true); }).then(function () {
      state.busy = false;
      btns.forEach(function (b) { b.disabled = false; });
      $("go").textContent = "검사 시작"; $("quick").textContent = "빠른 검사";
    });
  }
  function renderScan() {
    var latest = state.lastScan;
    $("scan-result").hidden = !latest;
    if (!latest) return;
    var lack = latest.missing_engines || [];   // 빠진 엔진이 있으면 이 검사 결과에도 적는다 (1/2 검증 8)
    $("scan-when").textContent = latest.root + " · " + latest.scanned_at + (lack.length ? " · 기능 축소: " + lack.join(", ") + " 없이 검사" : "");
    var items = latest.items || [], c = clear($("scan-counts"));
    GRADES.forEach(function (g) {
      c.appendChild(stat(g, fmt(items.filter(function (i) { return i.grade === g; }).length) + "개"));
    });
    var bad = items.filter(function (i) { return i.grade !== "정상"; });
    clear($("scan-list")).appendChild(table([["파일", "30%"], ["근거", "50%"], ["결과", "20%"]], bad, function (i) {
      var tr = el("tr", "click");
      tr.appendChild(el("td", "", i.name));
      tr.appendChild(el("td", "", (i.found || []).join(" · ") || "찾은 것 없음"));
      var g = el("td"); g.appendChild(sev(i.grade)); tr.appendChild(g);
      tr.addEventListener("click", function () { openReport(i); });
      return tr;
    }, "정상이 아닌 파일이 없습니다"));
  }

  // 실시간 보호
  function watchFolderText() {
    var f = state.watch.folders && state.watch.folders.length ? state.watch.folders : (settings.folders.length ? settings.folders : ["내 Downloads"]);
    return "감시 중인 폴더: " + f.join(", ");
  }
  function renderProtect() {
    var on = state.watch.running;
    $("watch-toggle").setAttribute("aria-checked", on ? "true" : "false");
    $("watch-folders").textContent = on ? watchFolderText() : "감시할 폴더: " + (settings.folders.length ? settings.folders.join(", ") : "내 Downloads") + " (설정에서 바꿈)";
    $("watch-q").checked = !!settings.watchQuarantine;
    var box = clear($("watch-log")), lines = state.data.watch_log;
    if (!lines.length) { box.appendChild(el("div", "empty", "아직 감시 기록이 없습니다")); return; }
    var log = el("div", "log");
    lines.forEach(function (l) {
      log.appendChild(el("div", / \| (악성|의심) \| /.test(l) ? "bad" : / \| 검토 필요 \| |미끼|버림/.test(l) ? "warn" : "", l));
    });
    box.appendChild(log);
  }
  function setWatch(s) {
    state.watch = JSON.parse(s);
    $("nav-protect").textContent = state.watch.running ? "켜짐" : "";
    $("nav-protect").className = "cnt" + (state.watch.running ? " on" : "");
    if (state.data) renderView();
  }
  function toggleWatch() {
    var btn = $("watch-toggle"); btn.disabled = true; $("watch-msg").hidden = true;
    var p = state.watch.running ? call("watch_stop") : call("watch_start", {folders: settings.folders, quarantine: !!settings.watchQuarantine});
    p.then(setWatch, function (e) { $("watch-msg").textContent = String(e); $("watch-msg").hidden = false; })
      .then(function () { btn.disabled = false; });
  }

  // 검사 기록·리포트
  function filtered() {
    var q = state.query.toLowerCase();
    return state.data.dashboard.alerts.filter(function (a) {
      if (state.grade !== "all" && a.grade !== state.grade) return false;
      if (state.scan !== null && a.scan !== state.scan) return false;
      return !q || [a.name, a.root].concat(a.found || []).join(" ").toLowerCase().indexOf(q) >= 0;
    });
  }
  function chip(label, count, on, fn) {
    var c = el("button", "chip" + (on ? " on" : ""), label);
    if (count !== null) c.appendChild(el("b", "", count));
    c.addEventListener("click", fn);
    return c;
  }
  function renderHistory() {
    var dash = state.data.dashboard, tools = clear($("tools"));
    var all = dash.alerts.filter(function (a) { return state.scan === null || a.scan === state.scan; });
    tools.appendChild(chip("전체", all.length, state.grade === "all", function () { state.grade = "all"; renderHistory(); }));
    ["악성", "의심", "검토 필요"].forEach(function (g) {
      tools.appendChild(chip(g, all.filter(function (a) { return a.grade === g; }).length, state.grade === g, function () { state.grade = g; renderHistory(); }));
    });
    if (state.scan !== null) {
      var sc = dash.scans.filter(function (s) { return s.id === state.scan; })[0];
      tools.appendChild(chip("검사 " + (sc ? sc.time : "") + "  ×", null, true, function () { state.scan = null; renderHistory(); }));
    }
    var input = el("input"); input.type = "text"; input.placeholder = "파일 이름·근거 검색"; input.value = state.query;
    input.addEventListener("input", function () { state.query = input.value; clear($("alerts")).appendChild(alertTable(filtered(), false, "조건에 맞는 탐지가 없습니다")); });
    tools.appendChild(input);
    clear($("alerts")).appendChild(alertTable(filtered(), false, "조건에 맞는 탐지가 없습니다"));
    clear($("scans")).appendChild(table([["시각", "13%"], ["폴더", "37%"], ["파일", "9%", "num"], ["악성", "8%", "num"], ["의심", "8%", "num"], ["검토 필요", "11%", "num"], ["AI 분석", "14%"]], dash.scans, function (s) {
      var tr = el("tr", "click");
      tr.appendChild(el("td", "m", s.time)); tr.appendChild(el("td", "", s.root)); tr.appendChild(el("td", "num", fmt(s.total)));
      tr.appendChild(el("td", "num" + (s.summary["악성"] ? " g0" : ""), s.summary["악성"]));
      tr.appendChild(el("td", "num" + (s.summary["의심"] ? " g1" : ""), s.summary["의심"]));
      tr.appendChild(el("td", "num" + (s.summary["검토 필요"] ? " g2" : ""), s.summary["검토 필요"]));
      tr.appendChild(el("td", "m", s.llm ? "켜짐 · " + s.ai + "개" : "꺼짐"));
      tr.addEventListener("click", function () { state.scan = s.id; state.grade = "all"; renderHistory(); window.scrollTo(0, 0); });
      return tr;
    }, "아직 검사 기록이 없습니다"));
  }

  function step(title, value, list, cls) {
    var s = el("div", "step");
    s.appendChild(el("div", "k", title));
    if (value) s.appendChild(el("div", "val " + (cls || ""), value));
    if (list && list.length) { var ul = el("ul"); list.forEach(function (v) { ul.appendChild(el("li", "", v)); }); s.appendChild(ul); }
    return s;
  }
  function openReport(it) {
    var d = clear($("drawer"));
    var x = el("button", "x", "×"); x.setAttribute("aria-label", "닫기");
    x.addEventListener("click", function () { d.className = "drawer"; });
    d.appendChild(x);
    var b = el("span", "badge"); b.appendChild(sev(it.grade)); d.appendChild(b);
    d.appendChild(el("h3", "", it.name));
    d.appendChild(el("div", "path", it.path));
    if (it.time) {
      var meta = el("div", "path", "검사 " + it.time + "  ");
      (it.engines || []).forEach(function (e) { meta.appendChild(el("span", "tag" + (e === "AI" ? " ai" : ""), e)); });
      d.appendChild(meta);
    }
    d.appendChild(step("검사한 것", null, it.checks));
    d.appendChild(step("검사 결과", it.scan_grade, (it.found && it.found.length) ? it.found : ["찾은 것 없음"]));
    if (it.ai) {
      if (it.ai.failed) d.appendChild(step("AI 분석 결과", "끝내지 못함", ["그래서 정상으로 처리하지 않았습니다"]));
      else d.appendChild(step("AI 분석 결과" + (it.ai.cached ? " (이전 분석 재사용)" : ""), it.ai.grade || "알 수 없음", it.ai.reasons));
    }
    var emu = it.sha256 && state.data && state.data.emulations ? state.data.emulations[it.sha256] : null;
    if (emu) {
      var seen = emu.reasons.concat(emu.signals);
      d.appendChild(step("에뮬레이션 분석 (" + emu.at + ")", emu.grade,
        (seen.length ? seen : ["눈에 띄는 행위가 없었습니다. 에뮬레이션은 멈추거나 속을 수 있어 등급은 낮추지 않았습니다"]).concat(emu.notes), "g" + gi(emu.grade)));
      if (emu.capabilities.length) d.appendChild(step("capa가 찾은 능력 " + emu.capabilities.length + "개", null, emu.capabilities.slice(0, 12)));
    }
    d.appendChild(step("최종 결과", it.grade, [it.headline].concat(it.notes || []).filter(Boolean), "g" + gi(it.grade)));
    if (it.action) d.appendChild(el("div", "actbox", it.action));
    var resp = el("div", "resp");
    if (it.grade !== "정상" && it.path) {
      var q = el("button", "danger", "격리");
      q.addEventListener("click", function () {
        q.disabled = true;
        withState(call("quarantine_add", {path: it.path, days: Number(settings.days)})).then(function () {
          toast("격리했습니다: " + it.name); d.className = "drawer";
        }, function (e) { toast(String(e), true); q.disabled = false; });
      });
      resp.appendChild(q);
    }
    // 에뮬레이션은 정상 구조의 PE만 된다. 예전 기록(형식 없음)은 확장자로 본다
    var broken = (it.found || []).some(function (f) { return f.indexOf("구조 깨짐") >= 0; });
    var isPe = !broken && (it.file_type ? it.file_type === "pe" : /\.(exe|dll|scr|com|sys)$/i.test(it.path || ""));
    if (it.grade !== "정상" && isPe) {
      var sb = el("button", "", emu ? "에뮬레이션 다시" : "에뮬레이션 분석");
      sb.addEventListener("click", function () {
        sb.disabled = true; sb.textContent = "분석 중… (1분 안팎)";
        withState(call("emulate", {path: it.path, days: Number(settings.days)})).then(function () {
          toast("에뮬레이션 분석을 마쳤습니다"); openReport(it);
        }, function (e) { toast(String(e), true); sb.disabled = false; sb.textContent = "에뮬레이션 분석"; });
      });
      resp.appendChild(sb);
    }
    var r = el("button", "", "검토 대기 보기");
    r.addEventListener("click", function () { show("review"); });
    resp.appendChild(r);
    d.appendChild(resp);
    d.className = "drawer open";
  }

  // 격리함
  function renderQuarantine() {
    clear($("quar")).appendChild(table([["격리한 때", "14%"], ["파일", "22%"], ["원래 자리", "34%"], ["이유", "20%"], ["", "10%"]], state.data.quarantine, function (q) {
      var tr = el("tr");
      tr.appendChild(el("td", "m", when(q.at))); tr.appendChild(el("td", "", q.name));
      var p = el("td", "m", q.path); p.title = q.path; tr.appendChild(p);
      tr.appendChild(el("td", "", q.broken ? "기록 파일 손상" : q.reason));
      var td = el("td", "act");
      if (!q.broken) {
        var b = el("button", "small", "복구");
        b.addEventListener("click", function () {
          if (!b.classList.contains("danger")) {
            b.classList.add("danger"); b.textContent = "정말 복구";
            toast("위험한 파일이면 다시 실행될 수 있습니다. 한 번 더 누르면 복구합니다");
            return;
          }
          b.disabled = true;
          withState(call("quarantine_restore", {id: q.id, days: Number(settings.days)})).then(function () { toast("복구했습니다: " + q.name); },
            function (e) { toast(String(e), true); b.disabled = false; });
        });
        td.appendChild(b);
      }
      tr.appendChild(td);
      return tr;
    }, "격리한 파일이 없습니다"));
  }

  // 검토 대기
  function decide(sha, verdict, btns) {
    btns.forEach(function (b) { b.disabled = true; });
    withState(call("review_decide", {sha: sha, verdict: verdict, days: Number(settings.days)})).then(function () { toast(verdict + "으로 판정했습니다"); },
      function (e) { toast(String(e), true); btns.forEach(function (b) { b.disabled = false; }); });
  }
  function renderReview() {
    clear($("waiting")).appendChild(table([["파일", "22%"], ["등급", "11%"], ["근거", "37%"], ["본 횟수", "9%", "num"], ["", "21%"]], state.data.review_waiting, function (r) {
      var tr = el("tr");
      tr.appendChild(el("td", "", r.name));
      var g = el("td"); g.appendChild(sev(r.grade)); tr.appendChild(g);
      var rs = el("td", "reasons", r.reasons.join(" · ")); tr.appendChild(rs);
      tr.appendChild(el("td", "num", r.count + "번"));
      var td = el("td", "act"), ok = el("button", "small", "정상"), bad = el("button", "small danger", "악성");
      ok.addEventListener("click", function () { decide(r.sha, "정상", [ok, bad]); });
      bad.addEventListener("click", function () { decide(r.sha, "악성", [ok, bad]); });
      td.appendChild(ok); td.appendChild(document.createTextNode(" ")); td.appendChild(bad);
      tr.appendChild(td);
      return tr;
    }, state.data.review_error ? "검토 기록을 읽지 못했습니다" : "검토할 파일이 없습니다"));
    clear($("decided")).appendChild(table([["파일", "30%"], ["판정", "14%"], ["판정한 때", "20%"], ["기록", "20%"], ["", "16%"]], state.data.review_decided, function (r) {
      var tr = el("tr");
      tr.appendChild(el("td", "", r.name));
      var g = el("td"); g.appendChild(sev(r.decision)); tr.appendChild(g);
      tr.appendChild(el("td", "m", when(r.decided_at)));
      tr.appendChild(el("td", r.log_ok ? "m" : "g0", r.log_ok ? "로그와 같음" : "로그와 안 맞음"));
      var td = el("td", "act"), u = el("button", "small", "되돌리기");
      u.addEventListener("click", function () {
        u.disabled = true;
        withState(call("review_undo", {sha: r.sha, days: Number(settings.days)})).then(function () { toast("대기열로 되돌렸습니다"); },
          function (e) { toast(String(e), true); u.disabled = false; });
      });
      td.appendChild(u); tr.appendChild(td);
      return tr;
    }, "판정한 파일이 없습니다"));
  }

  // 설정
  function renderSettings() {
    $("set-folders").value = settings.folders.join("\n");
    $("set-llm").checked = !!settings.llm;
    $("set-days").value = String(settings.days);
  }

  function renderView() {
    var v = state.view;
    if (v === "home") renderHome();
    else if (v === "scan") renderScan();
    else if (v === "protect") renderProtect();
    else if (v === "history") renderHistory();
    else if (v === "quarantine") renderQuarantine();
    else if (v === "review") renderReview();
    else if (v === "settings") renderSettings();
  }

  function render(data) {
    state.data = data;
    var dash = data.dashboard, latest = dash.latest;
    $("sub").textContent = latest ? "마지막 검사 " + latest.scanned_at + " · " + latest.root : "검사 기록 없음";
    $("nav-history").textContent = dash.alerts_total || "";
    $("nav-quarantine").textContent = data.quarantine.length || "";
    $("nav-review").textContent = data.review_waiting.length || "";
    renderView();
  }

  Array.prototype.forEach.call(document.querySelectorAll(".menu"), function (m) {
    m.addEventListener("click", function () { if (m.getAttribute("data-view") === "history") state.scan = null; show(m.getAttribute("data-view")); });
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-go]"), function (m) {
    m.addEventListener("click", function () { show(m.getAttribute("data-go")); });
  });
  $("refresh").addEventListener("click", function () { load(); call("watch_status").then(setWatch, function () { }); });
  $("go").addEventListener("click", function () { runScan($("folder").value); });
  $("folder").addEventListener("keydown", function (e) { if (e.key === "Enter") runScan($("folder").value); });
  $("quick").addEventListener("click", function () { homeDirs().then(function (d) { if (d.downloads) runScan(d.downloads); else toast("Downloads 폴더를 찾지 못했습니다", true); }); });
  $("watch-toggle").addEventListener("click", toggleWatch);
  $("watch-q").addEventListener("change", function () { settings.watchQuarantine = $("watch-q").checked; saveSettings(); if (state.watch.running) toast("다음에 감시를 켤 때부터 적용됩니다"); });
  $("set-save").addEventListener("click", function () {
    settings.folders = $("set-folders").value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    settings.llm = $("set-llm").checked;
    settings.days = Number($("set-days").value) || 7;
    saveSettings();
    $("set-msg").textContent = "저장했습니다";
    $("usellm").checked = settings.llm;
    load();
  });

  if (!tauri) { $("hero-t").textContent = "AIDR 앱에서 열어 주세요"; return; }
  // --confirm <요청 ID>로 켜졌으면 확인 창으로 (실행 전 확인, 7주차)
  tauri.invoke("confirm_id").then(function (id) {
    if (id) { location.replace("confirm.html?id=" + encodeURIComponent(id)); return; }
    start();
  }, start);

  function start() {
    $("usellm").checked = !!settings.llm;
    renderPresets();
    show("home");
    load();
    call("watch_status").then(setWatch, function () { });
  }
})();
