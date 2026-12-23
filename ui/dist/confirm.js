(function () {
  "use strict";
  // 실행 전 확인 창. 글자는 전부 textContent로만 넣는다 (파일 이름·근거에 공격자 문자열이 있을 수 있음)
  var tauri = window.__TAURI__ && window.__TAURI__.core;
  var id = new URLSearchParams(location.search).get("id") || "";
  function $(x) { return document.getElementById(x); }
  function fail(text) {
    $("msg").textContent = text; $("msg").hidden = false;
    $("runonce").hidden = true; $("cancel").hidden = true;
  }
  function answer(choice) {
    $("runonce").disabled = true; $("cancel").disabled = true;
    tauri.invoke("confirm_answer", {id: id, choice: choice}).catch(function () {
      fail("답을 저장하지 못했습니다. 계속 막힌 상태입니다");
    });
  }
  if (!tauri) { fail("확인 창은 AIDR 앱에서만 열립니다"); return; }
  tauri.invoke("confirm_show", {id: id}).then(function (s) {
    var r = JSON.parse(s);
    $("name").textContent = r.name;
    $("grade").textContent = r.grade;
    $("grade").className = "grade " + (r.grade === "악성" ? "g0" : "g1");
    $("grade").hidden = false;
    (r.reasons || []).forEach(function (t) {
      var li = document.createElement("li"); li.textContent = t; $("reasons").appendChild(li);
    });
    $("hash").textContent = "SHA-256 " + r.sha256_prefix + "…";
    $("runonce").disabled = false; $("cancel").disabled = false;
  }, function () { $("name").textContent = ""; fail("요청이 없거나 만료됐습니다"); });
  $("runonce").addEventListener("click", function () { answer("run_once"); });
  $("cancel").addEventListener("click", function () { answer("cancel"); });
})();
