// AIDR 화면. 검사·판정은 전부 파이썬(aidr)이 하고, 이 앱은 파이썬을 불러서 결과 JSON만 받아 화면에 넘긴다.
// - 실행하는 프로그램은 AIDR 폴더의 .venv python 하나뿐. 인자는 배열로 넘겨서 셸을 거치지 않는다
// - 화면에서 온 값(폴더, 격리 ID, 해시, 판정)은 파이썬에 넘기기 전에 여기서 한 번 더 확인한다
// - 파이썬 오류 메시지는 AIDR이 직접 쓴 한 줄(격리 실패, 복구 실패, 검토 작업 실패)만 화면에 넘긴다
// - 폴더 감시(watch)는 앱이 자식 프로세스로 켜고 끈다. 앱이 꺼지면 같이 끈다
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use tauri::Manager;

const OWN_ERRORS: [&str; 4] = ["격리 실패:", "복구 실패:", "검토 작업 실패:", "에뮬레이션 실패:"];

// 설치본: aidr-ui.exe 옆 app 폴더 (설치 프로그램이 거기에 파이썬 코드와 .venv를 둔다). 개발 중: 저장소
fn repo() -> PathBuf {
    if let Some(p) = std::env::var_os("AIDR_REPO") {
        return PathBuf::from(p);
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.join("app"))) {
        // 파이썬까지 있어야 설치본으로 본다 (개발 빌드의 target\debug\app에는 코드만 복사돼 있을 수 있음)
        if dir.join("aidr").join("__main__.py").is_file() && python(&dir).is_file() {
            return dir;
        }
    }
    PathBuf::from(r"C:\airm\AIDR")
}

fn python(repo: &Path) -> PathBuf {
    std::env::var_os("AIDR_PYTHON")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.join(".venv").join("Scripts").join("python.exe"))
}

fn command(args: &[&str]) -> Command {
    let repo = repo();
    let mut cmd = Command::new(python(&repo));
    cmd.args(["-m", "aidr"]).args(args).current_dir(&repo).env("PYTHONIOENCODING", "utf-8");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: 콘솔 창 안 띄움
    }
    cmd
}

fn run(args: &[&str]) -> Result<String, String> {
    let out = command(args).output().map_err(|_| "파이썬을 실행하지 못했습니다. 설치를 다시 확인하세요".to_string())?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if let Some(line) = err.lines().rev().find(|l| OWN_ERRORS.iter().any(|p| l.starts_with(p))) {
            let clean: String = line.chars().filter(|c| !c.is_control()).take(200).collect();
            return Err(clean);
        }
        log_error(args, &err);
        return Err("파이썬 작업이 실패했습니다 (자세한 내용: C:\\airm\\cache\\app_error.log)".to_string());
    }
    String::from_utf8(out.stdout).map_err(|_| "결과를 읽지 못했습니다".to_string())
}

// 파이썬 오류는 화면에 넘기지 않고(공격자 문자열이 섞일 수 있음) 로그 파일에만 남긴다. 마지막 40줄, 제어 문자 제거
fn log_error(args: &[&str], stderr: &str) {
    use std::io::Write;
    let dir = std::env::var_os("AIDR_CACHE_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\airm\cache"));
    let _ = std::fs::create_dir_all(&dir);
    let lines: Vec<&str> = stderr.lines().collect();
    let tail = &lines[lines.len().saturating_sub(40)..];
    let clean = |s: &str| s.chars().filter(|c| !c.is_control() || *c == '\t').collect::<String>();
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("app_error.log")) {
        let when = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "--- {} aidr {}", when, clean(args.first().copied().unwrap_or("")));
        for l in tail {
            let _ = writeln!(f, "{}", clean(*l));
        }
    }
}

fn days_arg(days: u32) -> String {
    days.clamp(1, 365).to_string()
}

fn state_now(days: u32) -> Result<String, String> {
    run(&["state", "--days", &days_arg(days)])
}

async fn blocking<F>(f: F) -> Result<String, String>
where
    F: FnOnce() -> Result<String, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f).await.map_err(|_| "작업이 중단됐습니다".to_string())?
}

#[tauri::command]
async fn state(days: u32) -> Result<String, String> {
    blocking(move || state_now(days)).await
}

#[tauri::command]
async fn scan(folder: String, llm: bool, days: u32) -> Result<String, String> {
    if !Path::new(&folder).is_dir() {
        return Err("폴더가 아닙니다. 경로를 확인하세요".to_string());
    }
    blocking(move || {
        let mut args = vec!["scan", folder.as_str(), "--quiet"];
        if llm {
            args.push("--llm");
        }
        run(&args)?;
        state_now(days)
    })
    .await
}

#[tauri::command]
async fn quarantine_add(path: String, days: u32) -> Result<String, String> {
    if !Path::new(&path).is_file() {
        return Err("파일이 없습니다. 이미 지워졌거나 옮겨졌을 수 있습니다".to_string());
    }
    blocking(move || {
        run(&["quarantine", "add", path.as_str(), "--reason", "사용자가 앱에서 격리"])?;
        state_now(days)
    })
    .await
}

// 에뮬레이션 분석: 파이썬 aidr.emulate (Speakeasy + capa, 격리 작업 프로세스 안). 여기서는 파일과 확장자만 확인
#[tauri::command]
async fn emulate(path: String, days: u32) -> Result<String, String> {
    let p = Path::new(&path);
    let ok_ext = p
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| ["exe", "dll", "scr", "com", "sys"].contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false);
    if !p.is_file() || !ok_ext {
        return Err("에뮬레이션으로 분석할 수 있는 파일이 아닙니다".to_string());
    }
    blocking(move || {
        run(&["emulate", path.as_str(), "--json"])?;
        state_now(days)
    })
    .await
}

fn valid_qid(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[tauri::command]
async fn quarantine_restore(id: String, days: u32) -> Result<String, String> {
    if !valid_qid(&id) {
        return Err("잘못된 격리 ID입니다".to_string());
    }
    blocking(move || {
        run(&["quarantine", "restore", id.as_str()])?;
        state_now(days)
    })
    .await
}

fn valid_sha(sha: &str) -> bool {
    sha.len() == 64 && sha.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

#[tauri::command]
async fn review_decide(sha: String, verdict: String, days: u32) -> Result<String, String> {
    if !valid_sha(&sha) || (verdict != "정상" && verdict != "악성") {
        return Err("잘못된 요청입니다".to_string());
    }
    blocking(move || {
        run(&["review", "decide", sha.as_str(), verdict.as_str()])?;
        state_now(days)
    })
    .await
}

#[tauri::command]
async fn review_undo(sha: String, days: u32) -> Result<String, String> {
    if !valid_sha(&sha) {
        return Err("잘못된 요청입니다".to_string());
    }
    blocking(move || {
        run(&["review", "undo", sha.as_str()])?;
        state_now(days)
    })
    .await
}

#[tauri::command]
fn home_dirs() -> String {
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    let pick = |name: &str| {
        home.as_ref()
            .map(|h| h.join(name))
            .filter(|p| p.is_dir())
            .map(|p| p.to_string_lossy().into_owned())
    };
    serde_json::json!({"downloads": pick("Downloads"), "desktop": pick("Desktop"), "documents": pick("Documents")}).to_string()
}

// 폴더 감시
struct Watch {
    child: Option<Child>,
    folders: Vec<String>,
}

fn watch_json(w: &mut Watch) -> String {
    let running = match w.child.as_mut() {
        Some(c) => matches!(c.try_wait(), Ok(None)),
        None => false,
    };
    if !running {
        w.child = None;
        w.folders.clear();
    }
    serde_json::json!({"running": running, "folders": w.folders}).to_string()
}

// venv의 python.exe는 진짜 파이썬을 자식으로 띄우는 실행기라서, 자식까지 같이 끈다 (taskkill /T)
fn stop_child(w: &mut Watch) {
    if let Some(mut c) = w.child.take() {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let _ = Command::new(r"C:\Windows\System32\taskkill.exe")
                .args(["/T", "/F", "/PID", &c.id().to_string()])
                .creation_flags(0x0800_0000)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = c.kill();
        let _ = c.wait();
    }
    w.folders.clear();
}

// 감시 명령은 async + blocking: async가 아닌 명령은 화면 스레드에서 돌아서, 0.8초 기다리기와 taskkill 동안
// 앱 창이 멈췄다 (0.1.5 리뷰 3). 상태(Mutex<Watch>)는 AppHandle로 작업 스레드 안에서 꺼낸다
#[tauri::command]
async fn watch_status(app: tauri::AppHandle) -> Result<String, String> {
    blocking(move || {
        let st = app.state::<Mutex<Watch>>();
        let mut w = st.lock().map_err(|_| "감시 상태를 읽지 못했습니다".to_string())?;
        let json = watch_json(&mut w);
        Ok(json)
    })
    .await
}

#[tauri::command]
async fn watch_start(app: tauri::AppHandle, folders: Vec<String>, quarantine: bool) -> Result<String, String> {
    if folders.len() > 16 {
        return Err("감시 폴더는 16개까지입니다".to_string());
    }
    if let Some(bad) = folders.iter().find(|f| !Path::new(f.as_str()).is_dir()) {
        return Err(format!("폴더가 아닙니다: {}", bad.chars().filter(|c| !c.is_control()).take(120).collect::<String>()));
    }
    blocking(move || start_watch(&app, folders, quarantine)).await
}

// 앱을 끄는 중이면 감시를 새로 켜지 않는다. 종료 정리가 끝난 뒤 작업 스레드가 감시를 켜는 틈이 있었다 (0.1.5 검증 4)
static CLOSING: AtomicBool = AtomicBool::new(false);

fn start_watch(app: &tauri::AppHandle, folders: Vec<String>, quarantine: bool) -> Result<String, String> {
    let st = app.state::<Mutex<Watch>>();
    let mut w = st.lock().map_err(|_| "감시 상태를 읽지 못했습니다".to_string())?;
    if CLOSING.load(Ordering::SeqCst) {
        return Err("앱을 끄는 중입니다".to_string());
    }
    stop_child(&mut w);
    let mut args: Vec<&str> = vec!["watch"];
    args.extend(folders.iter().map(|s| s.as_str()));
    if quarantine {
        args.push("--quarantine");
    }
    let child = command(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "감시를 시작하지 못했습니다".to_string())?;
    w.child = Some(child);
    w.folders = folders;
    std::thread::sleep(std::time::Duration::from_millis(800)); // 바로 죽는지 (폴더 못 읽음 등) 한 번 본다
    let json = watch_json(&mut w);
    if w.child.is_none() {
        return Err("감시가 바로 멈췄습니다. 폴더를 읽을 수 있는지 확인하세요".to_string());
    }
    Ok(json)
}

#[tauri::command]
async fn watch_stop(app: tauri::AppHandle) -> Result<String, String> {
    blocking(move || {
        let st = app.state::<Mutex<Watch>>();
        let mut w = st.lock().map_err(|_| "감시 상태를 읽지 못했습니다".to_string())?;
        stop_child(&mut w);
        let json = watch_json(&mut w);
        Ok(json)
    })
    .await
}

// 실행 전 확인 창 (7주차). `aidr-ui --confirm <요청 ID>`로 켜지면 작은 확인 창이 된다.
// - 요청 ID는 파이썬에서도 확인하지만, 파이썬에 넘기기 전에 여기서도 16자 소문자 hex만 받는다
// - 답을 받으면 앱을 끈다 (창 닫기 권한을 화면에 따로 열지 않으려고)
fn valid_id(id: &str) -> bool {
    id.len() == 16 && id.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

fn confirm_arg() -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    let i = args.iter().position(|a| a == "--confirm")?;
    let id = args.get(i + 1)?;
    if valid_id(id) {
        Some(id.clone())
    } else {
        None
    }
}

#[tauri::command]
fn confirm_id() -> Option<String> {
    confirm_arg()
}

#[tauri::command]
async fn confirm_show(id: String) -> Result<String, String> {
    if !valid_id(&id) {
        return Err("잘못된 요청입니다".to_string());
    }
    blocking(move || run(&["confirm", "show", id.as_str()])).await
}

#[tauri::command]
async fn confirm_answer(app: tauri::AppHandle, id: String, choice: String) -> Result<(), String> {
    if !valid_id(&id) || (choice != "cancel" && choice != "run_once") {
        return Err("잘못된 요청입니다".to_string());
    }
    blocking(move || run(&["confirm", "answer", id.as_str(), choice.as_str()])).await?;
    app.exit(0);
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .manage(Mutex::new(Watch { child: None, folders: Vec::new() }))
        .setup(|app| {
            if confirm_arg().is_some() {
                if let Some(w) = app.get_webview_window("main") {
                    w.set_title("AIDR 실행 확인")?;
                    w.set_min_size(None::<tauri::Size>)?;
                    w.set_size(tauri::LogicalSize::new(520.0, 440.0))?;
                    w.set_resizable(false)?;
                    w.center()?;
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            state, scan, emulate, quarantine_add, quarantine_restore, review_decide, review_undo, home_dirs,
            watch_status, watch_start, watch_stop, confirm_id, confirm_show, confirm_answer
        ])
        .build(tauri::generate_context!())
        .expect("AIDR 화면을 시작하지 못했습니다")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                CLOSING.store(true, Ordering::SeqCst); // 먼저 표시하고 잠금을 잡는다: 켜는 중이던 감시도 아래에서 끈다
                if let Some(w) = app.try_state::<Mutex<Watch>>() {
                    stop_child(&mut w.lock().unwrap());
                }
            }
        });
}
