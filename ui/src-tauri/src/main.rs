// AIDR 화면 (5주차). 검사·판정은 전부 파이썬(aidr)이 하고, 이 앱은 파이썬을 불러서 결과 JSON만 받아 화면에 넘긴다.
// - 실행하는 프로그램은 저장소 .venv의 python 하나뿐. 인자는 배열로 넘겨서 셸을 거치지 않는다
// - 파이썬 오류 메시지(stderr)는 화면에 넘기지 않는다 (파일 이름 등 공격자 문자열이 섞일 수 있음)
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::process::Command;

use tauri::Manager;

fn repo() -> PathBuf {
    std::env::var_os("AIDR_REPO").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\airm\AIDR"))
}

fn python(repo: &Path) -> PathBuf {
    std::env::var_os("AIDR_PYTHON")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.join(".venv").join("Scripts").join("python.exe"))
}

fn run(args: &[&str]) -> Result<String, String> {
    let repo = repo();
    let mut cmd = Command::new(python(&repo));
    cmd.args(["-m", "aidr"]).args(args).current_dir(&repo).env("PYTHONIOENCODING", "utf-8");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: 검사할 때 콘솔 창 안 띄움
    }
    let out = cmd.output().map_err(|_| "파이썬을 실행하지 못했습니다".to_string())?;
    if !out.status.success() {
        return Err("파이썬 작업이 실패했습니다".to_string());
    }
    String::from_utf8(out.stdout).map_err(|_| "결과를 읽지 못했습니다".to_string())
}

#[tauri::command]
async fn history() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| run(&["dashboard", "--json"]))
        .await
        .map_err(|_| "작업이 중단됐습니다".to_string())?
}

#[tauri::command]
async fn scan(folder: String, llm: bool) -> Result<String, String> {
    if !Path::new(&folder).is_dir() {
        return Err("폴더가 아닙니다".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let mut args = vec!["scan", folder.as_str(), "--quiet"];
        if llm {
            args.push("--llm");
        }
        run(&args)?;
        run(&["dashboard", "--json"])
    })
    .await
    .map_err(|_| "작업이 중단됐습니다".to_string())?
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
    tauri::async_runtime::spawn_blocking(move || run(&["confirm", "show", id.as_str()]))
        .await
        .map_err(|_| "작업이 중단됐습니다".to_string())?
}

#[tauri::command]
async fn confirm_answer(app: tauri::AppHandle, id: String, choice: String) -> Result<(), String> {
    if !valid_id(&id) || (choice != "cancel" && choice != "run_once") {
        return Err("잘못된 요청입니다".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || run(&["confirm", "answer", id.as_str(), choice.as_str()]))
        .await
        .map_err(|_| "작업이 중단됐습니다".to_string())??;
    app.exit(0);
    Ok(())
}

fn main() {
    tauri::Builder::default()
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
        .invoke_handler(tauri::generate_handler![history, scan, confirm_id, confirm_show, confirm_answer])
        .run(tauri::generate_context!())
        .expect("AIDR 화면을 시작하지 못했습니다");
}
