# AIDR
AI Defender - AI 기반 통합 백신

### 설치 프로그램 만들기 (1/1)

설치 파일과 그 안의 모델·wheel은 저장소에 올리지 않는다.
설치 파일에 넣을 파일 목록은 `ui\src-tauri\tauri.bundle.json`에 따로 있다 (`cargo run`은 이 목록 없이 켜짐).

```powershell
cd C:\airm\AIDR
.venv\Scripts\Activate.ps1
pip wheel -r requirements.txt -w C:\airm\lab\wheels   # 사용자 PC에서 git·인터넷 없이 설치하려고
cd ui\src-tauri
cargo tauri build --config tauri.bundle.json             # → target\release\bundle\nsis\AIDR_0.1.1_x64-setup.exe
```

설치 프로그램은 파일을 깐 뒤 `setup\install.ps1`로 VC++ 런타임, Python 3.13(개발 PC의 .venv와 같은 버전이어야 wheel이 맞음), 가상 환경과 패키지, 모델(`C:\airm\models`)을 확인하고 없는 것만 설치한다.
Visual Studio는 필요 없다. 실행 검사 드라이버는 설치하지 않는다 (테스트 서명이라 일반 사용자용이 아님).
