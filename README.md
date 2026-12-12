# PII Guard for Windows

한국어 문서와 메시지에서 개인정보를 찾아 이 PC에서 가명으로 바꾸고, AI가 작성한 답변의 토큰을 원래 값으로 복원합니다. Windows 64비트용 오픈소스 도구입니다.

[Windows 테스트](https://github.com/kindsusu/pii-guard-windows/actions/workflows/windows.yml) · [탐지 항목](docs/pii-rules.md) · [MIT 라이선스](LICENSE)

## Windows에 설치하기

**v1.6.1 업데이트 안내**  이전 설치 위에 v1.6.0을 덮어쓴 뒤 버전이 그대로이거나 업데이트가 반복되면 최신 설치 파일을 실행하세요. v1.6.1부터 설치 단계에서 기존 프로그램의 버전 정보를 정리합니다. 사용자 매핑표는 유지됩니다.

1. [최신 정식 릴리스](https://github.com/kindsusu/pii-guard-windows/releases/latest)에서 설치 파일과 SHA256SUMS.txt를 받습니다. PowerShell의 Get-FileHash로 파일의 SHA-256을 대조하세요. 현재 설치 파일은 코드 서명이 없어 Windows에 **알 수 없는 게시자**로 표시될 수 있습니다.
2. 기존 사용자는 매핑표를 백업하고 트레이와 브라우저를 닫으세요. 설치 파일은 관리자 권한으로 모든 사용자에게 설치되며 Claude Code 관리 설정, 탐색기 메뉴와 브라우저 연결을 등록합니다.
3. 시작 메뉴에서 **PII Guard**를 엽니다. 브라우저를 쓰려면 아래의 확장 프로그램 설치도 필요합니다. 자동 업데이트는 설정에서 선택할 수 있습니다.

설치 폴더의 THIRD-PARTY-NOTICES.txt와 third-party-licenses에는 배포 구성 요소 목록과 패키지에 동봉된 라이선스 원문이 있습니다.

## 먼저 확인할 사항

- 개인정보를 전부 찾는다는 보장은 없습니다. AI에 전달하는 가명본을 직접 확인하세요. 이름 사전에 없는 이름, 줄임말, 그림과 도형 안의 글자는 놓칠 수 있습니다.
- PC마다 다른 매핑표를 씁니다. `[이름_ABCDEFGHIJKL_0001]`처럼 식별자가 붙은 토큰은 만든 매핑표에서만 복원됩니다. 같은 PC에서도 원래 Windows 계정과 매핑표가 필요합니다.
- 기존 v1.1 매핑표는 처음 저장할 때 새 형식으로 바뀝니다. 업그레이드 전 프로그램을 닫고 사용자 폴더의 매핑표를 별도 보관하세요. 구버전을 동시에 사용하지 마세요.
- 출처를 확인할 수 없는 구형 토큰은 기본적으로 복원하지 않습니다. 같은 매핑표에서 만든 것이 확실할 때만 `restore --allow-legacy`를 사용하세요. `text --restore`와 `clip --restore`에서도 이 옵션을 쓸 수 있습니다.

## 소스에서 실행

Windows에서 Python 3.12, uv, Node.js 22를 준비합니다. 작업 폴더 이름은 데이터 폴더와 다른 `pii-guard-windows`를 권장합니다.

```powershell
git clone https://github.com/kindsusu/pii-guard-windows.git
cd pii-guard-windows
uv venv --python 3.12 --seed
uv pip install -e ".[dev,bundle]"
npm ci --prefix tools/kordoc --omit=optional --no-audit --no-fund
.venv\Scripts\python.exe -m pytest -ra
.venv\Scripts\python.exe tools\build_bundle.py
```

`dist\pii-guard`에 실행 파일과 문서 변환 도구, 확장 프로그램이 생성됩니다. `설치.cmd`는 관리자 권한으로 이 PC 전체에 프로그램을 복사하고 Claude Code 관리형 설정과 Chrome·Edge 연결을 등록합니다. `점검.cmd`는 합성 입력으로 동작을 확인합니다. `제거.cmd`는 등록과 설치 파일을 제거합니다. 사용자 매핑표와 기록은 남깁니다.

## 문서와 클립보드

아래 명령은 가상환경의 실행 파일을 사용합니다. 배포판은 설치된 `pii-guard.exe`로 같은 명령을 실행할 수 있습니다.

```powershell
$guard = ".venv\Scripts\pii-guard.exe"
& $guard config --add-roster ".\명부.xlsx"
& $guard mask ".\문서.xlsx"
& $guard restore ".\문서.masked.xlsx"
& $guard restore ".\답변.md" --hwpx
& $guard clip
& $guard clip --restore
& $guard log --summary
& $guard doctor
```

- XLSX·CSV·TSV·텍스트는 원본 옆에 가명본과 보고서가 생깁니다. 결과 폴더는 `--out`으로 지정합니다. 엑셀의 일부 도형, 서식, 링크, 시트 이름과 작성자 속성은 원래대로 복원되지 않습니다. 원본을 보관하세요.
- HWP·HWPX·DOCX·PDF·PPTX·ODT는 로컬 kordoc으로 본문과 표를 읽어 Markdown으로 만듭니다. 원본 레이아웃은 유지하지 않습니다.
- 명부는 이름과 사번이 있는 XLSX·CSV·TSV·TXT 파일을 등록합니다. 파일이 바뀌면 다음 검사에서 다시 읽습니다. 일시적으로 읽을 수 없으면 직전 암호화 캐시를 사용합니다. 등록된 명부와 캐시가 모두 없으면 해당 검사를 중단합니다.
- 매핑표는 `%USERPROFILE%\pii-guard\tokenmap.bin`에 Windows DPAPI로 암호화해 저장합니다. 처리 이력은 같은 폴더 아래 `activity`에 둡니다. `PII_GUARD_AUDIT=0`으로 기록을 끌 수 있습니다.

## 브라우저와 명령줄 AI

Chrome 또는 Edge 확장 관리 화면에서 개발자 모드로 설치 폴더의 `extension`을 불러옵니다. 소스에서 쓸 때는 `native-install`로 사용자 연결을 등록한 뒤 저장소의 `extension` 폴더를 불러옵니다. 설치판 확장 경로는 **C:\Program Files\pii-guard\extension**입니다. 업데이트 후 확장을 다시 로드하고 대화 탭을 새로 고치세요.

대화 화면의 **연동 점검**은 입력창 유무, 요청 검사기 응답, PC에서 예시 전화번호가 탐지되는지 확인합니다. 초안을 읽거나 메시지를 전송하지 않습니다. 점검을 통과해도 사이트 변경이나 특수 입력 방식에서 보호가 누락될 수 있습니다. 자동 시험은 실제 Chromium과 설치된 프로그램을 사용하지만, 페이지와 요청 대상은 합성한 로컬 시험 환경입니다.

- claude.ai·ChatGPT·Gemini에서 가명 처리한 입력과 첨부 파일을 전송하기 전에 확인합니다. 일반 복사는 가명 상태를 유지합니다. 실명은 선택한 글에 대해 **실명 보기** 또는 **실명 복사**를 눌러야 표시됩니다.
- 브라우저에 사진·압축 파일·구형 Office 파일·5MB 초과 파일을 직접 첨부하지 않습니다. 표시된 연결 상태와 명부 상태를 확인하세요. 사이트 구조가 바뀌면 보호 기능이 적용되지 않을 수 있습니다. 데스크톱 앱의 채팅 입력은 적용 대상이 아닙니다.
- Claude Code용 설정은 `hook --print-settings`로 확인할 수 있습니다. Codex CLI와 Antigravity CLI는 각각 `hook --agent codex --install`, `hook --agent agy --install`로 등록하며 `--uninstall`로 해제합니다. Codex에서는 `/hooks` 승인도 필요합니다.
- 도구별로 훅이 볼 수 있는 입력이 다릅니다. 첨부나 일부 명령 결과, 시간 초과 상황을 모두 보호하지 못합니다. 실제 계정에서 사용하기 전에 가짜 입력으로 확인하세요.

## 기여

문제를 신고할 때는 Windows 및 프로그램 버전과 **합성 데이터로 만든 재현 절차**만 남겨 주세요. 실명, 원본문서, 명부, 매핑표, 실제 화면 캡처를 이슈나 커밋에 넣지 마세요.

## Windows 트레이와 업데이트

설치 후 `시작.cmd` 또는 `pii-guard desktop`을 실행하세요. 창을 닫으면 트레이에 남습니다. 완전히 끝내려면 **종료**를 선택합니다.

- `Ctrl+Alt+M`은 클립보드를 가명 처리하고 `Ctrl+Alt+R`은 실명으로 복원합니다. 작업 중 내용이 바뀌거나 다른 매핑표의 토큰이 있으면 복원을 취소합니다.
- 파일·폴더를 탐색기에서 우클릭해 처리하거나 창에서 여러 파일을 고를 수 있습니다. Windows 11에서는 **더 많은 옵션 표시**를 열어야 할 수 있습니다. 폴더 복원은 이름이 `.masked.확장자`로 끝나는 파일에만 적용됩니다. 하위 폴더의 결과는 한곳에 모이고 중복 파일에는 번호가 붙습니다.
- 트레이 기본 출력은 사용자 폴더 아래 `pii-guard-output`의 **가명본**과 **실명 복원본**입니다. 우클릭 결과는 원본 파일이나 선택한 폴더 옆에 저장됩니다. 비교 창에서는 512KB 이하 텍스트와 Markdown을 나란히 보고 놓친 이름을 선택해 추가로 가릴 수 있습니다.
- 자동 업데이트는 기본적으로 꺼져 있습니다. 켜면 트레이 실행 시점부터 하루 한 번 공식 GitHub Releases에서 더 높은 정식 버전을 확인하고, 있으면 설치 파일을 내려받습니다. 파일 크기와 SHA-256을 대조한 뒤 사용자 확인과 Windows 관리자 승인으로 설치합니다. 자동 확인을 끈 상태에서도 **업데이트 확인**을 직접 누를 수 있습니다.
- GitHub 요청에 문서·가명 매핑표·명부·처리 이력을 보내지 않습니다. 업데이트 시 GitHub는 일반 다운로드 요청의 IP 등 연결 정보를 받을 수 있습니다. SHA-256은 다운로드가 게시된 파일과 일치하는지 확인하며, 게시자 코드 서명과는 별개입니다.

## OCR과 큰 파일

트레이의 **OCR 가명 처리** 또는 `pii-guard ocr "스캔.pdf" --language ko`로 PNG, JPEG, BMP, TIFF, 스캔 PDF를 처리합니다. 한국어는 Windows OCR을 우선 사용하고 한국어 OCR을 시작할 수 없으면 설치 파일에 포함한 Tesseract.js 한국어 모델을 사용합니다. 영어는 `--language en`과 Windows 영어 OCR 기능이 필요합니다. 인식 중에 언어팩을 내려받지 않습니다. 한 번에 100쪽, 5분까지 처리합니다. 읽히지 않는 페이지가 있으면 중단합니다.

원본 이미지는 전송하지 않으며 가명 처리한 Markdown과 보고서를 별도로 만듭니다. 잘못 인식한 이름과 숫자가 남을 수 있습니다. 반드시 원본과 대조하고 검토한 글만 공유하세요. 브라우저의 이미지 차단은 그대로 유지됩니다.

TXT와 LOG는 로컬에서 5MiB 이상이면 파일 전체를 한 번에 읽지 않고 나눠 처리합니다. 긴 한 줄, 고유 개인정보가 많은 문서는 메모리가 추가로 필요합니다. 웹 첨부 제한은 그대로입니다.

## 설치 프로그램 빌드와 배포

소스 배포 묶음을 만든 뒤 Inno Setup 6에서 `ISCC /DAppVersion=1.6.1 tools\windows.iss`로 설치 파일을 만듭니다. 구성 요소를 설치하거나 업데이트하기 전에 실행 중인 트레이와 브라우저를 종료하세요. 설치 후 시작 메뉴의 **PII Guard**를 엽니다. 이 설치 파일로 설치했다면 Windows의 **설치된 앱**에서 제거합니다.

저장소 관리자가 GitHub Actions의 **Windows verification**을 main에서 수동 실행하고 **Publish**를 선택하면 Windows 테스트, EXE 검증, 설치·재설치·복원·제거를 모두 통과한 설치 파일만 GitHub Releases에 게시합니다. 일반 푸시에서는 배포하지 않습니다. 코드 서명을 적용하지 않은 배포본은 Windows에 알 수 없는 게시자로 표시될 수 있습니다.
