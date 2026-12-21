# PII Guard 개인정보처리방침

2026년 12월 17일 적용 · Windows용 PII Guard 2.0.0·2.0.1·2.1.0 및 Chrome·Edge 확장 프로그램 2.0.0·동봉판 2.0.1·2.1.0

PII Guard는 사용자가 선택한 AI 서비스에 글이나 문서를 보내기 전에 개인정보를 가리고, 답변에 민감한 정보가 있는지 확인합니다. 이 작업은 사용자 PC에서 실행됩니다. 개발자는 검사 내용을 수집하거나 판매하지 않으며 광고에 사용하지 않습니다.

## 검사하는 정보

- ChatGPT, Claude, Gemini의 로그인 화면과 계정 메뉴 표시 여부를 확인해 대화 보호를 시작합니다. PII Guard에 로그인하거나 AI 서비스 계정 정보를 등록할 필요가 없습니다.
- 브라우저 확장은 입력하거나 붙여넣은 글, 검사 대상 요청의 내용, 첨부하려는 파일의 이름과 내용, 화면의 답변과 선택한 글을 읽습니다. 필요한 정보를 브라우저의 로컬 연결(Native Messaging)을 통해 Windows 프로그램에 전달합니다.
- Windows 프로그램은 개인정보·기밀어 탐지, 문서와 그림의 문자 인식, 가명 처리, 승인한 토큰의 복원에 이 정보를 사용합니다. 사용자가 등록한 명부와 보호 설정도 PC에서 처리합니다.
- Windows와 브라우저 확장 2.2.0부터 웹 이미지 첨부에는 PC에서 문자 인식한 뒤 가림을 적용하고 위치 정보 등 메타데이터를 제거한 PNG 사본을 사용합니다. 승인한 사본만 선택한 AI 사이트에 전달됩니다.

## 보관과 삭제

- 검토한 첨부의 이름·크기·SHA-256은 탭 메모리에서 최대 5분간 승인에 사용됩니다. Windows 프로그램은 연결 중 해당 사이트와 사본 정보를 최대 10분간 대조에 사용합니다. 웹 복원용으로 승인한 가명 토큰은 해당 페이지에서 최대 30분간 유효합니다. 로그아웃이 감지되거나 탭을 닫으면 탭의 승인이 사라집니다.
- 2.1.0은 답변 대조를 위해 최근 자료의 가명 표식 조합, 일부 상태와 금액을 해당 페이지 메모리에서 최대 30분간 사용합니다. 같은 첨부 묶음의 표식 부여에는 임시 키로 계산한 식별값을 PC 연결 중 최대 10분간 사용합니다. PC의 행 대조 기능은 붙여넣은 두 표를 별도로 저장하거나 전송하지 않습니다.
- 변환 중에는 PC에 임시 파일을 만들고 작업을 마치면 정리합니다. 직접 저장한 사본과 클립보드 기록은 따로 관리하세요. 스토어 확장은 대화나 원본 문서를 브라우저 저장소에 보관하지 않습니다. 동봉 확장은 자동 갱신 재시도를 관리하기 위해 버전 정보를 로컬에 저장합니다.
- 기본 데이터 폴더는 `%USERPROFILE%\pii-guard`입니다. 가명과 원래 값의 매핑표, 명부 캐시와 보호 설정은 Windows 계정에 연결된 암호화를 사용합니다. 매핑표는 미리보기 과정에서도 갱신될 수 있습니다.
- 2.1.0은 매핑표 옆에 Windows 계정으로 암호화한 자동 백업을 최대 세 세대(`.latest`, `.bak`, `.bak2`) 보관합니다. 복구 시 손상된 파일이 `.damaged`로 남을 수 있습니다. 직접 내보낸 `.pgbackup` 파일은 지정한 암호로 보호합니다. 완전히 삭제하려면 프로그램과 브라우저를 종료하고 원래 매핑표와 자동 백업, 손상본 및 직접 내보낸 파일을 모두 삭제하세요. 이 경우 이전 가명을 되돌리지 못합니다.
- PC의 `activity` 폴더에는 처리 시각, 기능, 결과와 항목별 건수, 사본 이름이나 차단 사유 등이 기록될 수 있습니다. 대화 본문은 이력에 기록하지 않습니다. 환경 변수 `PII_GUARD_AUDIT=0`으로 새 기록을 끌 수 있습니다.
- 프로그램 제거 후에도 사용자 데이터는 남습니다. 삭제하려면 프로그램과 브라우저를 종료하고 필요한 자료를 백업한 뒤 해당 사용자 데이터와 별도로 저장한 사본을 삭제하세요. 매핑표를 삭제하면 기존 토큰을 복원할 수 없습니다.

## 외부 전송과 문의

사용자가 대화를 보내거나 첨부를 승인하면 선택한 AI 서비스가 내용을 처리합니다. 첨부 즉시 업로드될 수 있습니다. 탐지와 문자 인식에는 누락이 있을 수 있으므로 전송 전에 직접 확인하세요. 확장은 사이트 자체의 모든 통신을 통제하지 않습니다. 선택한 서비스의 데이터 처리에는 해당 서비스의 방침이 적용됩니다.

PC 프로그램의 업데이트 확인과 다운로드는 GitHub에 연결합니다. PC 2.0.1부터 기본으로 켜지며 트레이 실행 또는 지원 확장 연결 시 계정별로 24시간에 한 번까지 자동으로 확인하고 새 설치 파일을 내려받습니다. PC 창에서 **자동 업데이트**를 해제할 수 있습니다. GitHub에는 IP 주소 등 연결 정보가 전달될 수 있습니다. 업데이트 요청에 검사 내용, 명부, 매핑표, 처리 기록을 넣지 않습니다.

[프로젝트 문의](https://github.com/kindsusu/pii-guard-windows/issues)에는 실제 개인정보, 명부, 파일이나 화면 캡처를 올리지 마세요. 공개적으로 볼 수 있습니다.

## English summary

PII Guard checks messages, pasted text, supported requests, attachments, AI replies and selected text on ChatGPT, Claude and Gemini. It uses visible sign-in indicators and sends content to the local Windows application for masking, OCR, inspection and approved restoration. The developer does not collect or sell this content or use it for advertising.

The browser keeps attachment approvals in memory for up to five minutes. The local host checks copy fingerprints for up to ten minutes. Approved restoration tokens are valid on the page for up to thirty minutes. Windows keeps encrypted mappings, roster cache and protection settings, plus local activity records that can include counts, file labels and reasons. These files remain after uninstall. Removing the mapping prevents restoration. The bundled extension also saves local version information for updates.

The AI service you choose receives what you send and may upload files immediately after approval. Review all copies because detection can miss information. Windows app 2.0.1 enables automatic checks and downloads by default. When you run the tray app or connect a supported extension, the app checks GitHub at most once every 24 hours per account. GitHub may receive connection information. You can turn off automatic updates in the Windows app. Please use the public project link above for questions and never post private data there.
