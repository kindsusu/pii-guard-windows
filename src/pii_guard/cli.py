"""명령줄 도구.

    pii-guard mask 급여대장.xlsx          → 급여대장.masked.xlsx + 급여대장.masked.report.md
    pii-guard restore 결과.md             → 결과.restored.md
    pii-guard text < 메모.txt             → 변환된 본문을 화면에 출력 (--restore 로 복원)
    pii-guard clip                        → 클립보드 글을 가명으로 (--restore 로 실명)
    pii-guard mask 사고경위서.hwp         → 사고경위서.hwp.masked.md (한글·워드·PDF는 kordoc으로 읽음)
    pii-guard config --add-roster 명부.xlsx
    pii-guard native-install              → 브라우저 확장 프로그램(claude.ai 보호)과 연결
    pii-guard log --summary               → 처리 기록(원래 값 없음) 보기, --csv 로 내보내기
    pii-guard 점검                        → 설치가 제대로 동작하는지 자가 진단
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from pii_guard import audit
from pii_guard.batch import available, expand
from pii_guard.files import RESTORABLE, SUPPORTED, FileReport, mask_file, masked_name, read_names, restore_file
from pii_guard.masking import RestoreStats, mask_text, restore_text, text_chunks
from pii_guard.roster import Roster
from pii_guard.tokens import TokenMap, _dpapi, default_map_path, home_dir, map_lock


# ── 설정 ──────────────────────────────────────────────────────────────
def config_path() -> Path:
    return home_dir() / "config.json"


def machine_config_path() -> Path:
    """PC 공용 설정(설치 파일이 관리자 권한으로 쓴다). 모든 계정에 같은 명부를 쓰게 한다."""
    if os.environ.get("PII_GUARD_MACHINE_CONFIG"):
        return Path(os.environ["PII_GUARD_MACHINE_CONFIG"])
    return Path(os.environ.get("PROGRAMDATA") or r"C:\ProgramData") / "pii-guard" / "config.json"


def load_config(*, fail_closed: bool = False) -> dict:
    config = {"rosters": [], "strict_names": [], "model": "ko_core_news_sm", "use_ner": False}
    machine: dict = {}
    try:
        shared = machine_config_path()
        if fail_closed or shared.is_file():
            machine = json.loads(shared.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if not fail_closed:
            print(f"경고: PC 공용 설정을 읽지 못함 → {shared}", file=sys.stderr)
    except (OSError, ValueError):
        if fail_closed:
            raise
        print(f"경고: PC 공용 설정을 읽지 못함 → {machine_config_path()}", file=sys.stderr)
    path = config_path()
    user = {}
    try:
        if fail_closed or path.exists():
            user = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if not fail_closed:
            raise
    if fail_closed:
        for source in (machine, user):
            if not isinstance(source, dict):
                raise ValueError("설정 파일은 JSON 객체여야 합니다.")
            for key in ("rosters", "strict_names"):
                values = source.get(key, [])
                if not isinstance(values, list) or not all(isinstance(value, str) and value for value in values):
                    raise ValueError("설정 목록이 올바르지 않습니다.")
        if type(user.get("use_ner", False)) is not bool:
            raise ValueError("개체명 인식 설정이 올바르지 않습니다.")
        if not isinstance(user.get("model", config["model"]), str) or not user.get("model", config["model"]):
            raise ValueError("개체명 모델 설정이 올바르지 않습니다.")
    config.update(user)
    # 공용 명부·엄격 규칙 이름은 사용자 설정에 더한다(사용자가 지울 수 없음)
    for key in ("rosters", "strict_names"):
        config[key] = list(dict.fromkeys([*machine.get(key, []), *config[key]]))
    from pii_guard.protection import read
    config["strict_protection"], config["confidential_terms"] = read()
    return config


def save_config(config: dict) -> None:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")


def roster_cache_path() -> Path:
    return home_dir() / "roster.cache.bin"


def _load_roster_cache() -> dict:
    path = roster_cache_path()
    try:
        cache = json.loads(_dpapi(path.read_bytes(), protect=False).decode("utf-8"))
    except (OSError, ValueError):
        return {}
    # 손상된 캐시 항목은 버린다(캐시 때문에 훅 전체가 멈추면 안 된다)
    if not isinstance(cache, dict):
        return {}
    return {
        k: v for k, v in cache.items()
        if isinstance(v, dict) and isinstance(v.get("sig"), list)
        and isinstance(v.get("names"), list) and isinstance(v.get("ids"), list)
    }


class RosterUnavailable(RuntimeError):
    """등록된 명부를 읽지 못했고 직전에 읽은 명단도 없음."""


def load_roster(config: dict, *, require: bool = False, status: dict | None = None) -> Roster:
    """등록된 명부를 읽는다.

    읽은 결과는 매핑표처럼 Windows 계정에 묶어 암호화해 둔다. 명부 파일이 그대로면
    엑셀을 다시 열지 않고(훅 속도), 파일이 옮겨졌거나 열 수 없으면 직전 결과로
    동작하며 경고한다. 명부가 잠깐 없다고 이름 보호가 통째로 꺼지지 않게 하려는 것이다.
    require=True면 직전 명단도 없는 명부가 하나라도 있을 때 RosterUnavailable을 낸다
    (이름 보호가 꺼진 채 조용히 동작하지 않게 한다).
    """
    missing: list[str] = []
    stale = False
    cache = _load_roster_cache()
    fresh: dict = {}
    names: list[str] = []
    ids: list[str] = []
    for item in config["rosters"]:
        path = Path(item)
        cached = cache.get(item)
        try:
            stat = path.stat()
            signature = [stat.st_mtime_ns, stat.st_size]
            if cached and cached["sig"] == signature:
                entry = cached
            else:
                found_names, found_ids = read_names(path)
                entry = {"sig": signature, "names": found_names, "ids": found_ids}
        except (OSError, ValueError) as exc:
            if not cached:
                print(f"경고: 명부 파일을 읽을 수 없음 → {path} ({type(exc).__name__})", file=sys.stderr)
                missing.append(path.name)
                continue
            print(f"경고: 명부 파일을 읽을 수 없어 직전에 읽은 명단으로 동작함 → {path}", file=sys.stderr)
            entry = cached
            stale = True
        fresh[item] = entry
        names += entry["names"]
        ids += entry["ids"]
    if fresh != cache:
        try:
            target = roster_cache_path()
            target.parent.mkdir(parents=True, exist_ok=True)
            blob = json.dumps(fresh, ensure_ascii=False).encode("utf-8")
            tmp = target.with_suffix(f".{os.getpid()}.tmp")  # 훅이 동시에 돌아도 서로 덮지 않게
            tmp.write_bytes(_dpapi(blob, protect=True))
            os.replace(tmp, target)
        except OSError:
            pass  # 캐시는 속도용이다. 못 써도 동작에는 지장 없다
    if status is not None:
        status.update(roster="missing" if missing else "cached" if stale else "ok" if fresh else "none",
                      count=len(fresh))
    if require and stale and config.get("strict_protection"):
        raise RosterUnavailable("엄격 보호 중에는 이전 명부를 사용할 수 없습니다. 연결을 확인하세요.")
    if require and missing:
        raise RosterUnavailable(
            f"등록된 명부({', '.join(missing)})를 읽지 못해 이름 보호를 할 수 없음. 명부 위치(공유 폴더 연결)를 확인하십시오."
        )
    return Roster.from_lists(names, ids, config["strict_names"])


def build(config: dict):
    from pii_guard.detector import build_analyzer

    roster = load_roster(config, require=True)
    if not roster.names:
        print("경고: 등록된 명부가 없음. 이름은 호칭 단서로만 찾는다 (pii-guard config --add-roster)", file=sys.stderr)
    return build_analyzer(roster, model=config["model"], use_ner=config["use_ner"],
                          confidential_terms=config.get("confidential_terms", ()))


# ── 리포트 ────────────────────────────────────────────────────────────
def render_report(name: str, report: FileReport) -> str:
    lines = [
        f"# 변환 리포트: {name}",
        "",
        f"- 변환 시각: {datetime.now():%Y-%m-%d %H:%M}",
        f"- 형식: {report.source_kind}",
        f"- 바꾼 항목: 모두 {report.stats.total}건",
        "",
        "이 리포트에는 원래 값이 들어 있지 않다. 토큰과 위치만 적는다.",
        "",
        "## 바꾼 항목",
        "",
        "| 유형 | 건수 |",
        "|---|---:|",
    ]
    lines += [f"| {kind} | {count} |" for kind, count in report.stats.replaced.most_common()] or ["| (없음) | 0 |"]
    lines += ["", "## 확인할 것", ""]
    review = list(Counter(report.stats.review).items())
    if review:
        lines += [f"- {item}" + (f" (같은 값 {n}회)" if n > 1 else "") for item, n in review[:50]]
        if len(review) > 50:
            lines.append(f"- … 외 {len(review) - 50}건")
    if report.leftovers:
        where = ", ".join(dict.fromkeys(report.leftovers[:30]))
        lines.append(f"- 긴 숫자가 남은 곳 {len(report.leftovers)}건(주문번호 등일 수 있음): {where}")
    if not review and not report.leftovers:
        lines.append("- 없음")
    lines += ["", "## 처리하지 않은 것", ""]
    if report.formulas:
        lines.append(f"- 수식 칸 {report.formulas}개는 그대로 둠")
    lines += [f"- {note}" for note in report.notes] or ([] if report.formulas else ["- 없음"])
    return "\n".join(lines) + "\n"


# ── 명령 ──────────────────────────────────────────────────────────────
def cmd_mask(args) -> int:
    config = load_config()
    analyzer = build(config)
    with map_lock():
        return _mask_files(args, analyzer, TokenMap.load())


def _mask_files(args, analyzer, tokens: TokenMap) -> int:
    failed = 0
    sources = expand(args.files, out=args.out)
    if not sources:
        print("가명 처리할 파일이 없습니다.", file=sys.stderr)
        return 1
    for src in sources:
        if not src.is_file() or src.suffix.lower() not in SUPPORTED:
            print(f"건너뜀: {src} (없는 파일이거나 지원하지 않는 형식)", file=sys.stderr)
            failed += 1
            continue
        out_dir = Path(args.out) if args.out else src.parent
        out_dir.mkdir(parents=True, exist_ok=True)
        stem, _ = mask_text(analyzer, src.stem, tokens)  # 파일 이름의 개인정보도 바꾼다
        dst = available(out_dir / masked_name(src, stem), report=True)
        try:
            report = mask_file(src, dst, analyzer, tokens)
        except Exception as exc:  # noqa: BLE001 - 한 파일이 실패해도 나머지는 계속
            print(f"실패: {src.name} ({exc})", file=sys.stderr)
            failed += 1
            continue
        report_path = out_dir / f"{dst.name.rsplit('.', 1)[0]}.report.md"
        report_path.write_text(render_report(dst.name, report), encoding="utf-8")
        tokens.save()
        audit.record("명령", "파일 변환", "가명본", counts=report.stats.replaced, target=dst.name)
        print(f"{dst}  (바꾼 항목 {report.stats.total}건, 리포트: {report_path.name})")
    return 1 if failed else 0


def cmd_restore(args) -> int:
    tokens = TokenMap.load(allow_legacy=args.allow_legacy)
    failed = 0
    sources = expand(args.files, restore=True, out=args.out)
    if not sources:
        print("복원할 .masked 파일이 없습니다.", file=sys.stderr)
        return 1
    for src in sources:
        if not src.is_file() or src.suffix.lower() not in RESTORABLE:
            print(f"건너뜀: {src} (없는 파일이거나 복원할 수 없는 형식. 한글·PDF는 가명본 .md를 복원)", file=sys.stderr)
            failed += 1
            continue
        out_dir = Path(args.out) if args.out else src.parent
        out_dir.mkdir(parents=True, exist_ok=True)
        path_stats = RestoreStats()
        stem = restore_text(src.stem.removesuffix(".masked"), tokens, path_stats)
        if Path(stem).name != stem or any(c in stem for c in '/\\:'):
            print("복원한 파일 이름에 경로 문자가 있어 중단했습니다.", file=sys.stderr)
            failed += 1
            continue
        dst = available(out_dir / f"{stem}.restored{src.suffix}", hwpx=args.hwpx)
        stats = restore_file(src, dst, tokens)
        stats.unknown.extend(path_stats.unknown)
        audit.record("명령", "파일 복원", "실명 복원", counts={"토큰": stats.restored})
        print(f"{dst}  (복원 {stats.restored}건)")
        if args.hwpx and dst.suffix.lower() == ".md":
            from pii_guard.documents import markdown_to_hwpx

            hwpx = dst.with_suffix(".hwpx")
            try:
                markdown_to_hwpx(dst, hwpx)
                print(f"{hwpx}  (한글 문서로 만듦)")
            except Exception as exc:  # noqa: BLE001 - 한 파일이 실패해도 나머지는 계속한다
                failed += 1
                print(f"  한글 문서로 만들지 못함({type(exc).__name__}). 복원한 Markdown은 그대로 있음", file=sys.stderr)
        if stats.unknown:
            failed += 1
            unknown = ", ".join(dict.fromkeys(stats.unknown))
            print(f"  매핑표에 없는 토큰 {len(stats.unknown)}건은 그대로 둠: {unknown}", file=sys.stderr)
    return 1 if failed else 0


def cmd_text(args) -> int:
    sys.stdin.reconfigure(encoding="utf-8")
    text = sys.stdin.read()
    if args.restore:
        tokens = TokenMap.load(allow_legacy=args.allow_legacy)
        stats = RestoreStats()
        sys.stdout.write(restore_text(text, tokens, stats))
        if stats.unknown:
            print(f"매핑표에 없는 토큰 {len(stats.unknown)}건", file=sys.stderr)
            return 1
        return 0
    analyzer = build(load_config())
    out = []
    total = 0
    with map_lock():
        tokens = TokenMap.load()  # 분석기를 만드는 동안 다른 작업이 저장했을 수 있다
        for _, chunk in text_chunks(text):
            masked, stats = mask_text(analyzer, chunk, tokens)
            out.append(masked)
            total += stats.total
        tokens.save()
    sys.stdout.write("".join(out))
    print(f"바꾼 항목 {total}건", file=sys.stderr)
    return 0


def cmd_clip(args) -> int:
    """클립보드 글을 가명으로 바꾼다(--restore면 실명으로). 화면에는 건수만 낸다."""
    from pii_guard import clipboard

    text = clipboard.get_text()
    if not text.strip():
        print("클립보드에 글이 없음", file=sys.stderr)
        return 1
    if args.restore:
        stats = RestoreStats()
        restored = restore_text(text, TokenMap.load(allow_legacy=args.allow_legacy), stats)
        if stats.unknown:
            print("이 PC에서 확인할 수 없는 토큰이 있어 클립보드를 변경하지 않았습니다.", file=sys.stderr)
            return 1
        clipboard.set_text(restored)
        audit.record("명령", "클립보드", "실명 복원", counts={"토큰": stats.restored})
        print(f"클립보드 복원 {stats.restored}건. 붙여넣으면 실명으로 나옴")
        return 0
    analyzer = build(load_config())
    total = 0
    out = []
    found: Counter = Counter()
    with map_lock():
        tokens = TokenMap.load()
        from pii_guard.files import mask_pasted_table

        table = mask_pasted_table(analyzer, text, tokens)  # 엑셀에서 복사한 표는 열·행 규칙도 쓴다
        if table is not None:
            text = table[0]
            found.update(table[1])
            total += sum(table[1].values())
        for _, chunk in text_chunks(text):
            masked, stats = mask_text(analyzer, chunk, tokens)
            out.append(masked)
            total += stats.total
            found.update(stats.replaced)
        tokens.save()
    clipboard.set_text("".join(out))
    audit.record("명령", "클립보드", "가명 처리", counts=found)
    print(f"클립보드 가명 처리 {total}건. 이제 Claude에 붙여넣으십시오")
    return 0


def cmd_config(args) -> int:
    if args.strict_protection or args.terms_file:
        from pii_guard.protection import update
        try:
            text = Path(args.terms_file).read_text(encoding="utf-8-sig") if args.terms_file else None
            update(strict={"on": True, "off": False, None: None}[args.strict_protection], terms_text=text)
        except (OSError, ValueError):
            print("설정을 저장하지 못했습니다. Windows 계정과 기밀어 파일 형식을 확인하세요.", file=sys.stderr)
            return 1
    # 고치는 것은 사용자 설정만. PC 공용 설정(설치 파일이 씀)은 그대로 둔다
    user = {"rosters": [], "strict_names": []}
    if config_path().exists():
        user.update(json.loads(config_path().read_text(encoding="utf-8")))
    for item in args.add_roster or []:
        path = str(Path(item).resolve())
        if path not in user["rosters"]:
            user["rosters"].append(path)
    for item in args.remove_roster or []:
        path = str(Path(item).resolve())
        user["rosters"] = [r for r in user["rosters"] if r != path]
    for name in args.strict_name or []:
        if name not in user["strict_names"]:
            user["strict_names"].append(name)
    if args.add_roster or args.remove_roster or args.strict_name:
        save_config(user)
    config = load_config()
    roster = load_roster(config)
    print(f"설정 파일: {config_path()}")
    print(f"엄격 보호 {'켜짐' if config['strict_protection'] else '꺼짐'} · 기밀어 {len(config['confidential_terms'])}개")
    if machine_config_path().is_file():
        print(f"PC 공용 설정: {machine_config_path()}")
    print(f"명부 파일 {len(config['rosters'])}개 → 이름 {len(roster.names)}개, 사번 {len(roster.emp_ids)}개")
    for item in config["rosters"]:
        print(f"  - {item}")
    print(f"엄격 규칙 이름 {len(config['strict_names'])}개")
    short = sorted(n for n in roster.names if len(n) == 2)
    if short:
        print(f"두 글자 이름 {len(short)}개가 명부에 있음. 일반 단어와 같으면 --strict-name 으로 지정")
    print(f"매핑표: {default_map_path()} (토큰 {len(TokenMap.load())}개)")
    return 0


def _self_exe() -> str:
    exe = str(Path(sys.argv[0]).resolve())
    if not exe.lower().endswith(".exe") and Path(exe + ".exe").exists():
        exe += ".exe"
    return exe


def cmd_hook(args) -> int:
    from pii_guard import agents, hooks

    agent = args.agent or "claude"
    if args.print_settings:
        exe = _self_exe()
        snippet = {"claude": lambda: hooks.settings_snippet(exe), "codex": lambda: {"hooks": agents.codex_snippet(exe)},
                   "agy": lambda: {"pii-guard": agents.agy_snippet(exe)}}[agent]()
        print(json.dumps(snippet, ensure_ascii=False, indent=2))
        return 0
    if args.install or args.uninstall:
        from pii_guard.setup import SettingsError

        if agent == "claude":
            print("Claude Code 훅은 설치.cmd(pii-guard setup)로 넣습니다.")
            return 1
        installer = {"codex": agents.install_codex, "agy": agents.install_agy}[agent]
        try:
            path = installer(_self_exe(), remove=bool(args.uninstall))
        except SettingsError as exc:
            print(exc)
            return 1
        print(f"{'뺐음' if args.uninstall else '넣었음'}: {path}")
        if agent == "codex" and not args.uninstall:
            print("Codex를 연 뒤 /hooks 에서 pii-guard 훅을 한 번 승인해야 동작합니다.")
        return 0
    return hooks.run(agent=agent)


def cmd_log(args) -> int:
    """처리 기록을 보여 준다. 원래 값은 기록에 없다."""
    import csv

    from pii_guard.activity import month_key, monthly_report

    try:
        if args.month is not None:
            month_key(args.month)
        if args.verify:
            result = audit.verify(args.month)
            if not audit.enabled():
                print("현재 처리 기록이 꺼져 있습니다.")
            print(f"검증한 기록 {result.checked}건 · 이전 형식 {result.legacy}건은 검증 제외")
            for issue in result.issues:
                print(issue, file=sys.stderr)
            return 1 if result.issues else 0
        if args.monthly_report:
            report = monthly_report(args.month)
            print(report.status)
            report.save(Path(args.monthly_report))
            print(f"{report.month} 월별 집계 CSV를 저장했습니다.")
            return 0
        rows = audit.read(args.month)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except FileExistsError:
        print("같은 이름의 파일이 있습니다. 다른 이름을 지정하세요.", file=sys.stderr)
        return 1
    except OSError:
        print("기록을 읽거나 집계 파일을 저장하지 못했습니다.", file=sys.stderr)
        return 1
    if args.csv:
        with open(args.csv, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["시각", "사용처", "동작", "결과", "건수", "대상", "사유"])
            for r in rows:
                counts = ", ".join(f"{k} {v}" for k, v in (r.get("counts") or {}).items())
                writer.writerow([r.get("time"), r.get("surface"), r.get("action"), r.get("result"), counts,
                                 r.get("target", ""), r.get("reason", "")])
        print(f"{args.csv}  ({len(rows)}건)")
        return 0
    if args.summary:
        groups: Counter = Counter()
        kinds: Counter = Counter()
        for r in rows:
            groups[(r.get("surface"), r.get("result"))] += 1
            kinds.update(r.get("counts") or {})
        print(f"처리 기록 {len(rows)}건" + (f" ({args.month})" if args.month else ""))
        for (surface, result), n in groups.most_common():
            print(f"  {surface} · {result}: {n}건")
        if kinds:
            print("  유형별: " + ", ".join(f"{k} {v}" for k, v in kinds.most_common()))
        return 0
    for r in rows[-args.last:]:
        counts = ", ".join(f"{k} {v}" for k, v in (r.get("counts") or {}).items())
        extra = " | ".join(x for x in (counts, r.get("target", ""), r.get("reason", "")) if x)
        print(f"{r.get('time', '')[:16].replace('T', ' ')}  {r.get('surface')}  {r.get('action')}  {r.get('result')}"
              + (f"  ({extra})" if extra else ""))
    if not rows:
        print(f"기록 없음 ({audit.log_dir()})")
    return 0


def cmd_doctor(args) -> int:
    from pii_guard import doctor

    return doctor.main()


def cmd_setup(args) -> int:
    from pii_guard import setup

    return setup.uninstall() if args.uninstall else setup.install()


def cmd_native_install(args) -> int:
    from pii_guard import native

    ids = args.extension_id or list(native.DEFAULT_EXTENSION_IDS)
    manifest = native.install(ids, uninstall=args.uninstall)
    if args.uninstall:
        print("브라우저 연결을 해제함 (Chrome·Edge)")
    else:
        print(f"브라우저 연결을 등록함 (Chrome·Edge, 이 Windows 사용자): {manifest}")
        print(f"허용한 확장 프로그램 ID: {', '.join(ids)}")
    return 0


def cmd_ocr(args) -> int:
    from pii_guard import ocr
    from pii_guard.files import _mask_document

    src = Path(args.file)
    try:
        text = ocr.extract(src, args.language)
    except ocr.OcrError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    analyzer = build(load_config())
    directory = Path(args.out) if args.out else src.parent
    directory.mkdir(parents=True, exist_ok=True)
    with map_lock():
        tokens = TokenMap.load()
        stem, _ = mask_text(analyzer, src.stem, tokens)
        target = available(directory / f"{stem}{src.suffix.lower()}.ocr.masked.md", report=True)
        report = _mask_document(src, target, analyzer, tokens, text=text)
        tokens.save()
    report.source_kind = "Windows OCR → Markdown"
    report.notes = ["OCR은 글자나 숫자를 잘못 읽을 수 있습니다. 원본과 대조한 뒤 가명본만 공유하세요."]
    target.with_suffix(".report.md").write_text(render_report(target.name, report), encoding="utf-8")
    audit.record("명령", "OCR", "가명본", counts=report.stats.replaced, target=target.name)
    print(f"{target}  (가명 처리 {report.stats.total}건) 원본과 대조 후 사용하세요.")
    return 0


def cmd_desktop(args) -> int:
    from pii_guard import desktop

    if args.self_test:
        return desktop.self_test()
    if sys.platform == "win32" and getattr(sys, "frozen", False):
        import ctypes
        # 기존 PowerShell에서 시작한 경우 사용자의 창을 숨기지 않는다.
        processes = (ctypes.c_ulong * 2)()
        if ctypes.windll.kernel32.GetConsoleProcessList(processes, 2) == 1:
            sys.stdout = open(os.devnull, "w", encoding="utf-8")
            sys.stderr = open(os.devnull, "w", encoding="utf-8")
            ctypes.windll.kernel32.FreeConsole()
    return desktop.main(hidden=args.hidden)


def cmd_update(args) -> int:
    from pii_guard import updates

    if args.status:
        print("on" if updates.enabled() else "off")
    else:
        try:
            updates.automatic()
        except updates.UpdateLaunched:
            pass
    return 0


def cmd_explorer(args) -> int:
    from pii_guard.shell import execute

    return execute(args.operation, args.path)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["native"]:
        # 브라우저가 확장 프로그램 주소 등 인자를 덧붙여 실행하므로 argparse를 거치지 않는다
        from pii_guard import native

        return native.run(origin=argv[1] if len(argv) > 1 else None)

    # Windows에서 출력을 파일이나 파이프로 받으면 기본 코드 페이지가 한글을
    # 표현하지 못할 수 있다. native의 바이너리 통신은 위에서 별도로 처리한다.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors=stream.errors)

    parser = argparse.ArgumentParser(prog="pii-guard", description="개인정보를 PC에서 가명 토큰으로 바꾸고 복원한다")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ocr", help="이미지와 스캔 PDF를 로컬 OCR로 읽어 가명 Markdown 생성")
    p.add_argument("file")
    p.add_argument("--language", choices=("ko", "en"), default="ko")
    p.add_argument("-o", "--out")
    p.set_defaults(func=cmd_ocr)

    p = sub.add_parser("desktop", help="Windows 트레이와 파일 검토 창")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--hidden", action="store_true")
    p.set_defaults(func=cmd_desktop)

    p = sub.add_parser("update", help="자동 업데이트 설정 조회와 일일 확인")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--status", action="store_true", help="네트워크 연결 없이 켜짐(on) 또는 꺼짐(off) 표시")
    mode.add_argument("--automatic", action="store_true", help="사용자 설정과 일일 제한에 따라 확인")
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("explorer", help="탐색기에서 선택한 파일이나 폴더 처리")
    p.add_argument("operation", choices=("mask", "restore"))
    p.add_argument("path")
    p.set_defaults(func=cmd_explorer)

    p = sub.add_parser("mask", help="파일의 개인정보를 토큰으로 바꾼다")
    p.add_argument("files", nargs="+")
    p.add_argument("-o", "--out", help="결과를 둘 폴더 (기본: 원본과 같은 폴더)")
    p.set_defaults(func=cmd_mask)

    p = sub.add_parser("restore", help="토큰을 원래 값으로 되돌린다")
    p.add_argument("files", nargs="+")
    p.add_argument("-o", "--out")
    p.add_argument("--hwpx", action="store_true", help="복원한 Markdown을 한글(HWPX) 문서로도 만든다")
    p.add_argument("--allow-legacy", action="store_true", help="이 PC에서 만든 v1.1 문서에만 구형 토큰 복원 허용")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("text", help="표준 입력의 본문을 바꿔 표준 출력으로 낸다")
    p.add_argument("--restore", action="store_true")
    p.add_argument("--allow-legacy", action="store_true", help="이 PC에서 만든 v1.1 토큰만 수동 복원")
    p.set_defaults(func=cmd_text)

    p = sub.add_parser("clip", help="클립보드 글을 가명으로 바꾼다 (--restore 로 실명 복원)")
    p.add_argument("--restore", action="store_true")
    p.add_argument("--allow-legacy", action="store_true", help="이 PC에서 만든 v1.1 토큰만 수동 복원")
    p.set_defaults(func=cmd_clip)

    p = sub.add_parser("config", help="명부와 설정을 보거나 바꾼다")
    p.add_argument("--add-roster", action="append", metavar="파일")
    p.add_argument("--remove-roster", action="append", metavar="파일")
    p.add_argument("--strict-name", action="append", metavar="이름")
    p.add_argument("--strict-protection", choices=["on", "off"], help="엄격 보호 켜기·끄기")
    p.add_argument("--terms-file", metavar="파일", help="기밀어 목록 교체 (UTF-8, 한 줄에 하나)")
    p.set_defaults(func=cmd_config)

    p = sub.add_parser("hook", help="Claude Code·Codex·Antigravity 훅으로 실행된다 (표준 입력 JSON)")
    p.add_argument("--print-settings", action="store_true", help="에이전트 설정에 넣을 hooks 내용을 출력")
    p.add_argument("--agent", choices=["claude", "codex", "agy"], help="훅을 부르는 에이전트 (기본 claude). codex=OpenAI Codex, agy=Antigravity CLI")
    p.add_argument("--install", action="store_true", help="codex·agy: 이 사용자 설정에 pii-guard 훅을 넣는다")
    p.add_argument("--uninstall", action="store_true", help="codex·agy: 이 사용자 설정에서 pii-guard 훅을 뺀다")
    p.set_defaults(func=cmd_hook)

    p = sub.add_parser("log", help="처리 기록(언제·어디서·무엇을 가명 처리하거나 막았는지)을 본다")
    p.add_argument("--month", metavar="YYYY-MM", help="이 달만 (기본: 전부)")
    p.add_argument("--last", type=int, default=30, help="마지막 몇 건을 볼지 (기본 30)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--summary", action="store_true", help="사용처·결과별 건수만")
    mode.add_argument("--csv", metavar="파일", help="상세 기록을 CSV로 내보내기")
    mode.add_argument("--verify", action="store_true", help="기록 변경 및 누락 점검 (기본 전체 달)")
    mode.add_argument("--monthly-report", metavar="파일.csv", help="검증된 월별 집계만 저장 (기본 이번 달)")
    p.set_defaults(func=cmd_log)

    p = sub.add_parser("점검", aliases=["doctor"], help="설치가 제대로 동작하는지 한 번에 점검한다")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("setup", help="이 PC에 설치한다(관리자 권한, 설치.cmd가 실행)")
    p.add_argument("--uninstall", action="store_true", help="제거한다")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("native-install", help="브라우저 확장 프로그램과의 연결을 이 PC에 등록한다")
    p.add_argument("--extension-id", action="append", metavar="ID", help="허용할 확장 프로그램 ID (기본: Chrome·Edge 스토어판과 동봉판, 지정 시 해당 ID만 허용)")
    p.add_argument("--uninstall", action="store_true", help="등록을 해제한다")
    p.set_defaults(func=cmd_native_install)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
