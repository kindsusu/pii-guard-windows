"""Redact the spreadsheet XML without loading or recreating workbook layout."""
from __future__ import annotations

from copy import deepcopy
from decimal import Decimal, InvalidOperation
from difflib import SequenceMatcher
import re

from lxml import etree
from openpyxl.formula.tokenizer import Tokenizer, TokenizerError
from openpyxl.utils.escape import escape, unescape
from openpyxl.utils.cell import coordinate_from_string, column_index_from_string

from pii_guard import files
from pii_guard.aliases import LayoutAliases, current_aliases
from pii_guard.hooks import Blocked
from pii_guard.tokens import SECRET_REDACTION
from pii_guard.office_copy import LayoutMask

_XLSX = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_STRICT = "http://purl.oclc.org/ooxml/spreadsheetml/main"
_XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"
_INVALID = "엑셀 시트의 내용이나 수식 참조를 확인하지 못했습니다."
_PRIVATE = "엑셀에 인증정보 또는 기밀 정보가 있습니다. 해당 내용을 제거해 주세요."
_MAX_CELLS = 200_000
_ENGLISH_FIELDS = {
    "name": "성명", "fullname": "성명", "customername": "고객명", "employeename": "직원명",
    "drivername": "운전자명", "firstname": "성명", "lastname": "성명", "surname": "성명",
    "phonenumber": "전화번호", "mobilephone": "전화번호", "emailaddress": "이메일",
    "address": "주소", "streetaddress": "주소", "licenseplate": "차량번호",
    "employeeid": "사번", "dateofbirth": "생년월일", "accountnumber": "계좌번호",
    "creditcardnumber": "카드번호", "password": "비밀번호",
}
_FORMULA_LITERAL = re.compile(r'"(?:[^"]|"")*"')
_FORMULA_REFERENCE = re.compile(r"""(?:"(?:[^"]|"")*"|'(?:[^']|'')*'!?|(?<![\w.'\]])[\w.]+!)""")
_HEADER_CODE = re.compile(r'(&"(?:[^"]|"")*"|&\[\w+\]|&\d{1,3}|&[A-Z]|&&)')
_CELL = re.compile(r"^[A-Z]{1,3}[1-9][0-9]{0,6}$")
_ISSUE = "개인정보가 포함된 엑셀 수식 또는 표 이름을 확인해 주세요."
_STRUCTURE = "가명 사본의 엑셀 시트, 셀 또는 수식 구조가 원본과 일치하지 않습니다."


def _parse(raw):
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    doc = etree.fromstring(raw, parser)
    if doc.getroottree().docinfo.doctype:
        raise Blocked(_INVALID)
    return doc


def _ns(root):
    ns = etree.QName(root).namespace
    if ns not in {_XLSX, _STRICT}:
        raise Blocked(_INVALID)
    return f"{{{ns}}}"


def _serialize(node):
    return etree.tostring(node, encoding="UTF-8", xml_declaration=True)


def _plain(rich, q):
    return "".join(unescape(el.text or "") for el in rich.findall(q+"t") +
                   [el for run in rich.findall(q+"r") for el in run.findall(q+"t")])


def _write_string(rich, q, original, updated):
    if updated == original:
        return
    texts = rich.findall(q+"t") + [el for run in rich.findall(q+"r") for el in run.findall(q+"t")]
    if not texts:
        texts = [etree.SubElement(rich, q+"t")]
    if len(texts) > 1 and len(original) == len(updated):
        start = 0
        for el in texts:
            end = start + len(unescape(el.text or ""))
            el.text = escape(updated[start:end])
            el.set(_XML_SPACE, "preserve")
            start = end
    elif len(texts) == 1:
        texts[0].text = escape(updated)
        texts[0].set(_XML_SPACE, "preserve")
    else:
        indexes = [i for i, t in enumerate(texts) for _ in unescape(t.text or "")]
        runs = [""] * len(texts)
        for action, left, right, new_left, new_right in SequenceMatcher(a=original, b=updated, autojunk=False).get_opcodes():
            if action == "equal":
                for old, new in zip(range(left, right), range(new_left, new_right)):
                    runs[indexes[old]] += updated[new]
            elif new_left < new_right:
                target = indexes[min(left, len(indexes)-1)] if indexes else 0
                runs[target] += updated[new_left:new_right]
        for el, value in zip(texts, runs):
            el.text = escape(value)
            el.set(_XML_SPACE, "preserve")
    for name in ("rPh", "phoneticPr"):
        for node in rich.findall(q+name):
            rich.remove(node)


def _value(cell, q, strings):
    typ = cell.get("t", "n")
    val = cell.findtext(q+"v")
    if typ == "s":
        return strings[int(val)][0]
    if typ == "inlineStr":
        rich = cell.find(q+"is")
        return _plain(rich, q) if rich is not None else None
    if val is None:
        return None
    # Excel writers can emit an empty <v/> to indicate an unevaluated formula.
    if val == "" and cell.find(q+"f") is not None:
        return None
    if typ == "b":
        return val == "1"
    if typ == "n":
        dec = Decimal(val)
        if not dec.is_finite() or not -325 <= dec.adjusted() <= 325:
            raise Blocked(_INVALID)
        return int(dec) if dec == dec.to_integral_value() else float(dec)
    if typ not in {"e", "str", "d"}:
        raise Blocked(_INVALID)
    return unescape(val)


def _header(value):
    if isinstance(value, str):
        compact = re.sub(r"[^a-z]", "", value.casefold())
        if compact in _ENGLISH_FIELDS and not re.search(r"[가-힣0-9]", value):
            return _ENGLISH_FIELDS[compact]
    return value


def _shared(cell, q, strings):
    value = cell.findtext(q+"v")
    if not re.fullmatch(r"[0-9]+", value or ""):
        raise Blocked(_INVALID)
    return strings[int(value)][1]


def _set_value(cell, q, strings, raw, value):
    rich = cell.find(q+"is")
    if cell.get("t") == "s":
        rich = deepcopy(_shared(cell, q, strings))
        rich.tag = q+"is"
        cell.insert(0, rich)
    if rich is None:
        rich = etree.Element(q+"is")
        cell.insert(0, rich)
    for node in cell.findall(q+"v"):
        cell.remove(node)
    for node in list(rich):
        if node.tag in {q+"rPh", q+"phoneticPr"}:
            rich.remove(node)
    cell.set("t", "inlineStr")
    _write_string(rich, q, "" if raw is None or not isinstance(raw, str) else raw, value)


def _value_rows(root, q, strings):
    result = []
    seen = set()
    columns = set()
    for row in root.findall(q+"sheetData/"+q+"row"):
        record = {}
        for cell in row.findall(q+"c"):
            coordinate = cell.get("r") or ""
            if coordinate in seen or not _CELL.fullmatch(coordinate):
                raise Blocked(_INVALID)
            seen.add(coordinate)
            column, number = coordinate_from_string(coordinate)
            c = column_index_from_string(column)
            if not 1 <= c <= 16384 or not 1 <= number <= 1048576:
                raise Blocked(_INVALID)
            record[c] = (cell, _value(cell, q, strings))
            columns.update((c, c+1))  # Preserve a real gap when looking at adjacent field labels.
        if record:
            result.append(record)
    if len(result)*len(columns) > _MAX_CELLS:
        raise Blocked("검사할 엑셀 셀이 너무 많습니다. 필요한 시트를 나눠 주세요.")
    return result, sorted(columns)


def _check(guard, text):
    found = guard.find(text) if text else {}
    if guard.config.get("strict_protection") and (found.get("인증정보") or found.get("기밀")):
        raise Blocked(_PRIVATE)
    return found


def _rename_formula(value, names):
    if not value or not names:
        return value

    def replace(match):
        token = match.group()
        if token.startswith('"') or not token.endswith("!") or (
                match.start() and value[match.start()-1] in ":]"):
            return token
        name = token[:-1]
        if name.startswith("'"):
            name = name[1:-1].replace("''", "'")
        renamed = names.get(name.casefold())
        return "'" + renamed.replace("'", "''") + "'!" if renamed else token

    return _FORMULA_REFERENCE.sub(replace, value)


def _check_formula(guard, value, renamed, known):
    if not value:
        return value
    # Evaluate neither formula functions nor data connections. Formula inputs can include literal PII.
    # Do not interpret names inside quoted string literals as worksheet references.
    code = _rename_formula(value, renamed)
    if "[" in code and re.search(r"\[[^\]]+\][^!]*!", code):
        raise Blocked(_ISSUE)
    try:
        items = Tokenizer(code if code.startswith("=") else "="+code).items
    except TokenizerError:
        # Preserve newer Excel grammar after checking the plain text and quoted values exactly.
        items = None
    if items is None:
        literals = [(m.group()[1:-1].replace('""', '"'), True) for m in _FORMULA_LITERAL.finditer(code)]
        if _check(guard, code):
            raise Blocked(_ISSUE)
    else:
        literals = [(t.value[1:-1].replace('""', '"'), True) if t.subtype == "TEXT" else (t.value, False)
                    for t in items if t.type == "OPERAND"]
    for val, string in literals:
        if _check(guard, val) or any(p in val for p in known if len(p) >= 3 and (string or len(p) >= 6)):
            raise Blocked(_ISSUE)
    strings = [val for val, string in literals if string]
    if len(strings) > 1 and (_check(guard, "".join(strings)) or _check(guard, " ".join(strings))):
        raise Blocked(_ISSUE)
    if any(old in code.casefold() for old in renamed):
        # INDIRECT strings, 3D references and other nonlocal names cannot safely be rewritten.
        raise Blocked(_ISSUE)
    return code


def _record_formula_nodes(node):
    return [el for el in node.iter() if isinstance(el.tag, str) and etree.QName(el).localname in {
        "f", "formula", "formula1", "formula2", "calculatedColumnFormula", "totalsRowFormula", "definedName",
    }]


def _structure(root, q, renames):
    """Snapshot formula positions and bodies, including shared/array formula metadata."""
    tree = root.getroottree()
    sheets = []
    for node in root.findall(q+"sheets/"+q+"sheet"):
        attrs = dict(node.attrib)
        attrs["name"] = renames.get(attrs["name"].casefold(), attrs["name"])
        sheets.append(attrs)
    rows = [
        (row.get("r"), tuple(cell.get("r") for cell in row.findall(q+"c")))
        for row in root.findall(q+"sheetData/"+q+"row")
    ]
    formulas = []
    for node in _record_formula_nodes(root):
        if len(node):
            raise Blocked(_STRUCTURE)
        parent = node.getparent()
        if parent is not None and parent.tag == q+"c":
            position = (parent.get("r"), node.tag)
        else:
            position = tree.getelementpath(node)
        formulas.append((position, dict(node.attrib), _rename_formula(node.text, renames)))
    calculation = root.find(q+"calcPr")
    return root.tag, sheets, rows, formulas, dict(calculation.attrib) if calculation is not None else None


def _label(guard, masker, text):
    _check(guard, text)
    out = masker.text(text, "")
    if _check(guard, out):
        raise Blocked(_ISSUE)
    return out


def _redact_sheet(root, q, strings, masker, guard, known, changed_cells):
    records, columns = _value_rows(root, q, strings)
    if not records:
        return set()
    data = [[row.get(col, (None, None))[1] for col in columns] for row in records]
    # Apply the app's column and row rules to normalized headings while retaining the original labels.
    labeled = [[_header(value) for value in row] for row in data]
    after = masker.rows(labeled)
    changed_headers = set()
    for record, original, result, aliases in zip(records, data, after, labeled):
        for col, raw, value, alias in zip(columns, original, result, aliases):
            if col not in record:
                continue
            cell, _ = record[col]
            field = files.header_entity(alias)
            if raw != alias and value == alias:
                value = raw
            if raw is not None and _check(guard, str(raw)) and value == raw:
                # Numbers and textual values already passed the row rules. Run the full scan here
                # for values the faster table pass skipped.
                value = _label(guard, masker, str(raw))
            if guard.config.get("strict_protection") and value == SECRET_REDACTION:
                raise Blocked(_PRIVATE)
            # The formula result cache is untrusted even for formulas that survive.
            formula = cell.find(q+"f")
            if formula is not None:
                if raw is not None and value != raw:
                    known.setdefault(str(raw), str(value))
                    if field:
                        changed_headers.add(str(raw))
                for extra in cell.findall(q+"v")+cell.findall(q+"is"):
                    cell.remove(extra)
                if cell.get("t") not in {None, "n"}:
                    cell.attrib.pop("t")
                continue
            if raw != value:
                if raw is not None:
                    if field:
                        changed_headers.add(str(raw))
                    known.setdefault(str(raw), str(value))
                    changed_cells[cell] = str(raw)
                if _check(guard, str(value)):
                    raise Blocked(_ISSUE)
            if raw != value or cell.get("t") == "s":
                _set_value(cell, q, strings, raw, str(value) if value is not None else "")
            elif (rich := cell.find(q+"is")) is not None:
                for extra in rich.findall(q+"rPh")+rich.findall(q+"phoneticPr"):
                    rich.remove(extra)
    return changed_headers



def _known_value(text, masker, guard, known, occurrences, original=None):
    if not text:
        return text
    candidate = text.strip()
    replacement = known.get(candidate)
    if replacement is not None and len(candidate) >= 2 and (original is None or original.strip() == candidate):
        return text.replace(candidate, replacement, 1)
    # Restrict inline substitution to name/number boundaries. Short contextual names
    # are compared exactly so that a fragment of an ordinary word is never changed.
    if occurrences:
        def replace(match):
            value = match.group()
            if original is not None and len(original) == len(text) and original[match.start():match.end()] != value:
                # This match is an alias produced by the first pass, not another occurrence.
                return value
            return known[value]

        text = occurrences.sub(replace, text)
    return _label(guard, masker, text)


def _other_worksheet_values(root, q, masker, guard, known, occurrences, changed_cells):
    """Use the discovered values for repeated labels and secondary worksheet displays."""
    preview = []
    last_row, displayed = None, 0
    for el in root.iter():
        tag = el.tag
        if tag == q+"c" and el.find(q+"f") is None:
            val = _value(el, q, ())
            if val is not None:
                updated = _known_value(str(val), masker, guard, known, occurrences, changed_cells.get(el))
                if updated != str(val):
                    _set_value(el, q, (), val, updated)
                if displayed < 500:
                    current = el.getparent()
                    if current is last_row and preview:
                        preview[-1] += " | " + updated
                    else:
                        preview.append(updated)
                    last_row = current
                    displayed += 1
        elif tag in {q+"oddHeader", q+"evenHeader", q+"firstHeader",
                     q+"oddFooter", q+"evenFooter", q+"firstFooter"}:
            fields = _HEADER_CODE.split(el.text or "")
            el.text = "".join(field if i % 2 else _known_value(field, masker, guard, known, occurrences)
                              for i, field in enumerate(fields))
        elif tag in {q+"hyperlink", q+"dataValidation", q+"filter", q+"customFilter"}:
            for key in ("display", "tooltip", "prompt", "promptTitle", "error", "errorTitle", "val"):
                if key in el.attrib:
                    el.set(key, _known_value(el.get(key), masker, guard, known, occurrences))
    return preview


def mask_workbook(parts, guard, counts, *, aliases: LayoutAliases | None = None):
    """Update worksheet OOXML parts and return a preview containing only the redacted values."""
    try:
        return _mask_workbook(parts, guard, counts, current_aliases() if aliases is None else aliases)
    except Blocked:
        raise
    except (etree.XMLSyntaxError, ValueError, TypeError, IndexError, KeyError, OverflowError, InvalidOperation):
        raise Blocked(_INVALID) from None


def _mask_workbook(parts, guard, counts, aliases):
    report = files.FileReport("XLSX")
    masker = files._Masker(guard.analyzer, LayoutMask(aliases), report)
    workbook = _parse(parts["xl/workbook.xml"])
    q = _ns(workbook)
    sheets = workbook.findall(q+"sheets/"+q+"sheet")
    distinct = {sheet.attrib["name"].casefold() for sheet in sheets}
    renamed = {}
    for i, sheet in enumerate(sheets, 1):
        name = sheet.attrib["name"]
        if _label(guard, masker, name) != name:
            candidate = f"가명시트{i}"
            while candidate.casefold() in distinct:
                candidate += "_"
            distinct.add(candidate.casefold())
            renamed[name.casefold()] = candidate
    expected = {"xl/workbook.xml": _structure(workbook, q, renamed)}
    for sheet in sheets:
        name = sheet.attrib["name"]
        if name.casefold() in renamed:
            sheet.set("name", renamed[name.casefold()])
    roots = {"xl/workbook.xml": workbook}
    if "xl/calcChain.xml" in parts:
        path = "xl/calcChain.xml"
        chain = _parse(parts[path])
        if chain.tag != q+"calcChain":
            raise Blocked(_INVALID)
        for entry in chain:
            if (entry.tag != q+"c" or len(entry) or (entry.text or "").strip() or
                    not _CELL.fullmatch(entry.get("r", "")) or
                    any(key not in {"r", "i", "s", "l", "t", "a"} or
                        (key != "r" and not value.isascii()) or
                        (key == "i" and not value.isdigit()) or
                        (key not in {"r", "i"} and value not in {"0", "1", "true", "false"})
                        for key, value in entry.attrib.items())):
                raise Blocked(_INVALID)
        roots[path] = chain
    strings = []
    if "xl/sharedStrings.xml" in parts:
        p = "xl/sharedStrings.xml"
        sst = _parse(parts[p])
        sq = _ns(sst)
        if sq != q:
            raise Blocked(_INVALID)
        for val in sst.findall(q+"si"):
            strings.append((_plain(val, q), val))
            sst.remove(val)
        for attr in ("count", "uniqueCount"):
            sst.attrib.pop(attr, None)
        roots[p] = sst
    known = {}
    changed_cells = {}
    header_changes = set()
    for path, raw in parts.items():
        if re.fullmatch(r"xl/worksheets/[^/]+\.xml", path):
            root = _parse(raw)
            if _ns(root) != q or root.tag != q+"worksheet":
                raise Blocked(_INVALID)
            expected[path] = _structure(root, q, renamed)
            changes = _redact_sheet(root, q, strings, masker, guard, known, changed_cells)
            header_changes.update(changes)
            roots[path] = root
    if not any(path.startswith("xl/worksheets/") for path in roots):
        raise Blocked(_INVALID)
    for path, raw in parts.items():
        if re.fullmatch(r"xl/tables/[^/]+\.xml", path):
            root = _parse(raw)
            tq = _ns(root)
            fields = [(root, "name"), (root, "displayName")]
            for col in root.findall(tq+"tableColumns/"+tq+"tableColumn"):
                fields += [(col, "name"), (col, "totalsRowLabel")]
            for elem, key in fields:
                old = elem.get(key)
                if old and (_label(guard, masker, old) != old or (key == "name" and (old in known or old in header_changes))):
                    raise Blocked(_ISSUE)
            expected[path] = _structure(root, q, renamed)
            roots[path] = root
        elif re.fullmatch(r"xl/charts/[^/]+\.xml", path):
            chart = _parse(raw)
            expected[path] = _structure(chart, q, renamed)
            roots[path] = chart
    if len(known) > 10_000 or sum(map(len, known)) > 512_000:
        raise Blocked("가릴 항목이 너무 많은 엑셀입니다. 필요한 시트를 나눠 주세요.")
    long_values = sorted((k for k in known if len(k) >= 4), key=len, reverse=True)
    occurrences = re.compile(r"(?<!\w)(?:"+"|".join(map(re.escape, long_values))+r")(?!\w)") if long_values else None
    preview, checked_parts = [], {}
    for path, root in roots.items():
        if path.startswith("xl/worksheets/"):
            preview.extend(_other_worksheet_values(root, q, masker, guard, known, occurrences, changed_cells))
        for f in _record_formula_nodes(root):
            f.text = _check_formula(guard, f.text, renamed, known)
            if etree.QName(f).localname == "definedName" and _label(guard, masker, f.get("name", "")) != f.get("name"):
                raise Blocked(_ISSUE)
        data = _serialize(root)
        if path in expected and _structure(_parse(data), q, {}) != expected[path]:
            raise Blocked(_STRUCTURE)
        checked_parts[path] = data
    if guard.config.get("strict_protection") and (
            report.stats.replaced.get("인증정보") or report.stats.replaced.get("기밀")):
        raise Blocked(_PRIVATE)
    counts.update(report.stats.replaced)
    parts.update(checked_parts)
    # Each value has already been rechecked; unrelated cells must not turn into
    # a new name/value pair when constructing the host preview.
    return "\n\n".join(preview)[:100_000]
