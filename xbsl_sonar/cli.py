"""Командная строка xbsl-sonar.

    xbsl-sonar check IT [--help-dir docs/vendor] [--perimeter периметр.txt] [--sanitizers имя_функции]
                    [--agreed согласовано.txt] [--min-period 60] [--max-accesses 3]
                    [--pd-entities Сущность,…] [--pd-journal Модуль.Метод,…]
                    [--incident-sinks Модуль.Метод,…]
                    [--bsl-report отчёт.json]
                    [--json находки.json]
    xbsl-sonar data [--help-dir docs/vendor] --out каталог
    xbsl-sonar rules-file --out universal.json

`check` возвращает 1, если есть находка без пометки исключения, 2 — при ошибке запуска.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from xbsl_sonar import __version__, data, report
from xbsl_sonar.rules import (_ACCESS_CALL, _USER_PROPERTY, _without_literals,
                               ENUMS_ENV, INTERFACE_RIGHTS_ENV, INTERFACE_GUARDS_ENV, INTERFACE_ROOTS_ENV, interface_right_condition, ADMIN_ENV, DATA_ENV, IDENTITY_ENV, UPLOAD_ENV, INCIDENT_SINKS_ENV, MAX_ACCESSES_ENV,
                               UNBOUNDED_ENV, QUERIED_ENV,
                               MIN_PERIOD_ENV, PD_ENTITIES_ENV, PD_JOURNAL_ENV, PD_JOURNALED_ENV,
                               RULE_IDS, RULES, SANITIZERS_ENV, SERVER_ENV, UNGUARDED_ENV)

_METHOD = re.compile(r"^\s*(?:статический\s+|static\s+)?(?:метод|method)\s+(\w+)", re.IGNORECASE)
# Одноимённый параметр может прийти от клиента. Доверяем только свойству модуля платформы.
_CURRENT_USER = _USER_PROPERTY
_QUERY = re.compile(r"(?<![\w.])(?:Запрос|Query)\s*\{")


_CALL = re.compile(r"(?<![\w.])(?:(\w+)\s*\.\s*)?(\w+)\s*\(")
_ANNOTATION = re.compile(r"@(\w+)")
# `@ДоступноСКлиента(КешироватьРезультат = Истина)`: сервер — только первый вызов за сеанс с теми же
# параметрами, дальше клиент берёт ответ из кеша (справка, Std/Annotations/Environments/AvailableFromClient)
_CACHED = re.compile(r"@ДоступноСКлиента\s*\([^)]*\bКешироватьРезультат\s*=\s*Истина\b")
_ON_SERVER = {"НаСервере", "OnServer"}
_ON_CLIENT = {"НаКлиенте", "OnClient"}
_FROM_CLIENT = {"ДоступноСКлиента", "AvailableFromClient"}
_PRIVILEGED = re.compile(r"(?<![\w.])(?:КонтекстДоступа|AccessContext)\s*\.\s*(?:Привилегированный|Privileged)\s*\(")
_WRITE = re.compile(r"\.(?:Записать|Удалить|УстановитьПометкуУдаления|Write|Delete|SetDeletionMark)\s*\(")
_RIGHT_CHECK = _ACCESS_CALL


def identity_methods(paths: list[str]) -> set[str]:
    """Методы, которые сверяют с текущим пользователем (для ПР-01), — `Модуль.Метод`.

    Такой метод читает `ТекущийПользователь` или вызывает другой такой метод — набор
    замыкается по вызовам без привязки к именам прикладных методов.
    Определения одного метода из разных файлов считаются неоднозначными.
    Модуль — имя элемента (файл `Модуль.xbsl`, `Модуль.Объект.xbsl`); вызов без модуля
    относится к своему. Разбор по строкам: тело метода — от заголовка до следующего.
    """
    bodies, _ = _bodies(paths, unique_methods=True)
    found = {key for key, lines in bodies.items() if _CURRENT_USER.search(_without_literals("\n".join(lines)))}
    return _closure(found, bodies)


def _bodies(paths: list[str], *, unique_methods: bool = False) -> tuple[dict[str, list[str]], dict[str, set[str]]]:
    """Тела методов по строкам и их аннотации: `Модуль.Метод` → строки тела, аннотации.

    Модуль — имя элемента (файл `Модуль.xbsl`, `Модуль.Объект.xbsl`); аннотации — строки
    `@…` перед заголовком. Тело — от заголовка до следующего.
    """
    bodies: dict[str, list[str]] = {}
    annotations: dict[str, set[str]] = {}
    files: list[Path] = []
    definitions: dict[str, set[Path]] = {}
    for p in map(Path, paths):
        files.extend(sorted(p.rglob("*.xbsl")) if p.is_dir() else [p])
    for file in files:
        module = file.name.split(".")[0]
        current = None
        pending: set[str] = set()
        for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _METHOD.match(line)
            if m:
                current = f"{module}.{m.group(1)}"
                bodies.setdefault(current, [])
                if unique_methods:
                    definitions.setdefault(current, set()).add(file.resolve())
                annotations[current] = pending
                pending = set()
            elif line.lstrip().startswith("@"):
                pending |= set(_ANNOTATION.findall(line))
            elif current:
                bodies[current].append(line)
    for key, locations in definitions.items():
        if len(locations) > 1:
            del bodies[key]
            del annotations[key]
    return bodies, annotations


def _closure(found: set[str], bodies: dict[str, list[str]], skip: set[str] | None = None) -> set[str]:
    """Добавить к набору методы, которые вызывают метод из набора, — пока набор растёт.
    Вызов без модуля относится к своему. Методы из `skip` в набор не входят и его не передают."""
    skip = skip or set()
    calls: dict[str, set[str]] = {}
    for key, lines in bodies.items():
        own = key.split(".")[0]
        calls[key] = {f"{q or own}.{name}" for q, name in _CALL.findall("\n".join(lines))}
    while True:
        more = {key for key, called in calls.items()
                if key not in found and key not in skip and called & found}
        if not more:
            return found
        found |= more


def cached_methods(paths: list[str]) -> set[str]:
    """Методы с `@ДоступноСКлиента(КешироватьРезультат = Истина)` — `Модуль.Метод`.

    Их результат клиент держит в кеше сеанса: повторный вызов на сервер не ходит, поэтому для
    ПР-16 и ПР-17 они не обращение к серверу при каждом срабатывании.
    """
    found: set[str] = set()
    files: list[Path] = []
    for p in map(Path, paths):
        files.extend(sorted(p.rglob("*.xbsl")) if p.is_dir() else [p])
    for file in files:
        module = file.name.split(".")[0]
        cached = False
        for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _METHOD.match(line)
            if m:
                if cached:
                    found.add(f"{module}.{m.group(1)}")
                cached = False
            elif line.lstrip().startswith("@") and _CACHED.search(line):
                cached = True
    return found


def server_methods(paths: list[str]) -> set[str]:
    """Методы, вызов которых доходит до сервера (для ПР-16), — `Модуль.Метод`.

    Серверный — с `@НаСервере` и без `@НаКлиенте`; набор замыкается по вызовам: клиентский
    метод, зовущий серверный, тоже ходит на сервер. Методы с кешем результата на клиенте
    (`cached_methods`) не входят и вызов не передают.
    """
    bodies, annotations = _bodies(paths)
    cached = cached_methods(paths)
    found = {key for key, ann in annotations.items()
             if ann & _ON_SERVER and not ann & _ON_CLIENT and key not in cached}
    return _closure(found, bodies, cached)


def data_methods(paths: list[str]) -> set[str]:
    """Методы, вызов которых доходит до сервера или базы (для ПР-17), — `Модуль.Метод`.

    Серверные (как для ПР-16) и методы с литералом `Запрос{…}`; набор замыкается по вызовам.
    Методы с кешем результата на клиенте (`cached_methods`) не входят и вызов не передают.
    """
    bodies, annotations = _bodies(paths)
    cached = cached_methods(paths)
    found = {key for key, ann in annotations.items() if ann & _ON_SERVER and not ann & _ON_CLIENT}
    found |= {key for key, lines in bodies.items() if _QUERY.search("\n".join(lines))}
    return _closure(found - cached, bodies, cached)


def unguarded_methods(paths: list[str], action_rights: set[str] | None = None) -> set[str]:
    """Методы с доступом с клиента, которые работают в повышенных правах без сверки (для ПР-02),
    — `Модуль.Метод`.

    Запись в повышенных правах — метод, где есть и привилегированный контекст, и `Записать(`/
    `Удалить(`; набор замыкается по вызовам. Без повышения прав действуют права объекта, и их
    проверяет платформа; повышение без записи (пересчёт ключей, чтение) тоже не находка. Сверка — как
    в ПР-01: метод из набора `identity_methods` или проверка права (`ПроверитьПраво`/`ЕстьПраво`),
    сама или в вызываемых.
    """
    bodies, annotations = _bodies(paths)
    writers = _closure({k for k, lines in bodies.items()
                        if _PRIVILEGED.search(text := "\n".join(lines)) and _WRITE.search(text)}, bodies)
    checked = identity_methods(paths)
    checked |= {k for k, lines in bodies.items() if _RIGHT_CHECK.search("\n".join(lines))}
    if action_rights:
        right_check = re.compile(r"(?m)^\s*(\w+)\s*\.\s*(?:Проверить|Check)\s*\(\s*\)\s*$")
        for key, lines in bodies.items():
            text = "\n".join(lines)
            privilege = _PRIVILEGED.search(text)
            before = text[:privilege.start()] if privilege else text
            if any(match[1] in action_rights for match in right_check.finditer(before)):
                checked.add(key)
    checked = _closure(checked, bodies)
    return {k for k in writers - checked
            if annotations.get(k, set()) & _ON_SERVER and annotations[k] & _FROM_CLIENT}


_ADMIN = re.compile(r"\b(?:Администратор|Administrator)\b")


def admin_methods(paths: list[str]) -> set[str]:
    """Методы, которые сверяют администратора (для ПР-08), — `Модуль.Метод`.

    Такой метод читает признак `Администратор` вместе с `ТекущийПользователь` или вызывает
    другой такой метод — набор замыкается по вызовам: `ПроверитьПрава()`, зовущий
    `ЭтоАдминистратор()`, тоже сверка.
    """
    bodies, _ = _bodies(paths)
    found = {key for key, lines in bodies.items()
             if _ADMIN.search(text := "\n".join(lines)) and _CURRENT_USER.search(text)}
    return _closure(found, bodies)


_UPLOAD = re.compile(r"(?:ЗагрузкаФайлов|FilesUpload)\s*\.\s*(?:НачатьЗагрузку|StartUpload)\s*\("
                     r"|(?:СобытиеСДанными|EventWithData)\s*<\s*(?:ДвоичныйОбъект|BinaryObject)")


def upload_methods(paths: list[str]) -> set[str]:
    """Методы, до которых доходит загруженный файл (для ПР-08), — `Модуль.Метод`.

    Загрузка — `ЗагрузкаФайлов.НачатьЗагрузку(…)` в теле или обработчик `ПриЗагрузкеФайла`
    (параметр `СобытиеСДанными<ДвоичныйОбъект.Ссылка>`). Набор — методы, которые такой метод
    вызывает, и дальше по вызовам: так файл из обработчика доходит до серверного метода,
    а метод, который получает ссылку на уже сохранённый файл (версия, вложение), в набор
    не попадает.
    """
    bodies, _ = _bodies(paths)
    headers: dict[str, str] = {}
    files: list[Path] = []
    for p in map(Path, paths):
        files.extend(sorted(p.rglob("*.xbsl")) if p.is_dir() else [p])
    for file in files:
        module = file.name.split(".")[0]
        for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _METHOD.match(line)
            if m:
                headers[f"{module}.{m.group(1)}"] = line
    calls: dict[str, set[str]] = {}
    for key, lines in bodies.items():
        own = key.split(".")[0]
        calls[key] = {f"{q or own}.{name}" for q, name in _CALL.findall("\n".join(lines))}
    uploaders = {key for key, lines in bodies.items()
                 if _UPLOAD.search(headers.get(key, "") + "\n" + "\n".join(lines))}
    fed: set[str] = set()
    frontier = set().union(*(calls.get(k, set()) for k in uploaders)) if uploaders else set()
    while frontier - fed:
        new = frontier - fed
        fed |= new
        frontier = set().union(*(calls.get(k, set()) for k in new))
    return fed


# ПР-09: граница работы из значения извне без предела.
_LOOP_OVER = re.compile(r"^\s*(?:для|for)\s+\w+\s+(?:из|in)\s+(\w+)((?:\s*[!?]?\.\s*\w+)*)\s*$", re.IGNORECASE)
_LOOP_TO = re.compile(r"^\s*(?:для|for)\s+\w+\s*=.*?\s(?:по|to)\s+(\w+)((?:\s*[!?]?\.\s*\w+)*)\s*$", re.IGNORECASE)
_FOR_EACH = re.compile(r"(?<![\w.])(\w+)((?:\s*[!?]?\.\s*\w+)*)\s*[!?]?\.\s*(?:ДляКаждого|ForEach)\s*\(")
_TOP_N = re.compile(r"(?:ПЕРВЫЕ|TOP)\s+%\{?\s*(\w+)", re.IGNORECASE)
# Обращение к данным или наружу в одном витке
_STEP_ACCESS = re.compile(r"(?<![\w.])(?:Запрос|Query)\s*\{"
                          r"|\.\s*(?:ЗагрузитьОбъект|ЗагрузитьЗапись|LoadObject|LoadRecord|Записать|Write)\s*\("
                          r"|(?<![\w.])[^\W\d]\w*\s*\.\s*(?:Удалить|Delete)\s*\((?!\s*\d)"
                          r"|(?:КлиентHttp|HttpClient|ЭлектроннаяПочта|Email)\s*\.\s*\w*(?:Отправить|Send)\w*\s*\(")
_REQUEST_DATA = re.compile(r"\.\s*(?:Тело|Параметры|Заголовки|Body|Parameters|Headers)\b")
_HTTP_REQUEST = re.compile(r"(\w+)\s*:\s*(?:HttpСервисЗапрос|HttpServiceRequest)\s*[,)]")
_LOCAL = re.compile(r"^\s*(?:знч|пер|val|var)\s+(\w+)(?:\s*:[^=]*)?\s*=\s*(.+)$")
_CONDITION_LINE = re.compile(r"^\s*(?:если|иначе\s+если|пока|if|else\s+if|while)\b|\?", re.IGNORECASE)


def _methods(paths: list[str]) -> list[tuple[str, int, list[str], set[str], str, list[str]]]:
    """Методы по отдельности, перегрузки тоже: (`Модуль.Метод`, строка заголовка, имена
    параметров по порядку, аннотации, заголовок, строки тела до следующего заголовка)."""
    out: list[tuple[str, int, list[str], set[str], str, list[str]]] = []
    files: list[Path] = []
    for p in map(Path, paths):
        files.extend(sorted(p.rglob("*.xbsl")) if p.is_dir() else [p])
    for file in files:
        module = file.name.split(".")[0]
        lines = file.read_text(encoding="utf-8", errors="replace").splitlines()
        pending: set[str] = set()
        skip = -1
        for n, line in enumerate(lines):
            if n <= skip:
                continue
            m = _METHOD.match(line)
            if m:
                header, k = line, n
                while header.count("(") > header.count(")") and k + 1 < len(lines):
                    k += 1
                    header += " " + lines[k].strip()
                skip = k
                inner = header[header.find("(") + 1:]
                params, depth, cur = [], 0, ""
                for ch in inner:
                    if ch in "(<[":
                        depth += 1
                    elif ch in ")>]":
                        if depth == 0:
                            break
                        depth -= 1
                    elif ch == "," and depth == 0:
                        params.append(cur)
                        cur = ""
                        continue
                    cur += ch
                params.append(cur)
                names = [x.split(":")[0].strip() for x in params if ":" in x]
                out.append((f"{module}.{m.group(1)}", n + 1, names, pending, header, []))
                pending = set()
            elif line.lstrip().startswith("@"):
                pending |= set(_ANNOTATION.findall(line))
            elif out and out[-1][0].split(".")[0] == module:
                out[-1][5].append(line)
    return out


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _loop_body(lines: list[str], n: int) -> list[str]:
    """Строки тела цикла, открытого строкой n: глубже её отступа до закрывающей `;`."""
    base, body = _indent_of(lines[n]), []
    for line in lines[n + 1:]:
        if line.strip() and _indent_of(line) <= base:
            break
        body.append(line)
    return body


def _arguments(text: str) -> list[tuple[str, str, list[str]]]:
    """Вызовы в тексте: (модуль или "", метод, аргументы строками на верхнем уровне скобок)."""
    out = []
    for m in _CALL.finditer(text):
        depth, cur, args, k = 0, "", [], m.end()
        while k < len(text):
            ch = text[k]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    args.append(cur)
                    break
                depth -= 1
            elif ch == "," and depth == 0:
                args.append(cur)
                cur = ""
                k += 1
                continue
            cur += ch
            k += 1
        out.append((m.group(1) or "", m.group(2), [a.strip() for a in args if a.strip()]))
    return out


def _root(arg: str) -> str:
    """Имя, с которого начинается аргумент: `Черновик.Вложения` → `Черновик`; `Имя = Х` → `Х`."""
    value = arg.split("=", 1)[1].strip() if re.match(r"^\w+\s*=(?!=)", arg) else arg
    m = re.match(r"^(\w+)(?:\s*[!?]?\.\s*\w+)*\s*[!?]?$", value)
    return m.group(1) if m else ""


def _guarded(body: str, name: str) -> bool:
    """Предел: сравнение `Имя….Размер()` или самого `Имя` с чем-либо в условии, `Мин(…Имя…)`."""
    path = rf"(?<![\w.]){re.escape(name)}(?:\s*[!?]?\.\s*\w+)*"
    size = rf"{path}\s*[!?]?\.\s*(?:Размер|Количество|Size|Count)\s*\(\s*\)"
    for line in body.splitlines():
        if not _CONDITION_LINE.search(line):
            continue
        if re.search(rf"{size}\s*(?:<=?|>=?)|(?:<=?|>=?)\s*{size}", line):
            return True
        if re.search(rf"{path}\s*(?:<=?|>=?)(?!-)|(?<!-)(?:<=?|>=?)\s*{path}(?![\w.(])", line):
            return True
    return bool(re.search(rf"(?:Мин|Min)\s*\([^)]*{path}", body))


def unbounded_methods(paths: list[str]) -> dict[str, str]:
    """Методы — точки входа значения извне, у которых оно задаёт границу работы без предела
    (для ПР-09): `Модуль.Метод:строка` → что и где; перегрузки различаются строкой.

    Сток — цикл по параметру (`для … из Параметр…`, `Параметр….ДляКаждого(…)`) или до числа
    из параметра (`для … по Параметр`), в витке которого обращение к данным или наружу, либо
    `ПЕРВЫЕ %Параметр`; дальше набор замыкается по вызовам: метод, передающий свой параметр
    (или его поле) в параметр-сток, сам сток. Предел — сравнение размера или числа в условии,
    `Мин(…)` — в методе снимает сток. Точки входа — серверный метод с доступом с клиента
    с параметром-стоком и обработчик HTTP-сервиса, который передаёт в сток данные запроса
    (параметры, заголовки, тело, в том числе разобранное) или сам их перебирает.
    """
    bodies, _ = _bodies(paths)
    methods = _methods(paths)
    by_name: dict[str, list[int]] = {}
    for idx, (key, *_rest) in enumerate(methods):
        by_name.setdefault(key, []).append(idx)
    accessing = {k for k, lines in bodies.items() if _STEP_ACCESS.search("\n".join(lines))}
    accessing = _closure(accessing, bodies)

    def step_access(lines: list[str], own: str) -> bool:
        text = "\n".join(lines)
        return bool(_STEP_ACCESS.search(text)) or any(
            f"{q or own}.{n}" in accessing for q, n in _CALL.findall(text))

    def direct(lines: list[str], own: str, names: set[str]) -> dict[str, str]:
        found: dict[str, str] = {}
        for n, line in enumerate(lines):
            for rx in (_LOOP_OVER, _LOOP_TO):
                m = rx.match(line)
                if m and m.group(1) in names and step_access(_loop_body(lines, n), own):
                    found.setdefault(m.group(1), f"цикл по '{m.group(1)}{re.sub(chr(32), '', m.group(2))}'")
            for m in _FOR_EACH.finditer(line):
                if m.group(1) in names and step_access([line[m.end():]], own):
                    found.setdefault(m.group(1), f"цикл по '{m.group(1)}{re.sub(chr(32), '', m.group(2))}'")
            for m in _TOP_N.finditer(line):
                if m.group(1) in names:
                    found.setdefault(m.group(1), f"'ПЕРВЫЕ %{m.group(1)}'")
        return found

    sinks: dict[int, dict[str, str]] = {}
    for idx, (key, _line, names, _ann, _header, lines) in enumerate(methods):
        found = direct(lines, key.split(".")[0], set(names))
        text = "\n".join(lines)
        found = {p: w for p, w in found.items() if not _guarded(text, p)}
        if found:
            sinks[idx] = {p: f"{w} в {key}" for p, w in found.items()}

    def passed(lines: list[str], own: str, tainted: set[str], request: str | None) -> dict[str, str]:
        found: dict[str, str] = {}
        text = "\n".join(lines)
        for q, n, args in _arguments(text):
            for callee in by_name.get(f"{q or own}.{n}", []):
                if callee not in sinks:
                    continue
                params = methods[callee][2]
                for i, arg in enumerate(args):
                    named = re.match(r"^(\w+)\s*=(?!=)", arg)
                    param = named.group(1) if named else (params[i] if i < len(params) else "")
                    if param not in sinks[callee]:
                        continue
                    root = _root(arg)
                    if root in tainted:
                        found.setdefault(root, sinks[callee][param])
                    elif request and request in arg and _REQUEST_DATA.search(arg):
                        found.setdefault(request, sinks[callee][param])
        return found

    changed = True
    while changed:
        changed = False
        for idx, (key, _line, names, _ann, _header, lines) in enumerate(methods):
            text = "\n".join(lines)
            for p, w in passed(lines, key.split(".")[0], set(names), None).items():
                if p not in sinks.get(idx, {}) and not _guarded(text, p):
                    sinks.setdefault(idx, {})[p] = w
                    changed = True

    admins = admin_methods(paths)
    entries: dict[str, str] = {}
    for idx, (key, line, names, ann, header, lines) in enumerate(methods):
        own = key.split(".")[0]
        text = "\n".join(lines)
        if any(f"{q or own}.{n}" in admins for q, n in _CALL.findall(text)):
            continue
        if ann & _ON_SERVER and ann & _FROM_CLIENT and idx in sinks:
            p, w = next(iter(sorted(sinks[idx].items())))
            entries[f"{key}:{line}"] = f"параметр '{p}' с клиента: {w}"
            continue
        http = _HTTP_REQUEST.search(header)
        if not http:
            continue
        request = http.group(1)
        tainted = {m.group(1) for line in lines if (m := _LOCAL.match(line))
                   and request in m.group(2) and _REQUEST_DATA.search(m.group(2))}
        found = direct(lines, own, tainted)
        found = {p: f"{w} в {key}" for p, w in found.items() if not _guarded(text, p)}
        found.update({p: w for p, w in passed(lines, own, tainted, request).items()
                      if not _guarded(text, p)})
        if found:
            p, w = next(iter(sorted(found.items())))
            entries[f"{key}:{line}"] = f"данные запроса ('{p}'): {w}"
    return entries


def journaled_methods(paths: list[str], journal: list[str]) -> set[str]:
    """Методы, которые пишут журнал доступа ПДн (для ПР-07): сами зовут метод журнала
    или зовут такой метод — набор замыкается по вызовам, как у `identity_methods`."""
    bodies, _ = _bodies(paths)
    keys = set(journal)
    found = {key for key, lines in bodies.items()
             if {f"{q or key.split('.')[0]}.{n}" for q, n in _CALL.findall("\n".join(lines))} & keys}
    return _closure(found | keys, bodies)


_YAML_NAME = re.compile(r"^(?:Имя|Name):\s*(\w+)\s*$", re.MULTILINE)
_YAML_DIMENSIONS = re.compile(r"^(?:Измерения|Dimensions):\s*$", re.MULTILINE)


def pd_entities(paths: list[str], names: list[str]) -> str:
    """Сущности ПДн с измерениями для ПР-07: `Сущность:Изм1|Изм2,…`. Измерения — ключ записи,
    сами по себе не ПДн; их берёт из YAML элемента (`Измерения:` → `Имя:` каждого)."""
    dims: dict[str, list[str]] = {n: [] for n in names}
    files: list[Path] = []
    for p in map(Path, paths):
        files.extend(sorted(p.rglob("*.yaml")) if p.is_dir() else [])
    for file in files:
        if file.stem not in dims:
            continue
        text = file.read_text(encoding="utf-8-sig", errors="replace")
        name = _YAML_NAME.search(text)
        block = _YAML_DIMENSIONS.search(text)
        if not name or name.group(1) != file.stem or not block:
            continue
        for line in text[block.end():].splitlines():
            if line and not line[0].isspace():
                break
            m = re.match(r"^\s+(?:-\s+)?(?:Имя|Name):\s*(\w+)", line)
            if m:
                dims[file.stem].append(m.group(1))
    return ",".join(f"{n}:{'|'.join(d)}" for n, d in dims.items())


_LIST_FIELD = re.compile(r"^\s*(?:-\s+)?(?:Поле|Выражение|Отбор|Таблица):\s*(.+?)\s*$")


def _query_bodies(text: str) -> list[str]:
    """Тексты литералов `Запрос{ … }` модуля — до парной закрывающей скобки."""
    out = []
    for m in _QUERY.finditer(text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        out.append(text[m.end():i - 1])
    return out


_QUERY_TABLE = re.compile(
    r"\b(?:ИЗ|FROM|СОЕДИНЕНИЕ|JOIN)\s+(\w+)(?:\s+(?:КАК|AS)\s+(\w+))?", re.I)
_QUALIFIED_FIELD = re.compile(r"(?<![\w.%&])([\w]+)\s*\.\s*(\w+)")
_LIST_TABLE = re.compile(r"^\s*(?:-\s+)?(?:Таблица|Table):\s*(\w+)\s*$", re.M)


def _query_fields(text: str, tables: set[str] | None = None) -> set[str]:
    """Учитывать поле в своей таблице, в том числе при обращении через псевдоним."""
    code = _without_literals(text)
    aliases = {t: t for t in tables or ()}
    for table, alias in _QUERY_TABLE.findall(code):
        aliases[table] = table
        if alias:
            aliases[alias] = table
    fields = {f"{aliases.get(q, q)}.{field}" for q, field in _QUALIFIED_FIELD.findall(code)}
    bare = _QUALIFIED_FIELD.sub(" ", _QUERY_TABLE.sub(" ", code))
    # Для неквалифицированных полей нельзя выбрать одну таблицу соединения.
    sources = set(aliases.values())
    for field in re.findall(r"(?<![\w.%&])[^\W\d]\w*", bare):
        fields.update(f"{table}.{field}" for table in sources)
    return fields


def queried_words(paths: list[str]) -> set[str]:
    """Пары таблица.поле из запросов и выражений списков для ПР-20."""
    fields: set[str] = set()
    for p in map(Path, paths):
        files = sorted(p.rglob("*")) if p.is_dir() else [p]
        for f in files:
            if f.suffix == ".xbql":
                fields.update(_query_fields(f.read_text(encoding="utf-8-sig")))
            elif f.suffix == ".xbsl":
                for body in _query_bodies(f.read_text(encoding="utf-8-sig")):
                    fields.update(_query_fields(body))
            elif f.suffix == ".yaml":
                text = f.read_text(encoding="utf-8-sig")
                tables = set(_LIST_TABLE.findall(text))
                for line in text.splitlines():
                    if m := _LIST_FIELD.match(line):
                        fields.update(_query_fields(m[1], tables))
    return fields


def _enum_names(paths: list[str]) -> set[str]:
    names = set()
    for path in map(Path, paths):
        for f in path.rglob("*.yaml") if path.is_dir() else [path]:
            if f.suffix == ".yaml":
                text = f.read_text(encoding="utf-8-sig")
                if (re.search(r"^(?:ВидЭлемента|ElementKind):\s*(?:Перечисление|Enumeration)\s*$", text, re.M)
                        and (match := _YAML_NAME.search(text))):
                    names.add(match[1])
    return names


_RIGHT_METADATA = re.compile(r"^(?:ВидЭлемента|ElementKind):[ 	]*(?:ПравоНаДействие|ActionRight)[ 	]*$", re.M)
_RETURN_CONDITION = re.compile(r"(?:возврат|return)[ 	]+([^;\n]+)\s*;?\s*")


_ADMIN_QUERY = re.compile(
    r"(?:возврат|return)\s+(?:Запрос|Query)\s*\{[^}]*"
    r"%\{(?:Пользователи\.ТекущийПользователь|Users\.CurrentUser)\}[^}]*\}"
    r"[.\w()?]+\.(?:Администратор|Administrator)(?:\s*\?\?\s*(?:Ложь|False))?\s*;?", re.S)
_FIELD_ASSIGNMENT = re.compile(
    r"\s*(?:(?:возврат новый|return new)\s+\w+\.\w+\(\s*)?"
    r"(\w+)\s*=(?!=)\s*([^,;]+?)\s*[,;]?\s*")


_ACCESS_RULES = {"ПР-01", "ПР-02", "ПР-05", "ПР-07"}


def interface_access_index(paths: list[str]) -> tuple[set[str], set[str]]:
    rights: set[str] = set()
    for path in map(Path, paths):
        candidates = path.rglob("*.yaml") if path.is_dir() else [path]
        for candidate in candidates:
            if candidate.suffix != ".yaml":
                continue
            text = candidate.read_text(encoding="utf-8-sig", errors="replace")
            if _RIGHT_METADATA.search(text) and (name := _YAML_NAME.search(text)):
                rights.add(name[1])
    bodies, _ = _bodies(paths, unique_methods=True)
    guards: set[str] = set()
    conditions: dict[str, str] = {}
    fields: dict[str, set[str]] = {}
    for key, lines in bodies.items():
        own = key.split(".")[0]
        body = "\n".join(lines).strip()
        if match := _RETURN_CONDITION.fullmatch(body):
            conditions[key] = match[1]
        elif (_ADMIN_QUERY.fullmatch(body) and _CURRENT_USER.search(body)
              and _ADMIN.search(body)):
            guards.add(key)
        for line in lines:
            if match := _FIELD_ASSIGNMENT.fullmatch(line):
                value = match[2].strip()
                if value.endswith(")") and value.count(")") == value.count("(") + 1:
                    value = value[:-1].rstrip()
                fields.setdefault(f"{own}.{match[1]}", set()).add(value)
    # Несколько разных источников не доказывают ограничение доступа.
    for field, values in fields.items():
        if len(values) == 1:
            conditions[f"field:{field}"] = next(iter(values))
    while True:
        found = {key for key, condition in conditions.items()
                 if key not in guards
                 and interface_right_condition(condition, key.removeprefix("field:").split(".")[0], rights, guards)}
        if not found:
            return rights, guards
        guards.update(found)


def _run_engine(paths: list[str], data_dir: Path, rules: list[str],
                sanitizers: str = "", min_period: str = "",
                server_file: Path | None = None, data_file: Path | None = None,
                max_accesses: str = "", unguarded_file: Path | None = None,
                pd: dict[str, str] | None = None,
                admin_file: Path | None = None,
                upload_file: Path | None = None,
                unbounded_file: Path | None = None,
                queried_file: Path | None = None,
                access_index: tuple[set[str], set[str]] | None = None) -> list[report.Finding]:
    cmd = [sys.executable, "-m", "xbsl", "--data-dir", str(data_dir), "--lang", "ru",
           "--select", ",".join(rules), "--format", "json", *paths]
    rights, guards = access_index if access_index is not None else (
        interface_access_index(paths) if _ACCESS_RULES.intersection(rules) else (set(), set()))
    env = dict(os.environ, **{ENUMS_ENV: ",".join(sorted(_enum_names(paths))) if "ПР-27" in rules else "",
                              INTERFACE_RIGHTS_ENV: ",".join(sorted(rights)),
                              INTERFACE_ROOTS_ENV: os.pathsep.join(
                                  str(path.resolve() if path.is_dir() else path.resolve().parent)
                                  for path in map(Path, paths)),
                              INTERFACE_GUARDS_ENV: ",".join(sorted(guards)),
                              IDENTITY_ENV: ",".join(sorted(identity_methods(paths))),
                              SANITIZERS_ENV: sanitizers,
                              SERVER_ENV: str(server_file or ""),
                              DATA_ENV: str(data_file or ""),
                              UNGUARDED_ENV: str(unguarded_file or ""),
                              ADMIN_ENV: str(admin_file or ""),
                              UPLOAD_ENV: str(upload_file or ""),
                              UNBOUNDED_ENV: str(unbounded_file or ""),
                              QUERIED_ENV: str(queried_file or ""),
                              MIN_PERIOD_ENV: min_period,
                              MAX_ACCESSES_ENV: max_accesses, **(pd or {})})
    done = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=env)
    try:
        result = json.loads(done.stdout)
    except json.JSONDecodeError:
        sys.stderr.write(done.stderr or done.stdout)
        raise SystemExit(2)
    return [
        report.Finding(d["path"], d["line"], d["col"], d["rule"], d["message"])
        for d in result["diagnostics"]
        if d["rule"] in rules
    ]


def _check(args) -> int:
    root = Path.cwd()
    rules = args.rules.split(",") if args.rules else list(RULE_IDS)
    unknown = [r for r in rules if r not in RULE_IDS]
    if unknown:
        print(f"Неизвестные правила: {', '.join(unknown)}; есть: {', '.join(RULE_IDS)}",
              file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        data_dir = Path(args.data_dir) if args.data_dir else data.build(
            Path(args.help_dir) if args.help_dir else None, Path(tmp))
        server_file = Path(tmp) / "server.txt"
        server_file.write_text("\n".join(sorted(server_methods(args.paths))), encoding="utf-8")
        data_file = Path(tmp) / "data.txt"
        data_file.write_text("\n".join(sorted(data_methods(args.paths))), encoding="utf-8")
        access_index = interface_access_index(args.paths) if _ACCESS_RULES.intersection(rules) else (set(), set())
        unguarded_file = Path(tmp) / "unguarded.txt"
        unguarded_file.write_text("\n".join(sorted(unguarded_methods(args.paths, access_index[0]))), encoding="utf-8")
        admin_file = Path(tmp) / "admin.txt"
        admin_file.write_text("\n".join(sorted(admin_methods(args.paths))), encoding="utf-8")
        upload_file = Path(tmp) / "upload.txt"
        upload_file.write_text("\n".join(sorted(upload_methods(args.paths))), encoding="utf-8")
        unbounded_file = Path(tmp) / "unbounded.txt"
        unbounded_file.write_text("\n".join(f"{k}\t{v}" for k, v in sorted(unbounded_methods(args.paths).items())),
                                  encoding="utf-8")
        queried_file = Path(tmp) / "queried.txt"
        queried_file.write_text("\n".join(sorted(queried_words(args.paths))), encoding="utf-8")
        pd_names = list(filter(None, (args.pd_entities or "").split(",")))
        journal = list(filter(None, (args.pd_journal or "").split(",")))
        journaled_file = Path(tmp) / "journaled.txt"
        journaled_file.write_text("\n".join(sorted(journaled_methods(args.paths, journal))),
                                  encoding="utf-8")
        pd = {PD_ENTITIES_ENV: pd_entities(args.paths, pd_names) if pd_names else "",
              PD_JOURNAL_ENV: ",".join(journal), PD_JOURNALED_ENV: str(journaled_file),
              INCIDENT_SINKS_ENV: args.incident_sinks or ""}
        findings = _run_engine(args.paths, data_dir, rules, args.sanitizers or "",
                               args.min_period or "", server_file, data_file,
                               args.max_accesses or "", unguarded_file, pd, admin_file,
                               upload_file, unbounded_file, queried_file, access_index)
    report.apply_exceptions(findings, root)
    if args.perimeter:
        report.apply_perimeter(findings, report.read_perimeter(Path(args.perimeter)))
    if args.agreed:
        report.apply_agreed(findings, report.read_agreed(Path(args.agreed)))
    open_ = [f for f in findings if f.debt is None]
    # Подсказка (уровень INFO в описании правила) видна в отчёте, но анализ не роняет
    blocking = [f for f in open_ if RULES[f.rule].severity != "INFO"]
    for f in findings:
        mark = "" if f.debt is None else f" (исключение по {f.debt})"
        if f.debt is None and RULES[f.rule].severity == "INFO":
            mark = " (подсказка)"
        print(f"{f.path}:{f.line}:{f.col}: [{f.rule}]{mark} {f.message}")
    if "ПР-07" in rules and not args.pd_entities:
        print("ПР-07: сущности ПДн не заданы (--pd-entities) — чтение ПДн мимо журнала "
              "не проверялось, проверены только журнал событий и обращения")
    print(f"\nПравил: {len(rules)} ({', '.join(rules)}); находок: {len(findings)}, "
          f"из них под исключением: {len(findings) - len(open_)}, "
          f"подсказок: {len(open_) - len(blocking)}")
    if args.json:
        report.write_json({"version": __version__, "rules": rules,
                           "findings": [f.__dict__ for f in findings]}, Path(args.json))
    if args.bsl_report:
        report.write_json(report.bsl_report(findings, root), Path(args.bsl_report))
    return 1 if blocking else 0


def _data(args) -> int:
    out = data.build(Path(args.help_dir) if args.help_dir else None, Path(args.out))
    print(f"Данные о языке: {out}")
    return 0


def _rules_file(args) -> int:
    report.write_json(report.rules_file(), Path(args.out))
    print(f"Описания правил: {args.out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="xbsl-sonar", description=__doc__.splitlines()[0])
    ap.add_argument("--version", action="version", version=f"xbsl-sonar {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check", help="проверить код")
    c.add_argument("paths", nargs="+", help="каталоги или файлы проекта")
    src = c.add_mutually_exclusive_group()
    src.add_argument("--help-dir", help="выгрузка справки 1С:Элемент (каталог с topics/); "
                                        "без неё — встроенный перечень ключевых слов")
    src.add_argument("--data-dir", help="готовые данные о языке (xbsl-sonar data)")
    c.add_argument("--rules", help="правила через запятую; по умолчанию все")
    c.add_argument("--perimeter", help="перечень периметра для ПР-03: строки «путь: Ключ — причина»")
    c.add_argument("--agreed", help="согласованные находки ПР-02, ПР-04, ПР-05, ПР-07, ПР-16 и ПР-17: "
                                    "строки «путь: ПР-NN Ключ — причина»")
    c.add_argument("--sanitizers", help="явно доверенные функции очистки разметки для ПР-04 через запятую")
    c.add_argument("--min-period", help="порог интервала таймера для ПР-16, секунды; по умолчанию 60")
    c.add_argument("--max-accesses", help="порог обращений к серверу и базе в обработчике формы "
                                          "для ПР-17; по умолчанию 3")
    c.add_argument("--pd-entities", help="сущности персональных данных для ПР-07 через запятую; "
                                         "без них чтение ПДн мимо журнала не проверяется")
    c.add_argument("--pd-journal", help="методы журнала доступа ПДн для ПР-07 (Модуль.Метод) "
                                        "через запятую")
    c.add_argument("--incident-sinks", help="методы, которые пишут обращения в поддержку, для ПР-07 "
                                            "(Модуль.Метод) через запятую")
    c.add_argument("--json", help="находки файлом JSON")
    c.add_argument("--bsl-report", help="отчёт для SonarQube (формат BSL Language Server)")
    c.set_defaults(func=_check)

    d = sub.add_parser("data", help="собрать данные о языке из выгрузки справки")
    d.add_argument("--help-dir", help="выгрузка справки; без неё — встроенный перечень ключевых слов")
    d.add_argument("--out", required=True)
    d.set_defaults(func=_data)

    r = sub.add_parser("rules-file", help="описания правил для SonarQube")
    r.add_argument("--out", default="universal.json")
    r.set_defaults(func=_rules_file)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
