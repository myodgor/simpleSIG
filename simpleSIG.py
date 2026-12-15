#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
simpleSIG 3.1 — подпись файлов ЭЦП через КриптоПро (cryptcp.exe / certmgr.exe).

Только стандартная библиотека Python (tkinter), без сторонних пакетов.

Ключи командной строки сверены со справкой КриптоПро CSP 5.0
(cryptcp -signf -help, cryptcp -vsignf -help; certmgr 5.0.13455).
В других версиях ключи могут отличаться — они вынесены в константы FLAG_*.
"""
from __future__ import annotations

import json
import os
import platform
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import tkinter as tk
import webbrowser
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

APP_NAME = "simpleSIG"
APP_VERSION = "3.3"

# Официальная страница загрузки КриптоПро (там же распространяется cryptcp)
CRYPTCP_DOWNLOAD_URL = "https://cryptopro.ru/products/csp/downloads"
CRYPTCP_INFO_URL = "https://cryptopro.ru/products/other/cryptcp"

# --------------------------------------------------------------------------- #
# Ключи cryptcp (по справке КриптоПро CSP 5.0)
# --------------------------------------------------------------------------- #
FLAG_SIGN = "-signf"
FLAG_VERIFY = "-vsignf"
FLAG_DETACHED = "-detached"    # программа создаёт только отсоединённые подписи
FLAG_DIR = "-dir"
FLAG_THUMBPRINT = "-thumbprint"
FLAG_NOCHAIN = "-nochain"
FLAG_CERT = "-cert"            # включить сертификат подписанта (по умолчанию он НЕ включается)
FLAG_DER = "-der"              # DER вместо Base64
FLAG_TSA = "-cadestsa"         # адрес службы штампов времени
FLAG_PIN = "-pin"
FLAG_ADDSIGN = "-addsignf"     # добавить подпись в существующий файл подписи
FLAG_ENHANCE = "-enhancef"     # дополнить подпись до CAdES-T / X Long Type 1 / A
FLAG_CERTFILE = "-f"           # КПС: искать сертификаты в самом сообщении/файле
FLAG_ERRCHAIN = "-errchain"    # ошибка вместо интерактивного вопроса при сбое цепочки
FLAG_NOREV = "-norev"          # не проверять отзыв сертификатов

# Режимы проверки сертификата подписанта: (название, ключи КПС)
VERIFY_CHAIN_MODES: list[tuple[str, list[str]]] = [
    ("Без проверки отзыва (-norev)", [FLAG_ERRCHAIN, FLAG_NOREV]),
    ("Полная проверка цепочки и отзыва", [FLAG_ERRCHAIN]),
    ("Без проверки цепочки (-nochain)", [FLAG_NOCHAIN]),
]
VERIFY_CHAIN_FLAGS = dict(VERIFY_CHAIN_MODES)
FLAG_FEXT = "-fext"            # расширение подписи, С точкой (.sig / .p7s)

# Тип подписи: (название в списке, ключ cryptcp или None)
SIGN_TYPES: list[tuple[str, str | None]] = [
    ("CAdES-BES", "-cadesbes"),
    ("CMS (без CAdES)", None),
    ("CAdES-T (штамп времени)", "-cadest"),
    ("CAdES-X Long Type 1", "-xlongtype1"),
    ("CAdES-A", "-cadesa"),
]
SIGN_TYPE_FLAG = dict(SIGN_TYPES)
TSA_REQUIRED = {"-cadest", "-xlongtype1", "-cadesa"}

CERTMGR_ARGS = ["-list"]
SIGN_TIMEOUT = 300             # сек. на один файл (запрос ПИНа / службы штампов)
SOON_DAYS = 30                 # подсветка сертификатов, истекающих скоро
SIG_EXTENSIONS = (".sig", ".p7s", ".sgn", ".p7m")

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


# --------------------------------------------------------------------------- #
# Поиск утилит и запуск процессов
# --------------------------------------------------------------------------- #
def csp_standard_dirs() -> list[Path]:
    """Стандартные папки КриптоПро CSP (с учётом 32/64 бит и нестандартного диска Windows)."""
    bases: list[str] = []
    # ProgramW6432 — настоящая «Program Files» даже для 32-разрядного процесса
    for var in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
        value = os.environ.get(var)
        if value:
            bases.append(value)
    bases += [r"C:\Program Files", r"C:\Program Files (x86)"]
    dirs: list[Path] = []
    for base in bases:
        d = Path(base) / "Crypto Pro" / "CSP"
        if d not in dirs:
            dirs.append(d)
    return dirs


def is_64bit_os() -> bool:
    """Разрядность Windows (а не Python): 32-разрядный процесс видит её через ARCHITEW6432."""
    arch = (os.environ.get("PROCESSOR_ARCHITEW6432")
            or os.environ.get("PROCESSOR_ARCHITECTURE")
            or platform.machine() or "")
    return arch.upper() in ("AMD64", "ARM64", "X86_64")


CRYPTCP_FILE_NAMES = ("cryptcp.exe", "cryptcp.x64.exe", "cryptcp.win32.exe")


def cryptcp_names() -> list[str]:
    """Возможные имена файла cryptcp в порядке предпочтения для этой системы."""
    if os.name != "nt":
        return ["cryptcp"]
    if is_64bit_os():
        return ["cryptcp.exe", "cryptcp.x64.exe", "cryptcp.win32.exe"]
    return ["cryptcp.exe", "cryptcp.win32.exe"]


def find_tool(exe: str | list[str], extra_dirs: list[str] | None = None) -> str | None:
    """
    Ищет утилиту (одно имя или список имён): сначала в папках, указанных
    пользователем, затем в PATH, затем в стандартных папках КриптоПро.
    """
    names = [exe] if isinstance(exe, str) else list(exe)
    for folder in extra_dirs or []:
        for name in names:
            candidate = Path(folder) / name
            if candidate.is_file():
                return str(candidate)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    for folder in csp_standard_dirs():
        for name in names:
            candidate = folder / name
            if candidate.is_file():
                return str(candidate)
    return None


def user_tool_dir() -> Path:
    """Папка для утилит, если в папку КриптоПро записать не удалось (нужны права админа)."""
    return Path(os.environ.get("APPDATA") or Path.home()) / APP_NAME / "bin"


def validate_cryptcp_file(path: str) -> str | None:
    """Текст ошибки, если выбранный файл не подходит; None — файл подходит."""
    name = Path(path).name.lower()
    if name not in CRYPTCP_FILE_NAMES:
        return ("Ожидается файл cryptcp.exe, cryptcp.x64.exe или cryptcp.win32.exe, "
                f"а выбран «{Path(path).name}».")
    if "x64" in name and not is_64bit_os():
        return "Версия x64 не подходит для 32-разрядной Windows. Скачайте cryptcp.win32.exe."
    if not Path(path).is_file():
        return "Файл не найден."
    return None


def install_cryptcp(src: str, target_dir: Path | None,
                    fallback_dir: Path) -> tuple[Path, bool]:
    """
    Копирует cryptcp в папку КриптоПро; если нет прав записи — в запасную папку.
    Возвращает (путь к скопированному файлу, True если использована запасная папка).
    """
    name = Path(src).name
    attempts: list[tuple[Path, bool]] = []
    if target_dir is not None and target_dir.is_dir():
        attempts.append((target_dir, False))
    attempts.append((fallback_dir, True))
    last_error: OSError | None = None
    for folder, is_fallback in attempts:
        try:
            folder.mkdir(parents=True, exist_ok=True)
            dest = folder / name
            if os.path.abspath(src) != os.path.abspath(dest):
                shutil.copy2(src, dest)
            return dest, is_fallback
        except OSError as exc:
            last_error = exc
    raise last_error or OSError("не удалось скопировать файл")


def folder_variants(folder: str) -> list[str]:
    """Папка, выбранная пользователем, и вероятные вложенные папки КриптоПро."""
    base = Path(folder)
    return [str(p) for p in (base, base / "CSP", base / "Crypto Pro" / "CSP")]


_MARKERS = re.compile(
    r"Субъект|Издатель|Серийный|отпечаток|Истекает|Ошибка|Subject|Issuer|Serial|Error",
    re.I)


def decode_output(raw: bytes) -> str:
    """Консоль КриптоПро может отдавать utf-8, cp866 или cp1251 — подбираем."""
    if not raw:
        return ""
    for enc in ("utf-8", "cp866", "cp1251"):
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if _MARKERS.search(text):
            return text
    return raw.decode("cp866", errors="replace")


def run_tool(cmd: list[str], cwd: str | None = None,
             timeout: int = SIGN_TIMEOUT) -> tuple[int, str]:
    """Запуск без shell. Возвращает (код возврата, объединённый вывод)."""
    proc = subprocess.run(
        cmd,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        cwd=cwd,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    out = decode_output(proc.stdout) + decode_output(proc.stderr)
    return proc.returncode, out.strip()


def mask_cmd(cmd: list[str]) -> str:
    """Строка команды для лога с замаскированным ПИНом."""
    safe = list(cmd)
    for i, item in enumerate(safe[:-1]):
        if item == FLAG_PIN:
            safe[i + 1] = "****"
    return subprocess.list2cmdline(safe)


# --------------------------------------------------------------------------- #
# Разбор сертификатов
# --------------------------------------------------------------------------- #
@dataclass
class Cert:
    cn: str
    fio: str
    inn_org: str                 # ИНН ЮЛ
    inn_person: str              # ИНН физического лица
    thumb: str
    not_after: datetime | None   # UTC, naive
    has_key: bool | None         # None — неизвестно
    container: str

    def expired(self, now: datetime) -> bool:
        return self.not_after is not None and self.not_after <= now

    def expires_soon(self, now: datetime) -> bool:
        return (self.not_after is not None
                and now < self.not_after <= now + timedelta(days=SOON_DAYS))


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def short_container(container: str) -> str:
    u = container.strip().upper()
    if not u:
        return "—"
    if u.startswith("REGISTRY"):
        return "Реестр"
    if u.startswith("SCARD"):
        return "Токен"
    if u.startswith("HDIMAGE"):
        return "Папка"
    return "Другое"


def parse_dn(s: str) -> list[tuple[str, str]]:
    """
    Разбор строки DN: пары ключ=значение через запятую (CN, SN, G, OID.* и т.д.).
    Значение может быть в кавычках; внутри кавычек удвоенная кавычка означает
    одну кавычку, а запятая не является разделителем.
    """
    res: list[tuple[str, str]] = []
    i, n = 0, len(s)
    while i < n:
        while i < n and s[i] in " ,":
            i += 1
        j = s.find("=", i)
        if j == -1:
            break
        key = s[i:j].strip()
        i = j + 1
        while i < n and s[i] == " ":
            i += 1
        if i < n and s[i] == '"':
            i += 1
            buf: list[str] = []
            while i < n:
                if s[i] == '"':
                    if i + 1 < n and s[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(s[i])
                i += 1
            val = "".join(buf)
            while i < n and s[i] != ",":
                i += 1
        else:
            k = s.find(",", i)
            if k == -1:
                k = n
            val = s[i:k].strip()
            i = k
        res.append((key, val))
    return res


_INN_ORG_KEYS = {"1.2.643.100.4", "ИНН ЮЛ", "INN LE"}
_INN_PERSON_KEYS = {"1.2.643.3.131.1.1", "ИНН", "INN"}


def _normalize_key(key: str) -> str:
    key = key.strip().upper()
    if key.startswith("OID."):
        key = key[4:]
    return key


def _clean_inn(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if len(digits) == 12 and digits.startswith("00"):   # ИНН ЮЛ, дополненный нулями
        digits = digits[2:]
    return digits


_DATE_RE = re.compile(
    r"(\d{1,2})[/.](\d{1,2})[/.](\d{4})(?:\s+(\d{1,2}):(\d{2}):(\d{2}))?")


def parse_date(value: str) -> datetime | None:
    m = _DATE_RE.search(value)
    if not m:
        return None
    d, mo, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if m.group(4) is not None:
        hh, mm, ss = int(m.group(4)), int(m.group(5)), int(m.group(6))
    else:
        hh, mm, ss = 23, 59, 59
    try:
        return datetime(y, mo, d, hh, mm, ss)
    except ValueError:
        return None


def _field(block: str, label_re: str) -> str:
    m = re.search(rf"^\s*(?:{label_re})\s*:\s*(.*?)\s*$", block, re.M | re.I)
    return m.group(1) if m else ""


_SUBJECT = r"Subject|Субъект"
_THUMB = r"SHA1 Hash|SHA1 Thumbprint|SHA1 отпечаток|Отпечаток SHA1"
_UNTIL = r"Not valid after|Истекает|Действителен по"
_PRIVKEY = r"PrivateKey Link|Private Key Link|Ссылка на ключ|Ссылка на закрытый ключ"
_CONTAINER = r"Container|Контейнер"
_YES = ("yes", "да", "есть")


def parse_certmgr(text: str) -> list[Cert]:
    """Разбирает вывод `certmgr -list` (русская и английская версии)."""
    certs: list[Cert] = []
    blocks = re.split(r"^\s*\d+\s*-{3,}\s*$", text, flags=re.M)
    for block in blocks:
        subject = _field(block, _SUBJECT)
        if not subject:
            continue
        thumb = re.sub(r"[^0-9A-Fa-f]", "", _field(block, _THUMB))
        if len(thumb) != 40:
            continue

        first: dict[str, str] = {}
        inn_org = inn_person = ""
        for key, val in parse_dn(subject):
            nk = _normalize_key(key)
            first.setdefault(nk, val)
            if nk in _INN_ORG_KEYS and not inn_org:
                inn_org = _clean_inn(val)
            elif nk in _INN_PERSON_KEYS and not inn_person:
                inn_person = _clean_inn(val)

        fio = " ".join(x for x in (first.get("SN", ""), first.get("G", "")) if x)
        cn = first.get("CN") or first.get("O") or subject[:60]
        container = _field(block, _CONTAINER)

        has_key: bool | None
        m = re.search(rf"^\s*(?:{_PRIVKEY})\s*:\s*(\S+)", block, re.M | re.I)
        if m:
            has_key = m.group(1).rstrip(".,;").lower() in _YES
        elif container:
            has_key = True
        else:
            has_key = None

        certs.append(Cert(
            cn=cn, fio=fio, inn_org=inn_org, inn_person=inn_person,
            thumb=thumb.upper(), not_after=parse_date(_field(block, _UNTIL)),
            has_key=has_key, container=container,
        ))

    # Если хоть у одного сертификата известно наличие ключа — прячем те, где его нет
    if any(c.has_key is True for c in certs):
        certs = [c for c in certs if c.has_key is not False]
    certs.sort(key=lambda c: (c.cn.lower(), c.not_after or datetime.max))
    return certs


# --------------------------------------------------------------------------- #
# Команды cryptcp
# --------------------------------------------------------------------------- #
@dataclass
class SignOptions:
    ext: str                # с точкой: ".sig" или ".p7s"
    cades: str | None        # ключ cryptcp для CAdES или None
    tsa: str                 # адрес службы штампов времени
    include_cert: bool
    der: bool
    pin: str
    out_dir: str


def build_sign_cmd(cryptcp: str, cert: Cert, src: str, o: SignOptions) -> list[str]:
    """Порядок как в справке: ключи подписи, КПС, маска файлов, остальные ключи."""
    cmd = [cryptcp, FLAG_SIGN, FLAG_DETACHED]
    # -dir передаём всегда: без него cryptcp пытается создать папку './'
    # и может упасть (ошибка 0x20000393), например для файлов в корне диска.
    out_dir = o.out_dir or str(Path(src).parent)
    cmd += [FLAG_DIR, str(Path(out_dir))]
    cmd += [FLAG_THUMBPRINT, cert.thumb, FLAG_NOCHAIN, src]
    if o.include_cert:
        cmd.append(FLAG_CERT)
    if o.der:
        cmd.append(FLAG_DER)
    if o.cades:
        cmd.append(o.cades)
        if o.tsa:
            cmd += [FLAG_TSA, o.tsa]
    if o.pin:
        cmd += [FLAG_PIN, o.pin]
    cmd += [FLAG_FEXT, o.ext]
    return cmd


def is_drive_root(folder: str) -> bool:
    """Корень диска (D:\\). cryptcp не может «создать» такую папку и падает."""
    p = Path(folder)
    return p == p.parent


def find_existing_signatures(data_file: str, out_dir: str = "") -> list[Path]:
    """Готовые файлы подписи для данного файла: имя_файла.sig / .p7s / .sgn / .p7m."""
    folders = [Path(data_file).parent]
    if out_dir and Path(out_dir) not in folders:
        folders.insert(0, Path(out_dir))
    found: list[Path] = []
    for folder in folders:
        for ext in SIG_EXTENSIONS:
            candidate = folder / (Path(data_file).name + ext)
            if candidate.is_file() and candidate not in found:
                found.append(candidate)
    return found


def expected_output(src: str, out_dir: str, ext: str) -> Path:
    folder = Path(out_dir) if out_dir else Path(src).parent
    return folder / (Path(src).name + ext)


def find_result(src: str, out_dir: str, preferred_ext: str) -> Path | None:
    """cryptcp мог создать файл с другим расширением — ищем."""
    folder = Path(out_dir) if out_dir else Path(src).parent
    name = Path(src).name
    for ext in (preferred_ext, ".sig", ".p7s", ".sgn"):
        candidate = folder / (name + ext)
        if candidate.is_file():
            return candidate
    return None


def build_verify_cmd(cryptcp: str, sig_file: str, data_file: str,
                     chain_flags: list[str], use_sig_certs: bool) -> list[str]:
    """
    Проверка по справке -vsignf. Без КПС cryptcp перебирает ВСЕ сертификаты из
    хранилищ и может задавать интерактивные вопросы по чужим сертификатам, поэтому
    КПС ограничиваем сертификатами из самой подписи (-f <файл подписи>, работает
    для подписей, созданных с -cert) и добавляем ключи проверки цепочки/отзыва.
    Запускать в папке с данными: маска — имя файла данных, -dir — папка с файлом
    подписи (не нужен, если они лежат рядом).
    """
    kps: list[str] = []
    if use_sig_certs:
        kps += [FLAG_CERTFILE, sig_file]
    kps += chain_flags
    sig = Path(sig_file)
    cmd = [cryptcp, FLAG_VERIFY, FLAG_DETACHED]
    if sig.parent != Path(data_file).parent:
        cmd += [FLAG_DIR, str(sig.parent)]
    cmd += [FLAG_FEXT, sig.suffix] + kps
    cmd.append(Path(data_file).name)
    return cmd


def build_addsign_cmd(cryptcp: str, cert: Cert, sig_file: str,
                      data_file: str, o: SignOptions) -> list[str]:
    """
    Добавить подпись в СУЩЕСТВУЮЩИЙ файл отсоединённой подписи (-addsignf).
    Маска — исходный файл (запускать в его папке), -dir — папка с файлом
    подписи (не нужен, если они лежат рядом).
    """
    sig = Path(sig_file)
    cmd = [cryptcp, FLAG_ADDSIGN, FLAG_DETACHED]
    if sig.parent != Path(data_file).parent:
        cmd += [FLAG_DIR, str(sig.parent)]
    cmd += [FLAG_THUMBPRINT, cert.thumb, FLAG_NOCHAIN, Path(data_file).name]
    if o.include_cert:
        cmd.append(FLAG_CERT)
    if o.der:
        cmd.append(FLAG_DER)
    if o.cades:
        cmd.append(o.cades)
        if o.tsa:
            cmd += [FLAG_TSA, o.tsa]
    if o.pin:
        cmd += [FLAG_PIN, o.pin]
    cmd += [FLAG_FEXT, sig.suffix]
    return cmd


def build_enhance_cmd(cryptcp: str, sig_file: str, o: SignOptions) -> list[str]:
    """Усовершенствовать готовую подпись до CAdES-T / X Long Type 1 / A (-enhancef)."""
    cmd = [cryptcp, FLAG_ENHANCE, sig_file]
    if o.der:
        cmd.append(FLAG_DER)
    if o.cades:
        cmd.append(o.cades)
        if o.tsa:
            cmd += [FLAG_TSA, o.tsa]
    return cmd


# --------------------------------------------------------------------------- #
# Справка
# --------------------------------------------------------------------------- #
# Разметка: «# » — заголовок, «## » — раздел, «- » и «1. » — пункты списка.
HELP_TEXT = r"""# simpleSIG — справка

simpleSIG подписывает файлы электронной подписью (ЭЦП) с помощью КриптоПро CSP. Сама программа ключей не хранит и ничего не шифрует: она вызывает утилиты командной строки КриптоПро (cryptcp и certmgr) и показывает их результат в журнале.

Создаются только отсоединённые подписи: рядом с документом появляется отдельный файл подписи (например, акт.pdf.sig). Сам документ не изменяется. Если после подписания изменить в документе хотя бы один символ, подпись перестанет быть действительной. Получателю нужно передавать документ и файл подписи вместе.

## Что нужно для работы
- Установленный КриптоПро CSP и сертификат с закрытым ключом (в реестре или на токене).
- Утилита certmgr.exe (устанавливается вместе с КриптоПро CSP).
- Утилита cryptcp. Файл может называться cryptcp.exe, cryptcp.x64.exe или cryptcp.win32.exe. На 64-разрядной Windows предпочитается x64-версия.

Программа ищет утилиты в папках, указанных вами вручную, в PATH и в стандартных папках "Program Files\Crypto Pro\CSP".

## Если cryptcp не найден
Программа предложит скачать его на официальном сайте КриптоПро:
https://cryptopro.ru/products/csp/downloads
Возможно, потребуется войти на сайт. Для Windows утилита cryptcp лицензируется отдельно (подробности: https://cryptopro.ru/products/other/cryptcp); для подписи также нужна действующая лицензия КриптоПро CSP.
1. Нажмите «Да» — откроется страница загрузки.
2. Скачайте нужный файл: cryptcp.x64.exe для 64-разрядной Windows, cryptcp.win32.exe для 32-разрядной.
3. Вернитесь в программу, нажмите OK и выберите скачанный файл. Программа скопирует его в папку КриптоПро.
4. Если в папку Program Files записать нельзя (нужны права администратора), файл будет помещён в папку %APPDATA%\simpleSIG\bin, и программа будет использовать эту копию. Чтобы положить файл именно в папку КриптоПро, запустите программу от имени администратора.
Если не найден certmgr.exe, программа предложит указать папку КриптоПро вручную; выбор запоминается.

## Как подписать файл
1. Выберите сертификат в таблице. Просроченные скрыты (галочка «Показывать просроченные» покажет их), истекающие в ближайшие 30 дней выделены цветом. Колонка «Ключ» показывает, где лежит ключ: «Реестр» или «Токен». Для токена вставьте носитель и нажмите «Обновить список».
2. Задайте параметры подписи (см. ниже).
3. Нажмите «Добавить…» и выберите один или несколько файлов.
4. При необходимости введите ПИН и укажите папку результата.
5. Нажмите «Подписать». Команды и результат по каждому файлу видны в журнале внизу окна.

Если файл подписи с таким именем уже есть, программа спросит про перезапись.

## Параметры подписи
- Расширение: .sig или .p7s. Меняется только расширение файла подписи; выберите то, которое ждёт получатель.
- Тип подписи:
  - CMS (без CAdES) — обычная подпись без дополнительных данных.
  - CAdES-BES — базовая подпись CAdES. Если получатель не назвал тип, обычно подходит именно она.
  - CAdES-T — BES плюс штамп времени от службы TSA. Подтверждает, что подпись существовала на определённый момент.
  - CAdES-X Long Type 1 — T плюс данные для проверки подписи без интернета.
  - CAdES-A — архивная подпись для долгого хранения.
- Служба штампов (TSA): адрес вида http://… Нужен для типов T, X Long Type 1 и A, требуется доступ в интернет. Адрес даёт ваш удостоверяющий центр или другая служба штампов времени; программа адрес сама не подставляет.
- Включить сертификат подписанта (-cert): по умолчанию cryptcp не кладёт сертификат в подпись. С галочкой получатель сможет проверить подпись без отдельного файла сертификата, а программа — найти подписанта при проверке. Рекомендуется оставить включённой.
- Кодировать в Base64: без галочки подпись бинарная (DER), с галочкой — текстовая (Base64). Выберите то, что требует получатель; если требований нет, оставьте по умолчанию.
- ПИН: если поле пустое, КриптоПро запросит ПИН сам. Программа ПИН нигде не сохраняет, а в журнале заменяет на ****. Пока идёт подписание, ПИН из командной строки теоретически виден другим процессам этого компьютера, поэтому по возможности оставляйте поле пустым.
- Папка результата: куда сохранять подписи. Пусто — рядом с исходным файлом.

## Добавить подпись (второй подписант)
Добавляет ещё одну подпись в уже существующий файл подписи, документ при этом остаётся тем же.
1. Добавьте документ в список файлов и выделите его.
2. Выберите в таблице сертификат второго подписанта.
3. Нажмите «Добавить подпись…». Первая подпись будет найдена рядом с документом автоматически (.sig, .p7s, .sgn, .p7m); если она не найдена, программа попросит указать файл вручную.
4. Проверьте в окне подтверждения, кто добавляет подпись и какой файл будет изменён, и подтвердите.
Перед изменением программа делает резервную копию файла подписи и возвращает её, если команда завершилась ошибкой. Закрытый ключ второго подписанта должен быть доступен на этом компьютере (в реестре или на вставленном токене). Некоторые порталы принимают только одну подпись на файл — уточняйте у получателя.

## Улучшить подпись
Дополняет готовую подпись до CAdES-T, X Long Type 1 или CAdES-A (например, добавляет штамп времени) без повторного подписания.
1. В списке «Тип подписи» выберите T, X Long Type 1 или A и укажите адрес TSA.
2. Нажмите «Улучшить подпись…» и выберите файл подписи.
Функция опирается на команду cryptcp -enhancef. Перед важным использованием попробуйте её на копии подписи. Резервная копия и откат при ошибке работают так же, как при добавлении подписи.

## Проверить подпись
1. Нажмите «Проверить подпись…» и выберите файл подписи. Подписанный файл программа ищет рядом (по имени без расширения подписи); если его нет, попросит указать.
2. Режим проверки выбирается в списке рядом с кнопками:
  - Без проверки отзыва (-norev) — по умолчанию; подходит, если нет доступа к спискам отзыва сертификатов.
  - Полная проверка цепочки и отзыва — строже; может потребоваться доступ в интернет.
  - Без проверки цепочки (-nochain) — цепочка сертификатов не проверяется.
3. Галочка «сертификат из файла подписи (-f)» ищет подписанта внутри самой подписи. Снимите её, если подпись создана без параметра -cert.
Результат «Подпись корректна» показывается, если cryptcp завершил проверку успешно. Подробности (кто подписал, срок действия сертификата) смотрите в журнале. Более слабый режим проверки даёт и менее строгий результат.

## Особенности
- Файлы в корне диска (например, D:\документ.pdf): cryptcp не может работать в корне диска, поэтому программа подписывает и проверяет через временную папку, а результат переносит на место. Это происходит автоматически.
- Любое действие, изменяющее подпись, сначала делает резервную копию.
- Подписание нескольких файлов выполняется по очереди, итог показывается в конце.
- Список сертификатов получает команда certmgr -list. Он зависит от пользователя Windows, под которым запущена программа: под другим пользователем список может отличаться.

## Если что-то не работает
- «Ошибка при создании папки» (код 0x20000393): cryptcp не смог создать или открыть рабочую папку. Положите файл в обычную папку или укажите «Папку результата».
- «Цепочка сертификатов не проверена» (коды 0x20000133 и 0x1000040): обычно нет доступа к спискам отзыва. При проверке выберите режим «Без проверки отзыва».
- «Операция отменена пользователем» (код 0x20000066): cryptcp задал вопрос, на который некому ответить, или вы отменили ввод ПИН.
- Сертификата нет в списке: он просрочен (включите «Показывать просроченные»), у него нет закрытого ключа на этом компьютере, не вставлен токен (вставьте и нажмите «Обновить список») или список принадлежит другому пользователю Windows.
- Не найдены утилиты: см. раздел «Если cryptcp не найден».
Полный текст ответа cryptcp и код ошибки всегда есть в журнале — их удобно приложить к обращению в поддержку.

## Где хранятся данные
Настройки лежат в файле %APPDATA%\simpleSIG\settings.json: последний сертификат, параметры подписи, папки, указанные вручную. ПИН там не сохраняется. Файл можно удалить — программа вернётся к настройкам по умолчанию.

Горячая клавиша: F1 — открыть справку.
"""


def parse_help(text: str) -> list[tuple[str, str]]:
    """Разбирает разметку справки на (тег, строка): h1, h2, li / li2 (пункты) или p."""
    result: list[tuple[str, str]] = []
    for line in text.strip("\n").split("\n"):
        if line.startswith("## "):
            result.append(("h2", line[3:]))
        elif line.startswith("# "):
            result.append(("h1", line[2:]))
        elif line.startswith("  - "):
            result.append(("li2", "–  " + line[4:]))
        elif line.startswith("- "):
            result.append(("li", "•  " + line[2:]))
        elif re.match(r"\d+\.\s", line):
            result.append(("li", line))
        else:
            result.append(("p", line))
    return result


# --------------------------------------------------------------------------- #
# Настройки пользователя (ПИН не сохраняется никогда)
# --------------------------------------------------------------------------- #
class Settings:
    def __init__(self) -> None:
        base = Path(os.environ.get("APPDATA") or Path.home())
        self.path = base / APP_NAME / "settings.json"
        self.data: dict = {}
        try:
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.data = {}

    def get(self, key: str, default=None):
        return self.data.get(key, default)

    def set(self, key: str, value) -> None:
        self.data[key] = value

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(
                json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# Интерфейс
# --------------------------------------------------------------------------- #
class App(ttk.Frame):
    def __init__(self, root: tk.Tk, cryptcp: str, certmgr: str) -> None:
        super().__init__(root, padding=10)
        self.root = root
        self.cryptcp = cryptcp
        self.certmgr = certmgr
        self.settings = Settings()
        self.q: queue.Queue = queue.Queue()
        self.busy = False

        self.all_certs: list[Cert] = []
        self.visible_certs: list[Cert] = []
        self.files: list[str] = []

        s = self.settings
        fmt = s.get("fmt", ".sig")
        if not str(fmt).startswith("."):
            fmt = "." + str(fmt)
        type_names = [name for name, _ in SIGN_TYPES]
        sign_type = s.get("sign_type", type_names[0])
        if sign_type not in type_names:
            sign_type = type_names[0]

        self.var_fmt = tk.StringVar(value=fmt)
        self.var_cert = tk.BooleanVar(value=s.get("include_cert", True))
        self.var_b64 = tk.BooleanVar(value=s.get("base64", False))
        self.var_type = tk.StringVar(value=sign_type)
        self.var_tsa = tk.StringVar(value=s.get("tsa", ""))
        self.var_expired = tk.BooleanVar(value=s.get("show_expired", False))
        chain_names = [name for name, _ in VERIFY_CHAIN_MODES]
        vchain = s.get("verify_chain", chain_names[0])
        self.var_vchain = tk.StringVar(value=vchain if vchain in chain_names else chain_names[0])
        self.var_vsigcert = tk.BooleanVar(value=s.get("verify_sigcert", True))
        self.var_pin = tk.StringVar()
        self.var_outdir = tk.StringVar(value=s.get("out_dir", ""))
        self.var_status = tk.StringVar(value="Готово")

        self.pack(fill="both", expand=True)
        self._build()
        self._on_type_change()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.bind("<F1>", lambda event: self._help())
        self._help_win = None
        self.after(100, self._poll)
        self.refresh_certs()

    # ---------- построение окна ----------
    def _build(self) -> None:
        # Сертификаты
        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Сертификат подписанта").pack(side="left")
        ttk.Button(top, text="Обновить список", command=self.refresh_certs).pack(side="right")
        ttk.Checkbutton(top, text="Показывать просроченные", variable=self.var_expired,
                        command=self._fill_certs).pack(side="right", padx=10)

        cols = ("cn", "fio", "inn_org", "inn", "until", "key")
        self.tree = ttk.Treeview(self, columns=cols, show="headings",
                                 height=7, selectmode="browse")
        for col, title, width in (("cn", "Организация / CN", 230), ("fio", "Владелец", 170),
                                  ("inn_org", "ИНН ЮЛ", 90), ("inn", "ИНН", 100),
                                  ("until", "Действует до", 95), ("key", "Ключ", 60)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        self.tree.tag_configure("expired", foreground="#999999")
        self.tree.tag_configure("soon", foreground="#c75a00")
        self.tree.pack(fill="x", pady=(4, 0))
        ttk.Label(self, foreground="#777777",
                  text="Оранжевым выделены сертификаты, истекающие в ближайшие "
                       f"{SOON_DAYS} дней. Для ключа «Токен» вставьте носитель."
                  ).pack(anchor="w", pady=(0, 8))

        # Параметры подписи
        opts = ttk.LabelFrame(self, text="Параметры подписи", padding=8)
        opts.pack(fill="x")

        row = ttk.Frame(opts)
        row.pack(fill="x")
        ttk.Label(row, text="Расширение:").pack(side="left")
        ttk.Radiobutton(row, text=".sig", variable=self.var_fmt, value=".sig").pack(side="left", padx=6)
        ttk.Radiobutton(row, text=".p7s (PKCS#7)", variable=self.var_fmt, value=".p7s").pack(side="left")
        ttk.Label(row, text="ПИН:").pack(side="left", padx=(24, 4))
        ttk.Entry(row, textvariable=self.var_pin, show="*", width=14).pack(side="left")
        ttk.Label(row, text="(пусто — КриптоПро запросит сам)",
                  foreground="#777777").pack(side="left", padx=6)

        row2 = ttk.Frame(opts)
        row2.pack(fill="x", pady=(8, 0))
        ttk.Label(row2, text="Тип подписи:").pack(side="left")
        self.cmb_type = ttk.Combobox(row2, textvariable=self.var_type, state="readonly",
                                     values=[name for name, _ in SIGN_TYPES], width=26)
        self.cmb_type.pack(side="left", padx=6)
        self.cmb_type.bind("<<ComboboxSelected>>", lambda e: self._on_type_change())
        ttk.Label(row2, text="Служба штампов (TSA):").pack(side="left", padx=(12, 4))
        self.ent_tsa = ttk.Entry(row2, textvariable=self.var_tsa)
        self.ent_tsa.pack(side="left", fill="x", expand=True)

        ttk.Checkbutton(opts, text="Включить сертификат подписанта в подпись (-cert)",
                        variable=self.var_cert).pack(anchor="w", pady=(8, 0))
        ttk.Checkbutton(opts, text="Кодировать в Base64 (иначе — бинарный DER)",
                        variable=self.var_b64).pack(anchor="w")

        # Файлы
        files = ttk.LabelFrame(self, text="Файлы для подписи", padding=8)
        files.pack(fill="both", pady=8)
        inner = ttk.Frame(files)
        inner.pack(fill="both", expand=True)
        self.lst = tk.Listbox(inner, height=5, selectmode="extended", activestyle="none")
        sb = ttk.Scrollbar(inner, orient="vertical", command=self.lst.yview)
        self.lst.configure(yscrollcommand=sb.set)
        self.lst.pack(side="left", fill="both", expand=True)
        sb.pack(side="left", fill="y")
        btns = ttk.Frame(inner)
        btns.pack(side="left", fill="y", padx=(8, 0))
        ttk.Button(btns, text="Добавить…", command=self._add_files).pack(fill="x")
        ttk.Button(btns, text="Убрать", command=self._remove_files).pack(fill="x", pady=4)
        ttk.Button(btns, text="Очистить", command=self._clear_files).pack(fill="x")

        outrow = ttk.Frame(files)
        outrow.pack(fill="x", pady=(8, 0))
        ttk.Label(outrow, text="Папка результата:").pack(side="left")
        ttk.Entry(outrow, textvariable=self.var_outdir).pack(side="left", fill="x",
                                                             expand=True, padx=6)
        ttk.Button(outrow, text="Обзор…", command=self._choose_outdir).pack(side="left")
        ttk.Button(outrow, text="Сбросить", command=lambda: self.var_outdir.set("")).pack(
            side="left", padx=(4, 0))
        ttk.Label(files, text="Пусто — подпись сохраняется рядом с исходным файлом.",
                  foreground="#777777").pack(anchor="w")
        ttk.Label(files, foreground="#777777",
                  text="«Добавить подпись»: выделите файл в списке — его первая подпись "
                       "будет найдена рядом автоматически."
                  ).pack(anchor="w")

        # Кнопки действий
        act = ttk.Frame(self)
        act.pack(fill="x")
        self.btn_sign = ttk.Button(act, text="Подписать", command=self._sign)
        self.btn_sign.pack(side="left")
        self.btn_add = ttk.Button(act, text="Добавить подпись…", command=self._add_sign)
        self.btn_add.pack(side="left", padx=6)
        self.btn_enhance = ttk.Button(act, text="Улучшить подпись…", command=self._enhance)
        self.btn_enhance.pack(side="left")
        self.btn_verify = ttk.Button(act, text="Проверить подпись…", command=self._verify)
        self.btn_verify.pack(side="left", padx=6)
        self.action_buttons = [self.btn_sign, self.btn_add, self.btn_enhance, self.btn_verify]

        act2 = ttk.Frame(self)
        act2.pack(fill="x", pady=(4, 0))
        ttk.Label(act2, text="Проверка:").pack(side="left")
        ttk.Combobox(act2, textvariable=self.var_vchain, state="readonly", width=32,
                     values=[name for name, _ in VERIFY_CHAIN_MODES]).pack(side="left", padx=6)
        ttk.Checkbutton(act2, text="сертификат из файла подписи (-f)",
                        variable=self.var_vsigcert).pack(side="left")
        ttk.Button(act2, text="Справка (F1)", command=self._help).pack(side="right")
        ttk.Button(act2, text="О программе", command=self._about).pack(side="right", padx=6)
        ttk.Button(act2, text="Выход", command=self._on_close).pack(side="right")
        ttk.Button(act2, text="Очистить лог", command=self._clear_log).pack(side="right")

        self.progress = ttk.Progressbar(self, mode="indeterminate")
        self.progress.pack(fill="x", pady=(8, 0))

        self.log = scrolledtext.ScrolledText(self, height=10, state="disabled", wrap="word")
        self.log.pack(fill="both", expand=True, pady=(6, 0))

        ttk.Label(self, textvariable=self.var_status, foreground="#555555").pack(anchor="w")

    # ---------- вспомогательное ----------
    def _on_type_change(self) -> None:
        needs_tsa = SIGN_TYPE_FLAG.get(self.var_type.get()) in TSA_REQUIRED
        self.ent_tsa.configure(state="normal" if needs_tsa else "disabled")

    def _write(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _clear_log(self) -> None:
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    def _set_busy(self, busy: bool, status: str = "") -> None:
        self.busy = busy
        state = ["disabled"] if busy else ["!disabled"]
        for button in self.action_buttons:
            button.state(state)
        if busy:
            self.progress.start(12)
        else:
            self.progress.stop()
        if status:
            self.var_status.set(status)

    def _initial_dir(self) -> str | None:
        d = self.settings.get("last_dir")
        return d if d and Path(d).is_dir() else None

    def _remember_dir(self, filename: str) -> None:
        self.settings.set("last_dir", str(Path(filename).parent))

    def _help(self) -> None:
        """Окно справки (одно на программу: повторный вызов выводит его на передний план)."""
        win = self._help_win
        if win is not None:
            try:
                if win.winfo_exists():
                    win.deiconify()
                    win.lift()
                    win.focus_force()
                    return
            except tk.TclError:
                pass
        from tkinter import font as tkfont      # импорт здесь: нужен только для справки

        win = tk.Toplevel(self.root)
        win.title(f"Справка — {APP_NAME} {APP_VERSION}")
        win.geometry("800x680")
        win.minsize(520, 360)
        box = scrolledtext.ScrolledText(win, wrap="word", padx=14, pady=10)
        base = tkfont.nametofont("TkDefaultFont")
        size = abs(int(base.cget("size"))) or 10
        h1 = base.copy()
        h1.configure(size=size + 5, weight="bold")
        h2 = base.copy()
        h2.configure(size=size + 2, weight="bold")
        win._fonts = (h1, h2)                   # не даём сборщику мусора удалить шрифты
        box.tag_configure("h1", font=h1, spacing1=2, spacing3=10)
        box.tag_configure("h2", font=h2, spacing1=14, spacing3=4)
        box.tag_configure("li", lmargin1=16, lmargin2=34)
        box.tag_configure("li2", lmargin1=38, lmargin2=56)
        for tag, line in parse_help(HELP_TEXT):
            box.insert("end", line + "\n", tag)
        box.configure(state="disabled")
        bottom = ttk.Frame(win, padding=(8, 6))
        bottom.pack(side="bottom", fill="x")
        ttk.Button(bottom, text="Закрыть", command=win.destroy).pack(side="right")
        box.pack(side="top", fill="both", expand=True)
        win.bind("<Escape>", lambda event: win.destroy())
        win.focus_force()
        self._help_win = win

    def _about(self) -> None:
        messagebox.showinfo(
            "О программе",
            f"{APP_NAME} {APP_VERSION}\nПодпись файлов ЭЦП через КриптоПро (cryptcp -signf).\n\n"
            f"cryptcp: {self.cryptcp}\ncertmgr: {self.certmgr}\n\n"
            f"Настройки: {self.settings.path}\n\n"
            "Ёдгоров М.Ф. (https://github.com/myodgor/simpleSIG)")

    def _on_close(self) -> None:
        s = self.settings
        s.set("fmt", self.var_fmt.get())
        s.set("include_cert", self.var_cert.get())
        s.set("base64", self.var_b64.get())
        s.set("sign_type", self.var_type.get())
        s.set("tsa", self.var_tsa.get().strip())
        s.set("show_expired", self.var_expired.get())
        s.set("verify_chain", self.var_vchain.get())
        s.set("verify_sigcert", self.var_vsigcert.get())
        s.set("out_dir", self.var_outdir.get().strip())
        cert = self._selected_cert()
        if cert:
            s.set("thumb", cert.thumb)
        s.save()
        self.root.destroy()

    # ---------- сертификаты ----------
    def refresh_certs(self) -> None:
        if self.busy:
            return
        self._set_busy(True, "Чтение списка сертификатов…")
        threading.Thread(target=self._certs_worker, daemon=True).start()

    def _certs_worker(self) -> None:
        try:
            code, out = run_tool([self.certmgr] + CERTMGR_ARGS, timeout=60)
            certs = parse_certmgr(out)
            if not certs:
                detail = out or f"код возврата {code}"
                self.q.put(("certs", [], f"Сертификаты не найдены.\n{detail[:600]}"))
                return
            self.q.put(("certs", certs, ""))
        except subprocess.TimeoutExpired:
            self.q.put(("certs", [], "certmgr не ответил за 60 секунд."))
        except OSError as exc:
            self.q.put(("certs", [], f"Не удалось запустить certmgr: {exc}"))

    def _fill_certs(self) -> None:
        now = utcnow()
        show_expired = self.var_expired.get()
        self.visible_certs = [c for c in self.all_certs
                              if show_expired or not c.expired(now)]
        self.tree.delete(*self.tree.get_children())
        want = self.settings.get("thumb")
        select_iid = None
        for i, c in enumerate(self.visible_certs):
            tags = ()
            if c.expired(now):
                tags = ("expired",)
            elif c.expires_soon(now):
                tags = ("soon",)
            until = c.not_after.strftime("%d.%m.%Y") if c.not_after else "—"
            self.tree.insert("", "end", iid=str(i), tags=tags,
                             values=(c.cn, c.fio or "—", c.inn_org or "—",
                                     c.inn_person or "—", until,
                                     short_container(c.container)))
            if c.thumb == want:
                select_iid = str(i)
        if select_iid is None and self.visible_certs:
            select_iid = "0"
        if select_iid is not None:
            self.tree.selection_set(select_iid)
            self.tree.see(select_iid)

    def _selected_cert(self) -> Cert | None:
        sel = self.tree.selection()
        if not sel:
            return None
        idx = int(sel[0])
        return self.visible_certs[idx] if idx < len(self.visible_certs) else None

    # ---------- файлы ----------
    def _add_files(self) -> None:
        names = filedialog.askopenfilenames(title="Выберите файлы для подписи",
                                            initialdir=self._initial_dir())
        for name in names:
            name = os.path.normpath(name)
            if name not in self.files:
                self.files.append(name)
                self.lst.insert("end", name)
        if names:
            self._remember_dir(names[0])

    def _remove_files(self) -> None:
        for idx in reversed(self.lst.curselection()):
            self.lst.delete(idx)
            del self.files[idx]

    def _clear_files(self) -> None:
        self.lst.delete(0, "end")
        self.files.clear()

    def _choose_outdir(self) -> None:
        d = filedialog.askdirectory(title="Папка для подписей",
                                    initialdir=self._initial_dir())
        if d:
            self.var_outdir.set(os.path.normpath(d))

    # ---------- подпись ----------
    def _collect_options(self) -> SignOptions:
        cades = SIGN_TYPE_FLAG.get(self.var_type.get())
        return SignOptions(
            ext=self.var_fmt.get(),
            cades=cades,
            tsa=self.var_tsa.get().strip() if cades in TSA_REQUIRED else "",
            include_cert=self.var_cert.get(),
            der=not self.var_b64.get(),
            pin=self.var_pin.get().strip(),
            out_dir=self.var_outdir.get().strip(),
        )

    def _tsa_ok(self, opts: SignOptions) -> bool:
        if opts.cades in TSA_REQUIRED and not opts.tsa.lower().startswith(("http://", "https://")):
            messagebox.showerror(
                "Ошибка", "Для выбранного типа подписи нужен адрес службы штампов "
                          "времени вида http://…")
            return False
        return True

    def _prepare_signing(self) -> tuple[Cert, SignOptions] | None:
        """Общие проверки для подписи и добавления подписи: сертификат и параметры."""
        cert = self._selected_cert()
        if cert is None:
            messagebox.showerror("Ошибка", "Выберите сертификат.")
            return None
        if cert.expired(utcnow()):
            messagebox.showerror("Ошибка", "Срок действия выбранного сертификата истёк.")
            return None
        opts = self._collect_options()
        if not self._tsa_ok(opts):
            return None
        return cert, opts

    def _sign(self) -> None:
        if self.busy:
            return
        prepared = self._prepare_signing()
        if prepared is None:
            return
        cert, opts = prepared
        if not self.files:
            messagebox.showerror("Ошибка", "Добавьте хотя бы один файл.")
            return
        missing = [f for f in self.files if not Path(f).is_file()]
        if missing:
            messagebox.showerror("Ошибка", "Файлы не найдены:\n" + "\n".join(missing[:10]))
            return

        if opts.out_dir:
            try:
                Path(opts.out_dir).mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                messagebox.showerror("Ошибка", f"Не удалось создать папку результата:\n{exc}")
                return

        existing = [expected_output(f, opts.out_dir, opts.ext) for f in self.files]
        existing = [p for p in existing if p.exists()]
        if existing:
            names = "\n".join(p.name for p in existing[:8])
            if not messagebox.askyesno(
                    "Файлы уже существуют",
                    f"Перезаписать файлы подписи ({len(existing)} шт.)?\n\n{names}"):
                return

        self._set_busy(True, "Подписание…")
        jobs = list(self.files)
        threading.Thread(target=self._sign_worker, args=(jobs, cert, opts),
                         daemon=True).start()

    def _sign_worker(self, jobs: list[str], cert: Cert, opts: SignOptions) -> None:
        ok = fail = 0
        for n, src in enumerate(jobs, 1):
            self.q.put(("log", f"[{n}/{len(jobs)}] {src}"))
            out_path = expected_output(src, opts.out_dir, opts.ext)
            try:
                if out_path.exists():
                    out_path.unlink()    # пользователь уже подтвердил перезапись
            except OSError as exc:
                self.q.put(("log", f"   ✗ не удалось удалить старую подпись: {exc}"))
                fail += 1
                continue

            # Корень диска cryptcp «создать» не может — подписываем во временную
            # папку, затем переносим результат на место.
            final_dir = opts.out_dir or str(Path(src).parent)
            tmp_dir = None
            run_opts = opts
            if is_drive_root(final_dir):
                tmp_dir = tempfile.mkdtemp(prefix="simplesig_")
                run_opts = replace(opts, out_dir=tmp_dir)
                self.q.put(("log", "   (корень диска: подписываю во временную папку "
                                   "и переношу результат)"))

            try:
                cmd = build_sign_cmd(self.cryptcp, cert, src, run_opts)
                self.q.put(("log", "   > " + mask_cmd(cmd)))
                try:
                    code, out = run_tool(cmd, cwd=str(Path(src).parent))
                except subprocess.TimeoutExpired:
                    self.q.put(("log", f"   ✗ превышено время ожидания ({SIGN_TIMEOUT} с)"))
                    fail += 1
                    continue
                except OSError as exc:
                    self.q.put(("log", f"   ✗ не удалось запустить cryptcp: {exc}"))
                    fail += 1
                    continue

                result = find_result(src, run_opts.out_dir, opts.ext)
                if code == 0 and result and tmp_dir:
                    dest = Path(final_dir) / result.name
                    try:
                        shutil.move(str(result), str(dest))
                        result = dest
                    except OSError as exc:
                        self.q.put(("log", f"   ✗ подпись создана, но не перенесена в "
                                           f"{final_dir}: {exc}"))
                        fail += 1
                        continue

                if code == 0 and result:
                    self.q.put(("log", f"   ✓ {result}"))
                    ok += 1
                else:
                    self.q.put(("log", f"   ✗ ошибка (код {code})\n   {out or 'нет вывода'}"))
                    if "создании папки" in out or "0x20000393" in out:
                        self.q.put(("log", "   Подсказка: укажите «Папку результата» "
                                           "(не корень диска) и проверьте права на запись."))
                    fail += 1
            finally:
                if tmp_dir:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
        self.q.put(("done", f"Готово: успешно {ok}, с ошибкой {fail}", fail == 0))

    # ---------- проверка ----------
    def _pick_signature_file(self, title: str = "Выберите файл подписи",
                             initialdir: str | None = None) -> str | None:
        sig = filedialog.askopenfilename(
            title=title, initialdir=initialdir or self._initial_dir(),
            filetypes=[("Файлы подписи", " ".join("*" + e for e in SIG_EXTENSIONS)),
                       ("Все файлы", "*.*")])
        if not sig:
            return None
        sig = os.path.normpath(sig)
        self._remember_dir(sig)
        return sig

    def _ask_signature(self, title: str = "Выберите файл подписи"
                       ) -> tuple[str, str] | None:
        """Файл подписи и подписанный им файл (ищется рядом по имени, иначе спрашивается)."""
        sig = self._pick_signature_file(title)
        if sig is None:
            return None
        candidate = Path(sig).with_suffix("")
        if candidate != Path(sig) and candidate.is_file():
            return sig, str(candidate)
        messagebox.showinfo(
            "Подписанный файл",
            f"Рядом с подписью\n{sig}\nне найден подписанный файл (имя без "
            f"«{Path(sig).suffix}»).\n\nУкажите файл, который был подписан.")
        data = filedialog.askopenfilename(
            title="Выберите файл, который был подписан",
            initialdir=str(Path(sig).parent))
        if not data:
            return None
        return sig, os.path.normpath(data)

    def _verify(self) -> None:
        if self.busy:
            return
        picked = self._ask_signature()
        if picked is None:
            return
        sig, data_file = picked

        self._set_busy(True, "Проверка подписи…")
        threading.Thread(target=self._verify_worker,
                         args=(sig, data_file, VERIFY_CHAIN_FLAGS[self.var_vchain.get()],
                               self.var_vsigcert.get()),
                         daemon=True).start()

    def _verify_worker(self, sig: str, data_file: str,
                       chain_flags: list[str], use_sig_certs: bool) -> None:
        self.q.put(("log", f"Проверка: {sig}"))
        cwd = str(Path(data_file).parent)
        work_dir = None
        try:
            if is_drive_root(cwd) or is_drive_root(str(Path(sig).parent)):
                # cryptcp не умеет работать в корне диска — проверяем копии во временной папке
                try:
                    work_dir = tempfile.mkdtemp(prefix="simplesig_")
                    sig = shutil.copy2(sig, Path(work_dir) / Path(sig).name)
                    sig = str(sig)
                    if data_file:
                        data_file = str(shutil.copy2(data_file,
                                                     Path(work_dir) / Path(data_file).name))
                except OSError as exc:
                    self.q.put(("done", f"Проверка: не удалось подготовить копии: {exc}", False))
                    return
                cwd = work_dir
                self.q.put(("log", "   (корень диска: проверяю копии во временной папке)"))
            cmd = build_verify_cmd(self.cryptcp, sig, data_file, chain_flags, use_sig_certs)
            self.q.put(("log", "   > " + mask_cmd(cmd)))
            try:
                code, out = run_tool(cmd, cwd=cwd, timeout=120)
            except subprocess.TimeoutExpired:
                self.q.put(("done", "Проверка: превышено время ожидания", False))
                return
            except OSError as exc:
                self.q.put(("done", f"Проверка: не удалось запустить cryptcp: {exc}", False))
                return
        finally:
            if work_dir:
                shutil.rmtree(work_dir, ignore_errors=True)
        self.q.put(("log", f"   {out or 'нет вывода'}"))
        if code != 0 and ("создании папки" in out or "0x20000393" in out):
            self.q.put(("log", "   Подсказка: cryptcp не смог создать/открыть рабочую папку. "
                               "Положите файлы в обычную папку (не в корень диска)."))
        if code != 0 and ("0x20000133" in out or "0x1000040" in out):
            self.q.put(("log", "   Подсказка: не удалось проверить цепочку/отзыв сертификата "
                               "(нет доступа к спискам отзыва?). Выберите режим "
                               "«Без проверки отзыва (-norev)»."))
        if code == 0:
            self.q.put(("done", "Подпись корректна", True))
        else:
            self.q.put(("done", f"Подпись не прошла проверку (код {code})", False))

    # ---------- добавить подпись / улучшить подпись ----------
    def _add_sign(self) -> None:
        """Второй (и следующий) подписант: -addsignf изменяет файл подписи."""
        if self.busy:
            return
        prepared = self._prepare_signing()
        if prepared is None:
            return
        cert, opts = prepared
        picked = self._locate_signature_to_extend()
        if picked is None:
            return
        sig, data_file = picked
        who = cert.cn + (f" ({cert.fio})" if cert.fio else "")
        summary = (f"Добавляет подпись: {who}\n"
                   f"Файл с первой подписью:\n{sig}\n"
                   f"Подписанный файл:\n{data_file}\n")
        self._start_modify(
            "Добавление подписи",
            lambda s, d: build_addsign_cmd(self.cryptcp, cert, s, d, opts),
            sig, data_file, summary)

    def _locate_signature_to_extend(self) -> tuple[str, str] | None:
        """
        Находит файл с первой подписью: берёт выделенный (или единственный) файл
        из списка и ищет подпись рядом с ним. Если не нашлась — просит указать вручную.
        """
        data = None
        sel = self.lst.curselection()
        if len(sel) == 1:
            data = self.files[sel[0]]
        elif len(self.files) == 1:
            data = self.files[0]

        if data:
            found = find_existing_signatures(data, self.var_outdir.get().strip())
            if len(found) == 1:
                return str(found[0]), data
            if len(found) > 1:
                sig = self._pick_signature_file(
                    f"Найдено несколько подписей для «{Path(data).name}». "
                    "Выберите ту, в которую нужно добавить подпись",
                    initialdir=str(found[0].parent))
                if sig is None:
                    return None
                return sig, data
            if not messagebox.askokcancel(
                    "Подпись не найдена",
                    f"Рядом с файлом\n{data}\nне найден файл подписи "
                    "(.sig, .p7s, .sgn, .p7m).\n\nУкажите вручную файл, в который "
                    "нужно добавить подпись."):
                return None
        else:
            if not messagebox.askokcancel(
                    "Добавить подпись",
                    "Выделите в списке файлов тот, к которому нужно добавить "
                    "подпись, — программа сама найдёт рядом его первую подпись.\n\n"
                    "Сейчас укажите файл подписи вручную."):
                return None
        return self._ask_signature(
            "Выберите СУЩЕСТВУЮЩИЙ файл с первой подписью (.sig / .p7s), "
            "в который нужно добавить ещё одну")

    def _enhance(self) -> None:
        """Дополнить готовую подпись штампом времени и т.д.: -enhancef."""
        if self.busy:
            return
        opts = self._collect_options()
        if opts.cades not in TSA_REQUIRED:
            messagebox.showerror(
                "Ошибка", "Выберите в списке «Тип подписи» один из вариантов: "
                          "CAdES-T, CAdES-X Long Type 1 или CAdES-A.")
            return
        if not self._tsa_ok(opts):
            return
        sig = self._pick_signature_file("Выберите файл подписи, который нужно улучшить")
        if sig is None:
            return
        self._start_modify(
            "Улучшение подписи",
            lambda s, d: build_enhance_cmd(self.cryptcp, s, opts),
            sig, None, f"Файл подписи:\n{sig}\n")

    def _start_modify(self, title: str, make_cmd, sig: str, data_file: str | None,
                      summary: str = "") -> None:
        if not messagebox.askyesno(
                title,
                f"{summary}\nФайл подписи будет изменён.\n"
                "Перед этим программа сделает его резервную копию и вернёт её "
                "при ошибке. Продолжить?"):
            return
        self._set_busy(True, title + "…")
        threading.Thread(target=self._modify_worker, args=(title, make_cmd, sig, data_file),
                         daemon=True).start()

    def _modify_worker(self, title: str, make_cmd, sig: str, data_file: str | None) -> None:
        """Запускает команду, меняющую файл подписи; при ошибке восстанавливает его."""
        backup_dir = tempfile.mkdtemp(prefix="simplesig_")
        backup = Path(backup_dir) / Path(sig).name
        keep_backup = False
        work_dir = None
        keep_work = False
        try:
            try:
                shutil.copy2(sig, backup)
            except OSError as exc:
                self.q.put(("done", f"{title}: не удалось сделать резервную копию: {exc}", False))
                return
            self.q.put(("log", f"{title}: {sig}"))
            cwd = str(Path(data_file or sig).parent)
            work_sig = None
            if is_drive_root(cwd) or is_drive_root(str(Path(sig).parent)):
                # cryptcp не умеет работать в корне диска — берём копии во временной папке
                try:
                    work_dir = tempfile.mkdtemp(prefix="simplesig_")
                    work_sig = str(Path(work_dir) / Path(sig).name)
                    shutil.copy2(sig, work_sig)
                    work_data = None
                    if data_file:
                        work_data = str(Path(work_dir) / Path(data_file).name)
                        shutil.copy2(data_file, work_data)
                except OSError as exc:
                    self.q.put(("done", f"{title}: не удалось подготовить копии: {exc}", False))
                    return
                cmd = make_cmd(work_sig, work_data)
                cwd = work_dir
                self.q.put(("log", "   (корень диска: работаю с копией во временной папке)"))
            else:
                cmd = make_cmd(sig, data_file)
            self.q.put(("log", "   > " + mask_cmd(cmd)))
            try:
                code, out = run_tool(cmd, cwd=cwd)
            except subprocess.TimeoutExpired:
                code, out = -1, f"превышено время ожидания ({SIGN_TIMEOUT} с)"
            except OSError as exc:
                code, out = -1, f"не удалось запустить cryptcp: {exc}"
            self.q.put(("log", f"   {out or 'нет вывода'}"))
            if code == 0:
                if work_sig is not None:
                    try:
                        shutil.copy2(work_sig, sig)
                    except OSError as exc:
                        keep_work = True
                        self.q.put(("done", f"{title}: подпись обновлена, но не скопирована "
                                            f"на место ({exc}). Результат: {work_sig}", False))
                        return
                self.q.put(("done", f"{title}: готово", True))
                return
            try:
                shutil.copy2(backup, sig)
                note = "Исходный файл подписи восстановлен."
            except OSError as exc:
                keep_backup = True
                note = f"Не удалось восстановить подпись ({exc}). Копия: {backup}"
            self.q.put(("done", f"{title}: ошибка (код {code}). {note}", False))
        finally:
            if not keep_backup:
                shutil.rmtree(backup_dir, ignore_errors=True)
            if work_dir and not keep_work:
                shutil.rmtree(work_dir, ignore_errors=True)

    # ---------- очередь сообщений из потоков ----------
    def _poll(self) -> None:
        try:
            while True:
                msg = self.q.get_nowait()
                kind = msg[0]
                if kind == "log":
                    self._write(msg[1])
                elif kind == "certs":
                    _, certs, err = msg
                    self.all_certs = certs
                    self._fill_certs()
                    self._set_busy(False, f"Сертификатов: {len(self.visible_certs)}"
                                          f" (всего с ключом: {len(certs)})")
                    if err:
                        self._write(err)
                elif kind == "done":
                    _, text, success = msg
                    self._write(text)
                    self._set_busy(False, text)
                    self._remember_cert()
                    if success:
                        messagebox.showinfo(APP_NAME, text)
                    else:
                        messagebox.showwarning(APP_NAME, text + "\nПодробности — в журнале.")
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _remember_cert(self) -> None:
        cert = self._selected_cert()
        if cert:
            self.settings.set("thumb", cert.thumb)
            self.settings.save()


def offer_cryptcp_download(settings: Settings, saved_dirs: list[str],
                           certmgr: str) -> tuple[str | None, list[str]]:
    """
    cryptcp не найден: предлагает открыть официальную страницу загрузки, затем
    помогает положить скачанный файл в папку КриптоПро.
    Скачать файл автоматически нельзя: на сайте КриптоПро он выдаётся со страницы
    загрузки (возможно, после входа), поэтому файл выбирает пользователь.
    """
    arch = "cryptcp.x64.exe" if is_64bit_os() else "cryptcp.win32.exe"
    answer = messagebox.askyesnocancel(
        APP_NAME,
        "Не найдена утилита командной строки cryptcp.\n"
        "Она может называться cryptcp.exe, cryptcp.x64.exe или cryptcp.win32.exe; "
        f"для вашей Windows нужен {arch}.\n\n"
        "Файл скачивается с официального сайта КриптоПро:\n"
        f"{CRYPTCP_DOWNLOAD_URL}\n"
        "(возможно, потребуется войти на сайт). Для Windows утилита cryptcp "
        f"лицензируется отдельно, подробности: {CRYPTCP_INFO_URL}\n\n"
        "Да — открыть страницу загрузки\n"
        "Нет — файл уже скачан, указать его\n"
        "Отмена — выйти из программы")
    if answer is None:
        return None, saved_dirs
    if answer:
        webbrowser.open(CRYPTCP_DOWNLOAD_URL)
        if not messagebox.askokcancel(
                APP_NAME,
                f"Скачайте файл {arch} (или cryptcp.exe) и нажмите OK, "
                "чтобы указать его."):
            return None, saved_dirs

    downloads = Path.home() / "Downloads"
    src = filedialog.askopenfilename(
        title="Выберите скачанный файл cryptcp",
        initialdir=str(downloads) if downloads.is_dir() else None,
        filetypes=[("cryptcp", "*.exe"), ("Все файлы", "*.*")])
    if not src:
        return None, saved_dirs
    src = os.path.normpath(src)
    problem = validate_cryptcp_file(src)
    if problem:
        messagebox.showerror(APP_NAME, problem)
        return None, saved_dirs

    try:
        dest, used_fallback = install_cryptcp(src, Path(certmgr).parent, user_tool_dir())
    except OSError as exc:
        messagebox.showerror(APP_NAME, f"Не удалось скопировать файл: {exc}")
        return None, saved_dirs

    saved_dirs = [str(dest.parent)] + [d for d in saved_dirs if d != str(dest.parent)]
    settings.set("csp_dirs", saved_dirs[:12])
    settings.save()
    if used_fallback:
        messagebox.showinfo(
            APP_NAME,
            "В папку КриптоПро записать файл не удалось (нужны права администратора).\n"
            f"Он помещён сюда:\n{dest}\n\nПрограмма будет использовать эту копию. "
            "Чтобы положить файл в папку КриптоПро, запустите программу "
            "от имени администратора и повторите.")
    else:
        messagebox.showinfo(APP_NAME, f"Файл скопирован в папку КриптоПро:\n{dest}")
    return str(dest), saved_dirs


def locate_tools(settings: Settings) -> tuple[str, str] | None:
    """Находит cryptcp и certmgr; при необходимости помогает указать или скачать."""
    cp_names = cryptcp_names()
    cm_name = "certmgr.exe" if os.name == "nt" else "certmgr"
    cp_label = " / ".join(cp_names)
    saved_dirs: list[str] = [d for d in settings.get("csp_dirs", []) if isinstance(d, str)]
    cryptcp = find_tool(cp_names, saved_dirs)
    certmgr = find_tool(cm_name, saved_dirs)

    if not certmgr:
        missing = ([cp_label] if not cryptcp else []) + [cm_name]
        checked = "\n".join(str(d) for d in [*map(Path, saved_dirs), *csp_standard_dirs()])
        if messagebox.askyesno(
                APP_NAME,
                "Не найдены: " + ", ".join(missing) + ".\n\n"
                f"Проверены папки (и PATH):\n{checked}\n\n"
                "Указать папку КриптоПро вручную?"):
            folder = filedialog.askdirectory(
                title="Выберите папку, где лежат certmgr.exe и cryptcp")
            if folder:
                saved_dirs = folder_variants(os.path.normpath(folder)) + saved_dirs
                cryptcp = find_tool(cp_names, saved_dirs)
                certmgr = find_tool(cm_name, saved_dirs)
                if certmgr:
                    settings.set("csp_dirs", saved_dirs[:12])
                    settings.save()

    if certmgr and not cryptcp:
        cryptcp, saved_dirs = offer_cryptcp_download(settings, saved_dirs, certmgr)

    if not cryptcp or not certmgr:
        missing = ([cp_label] if not cryptcp else []) + ([cm_name] if not certmgr else [])
        messagebox.showerror(
            APP_NAME,
            "Не найдены: " + ", ".join(missing) + ".\n"
            "Убедитесь, что установлен КриптоПро CSP, или добавьте папку с "
            "утилитами в PATH.")
        return None
    return cryptcp, certmgr


def main() -> None:
    root = tk.Tk()
    root.withdraw()

    # Чёткий текст на HiDPI-экранах Windows
    try:
        from ctypes import windll
        windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

    tools = locate_tools(Settings())
    if tools is None:
        return
    cryptcp, certmgr = tools

    style = ttk.Style()
    for theme in ("vista", "xpnative", "clam"):
        if theme in style.theme_names():
            style.theme_use(theme)
            break

    root.title(f"Подписать файлы ЭЦП — {APP_NAME} {APP_VERSION}")
    root.minsize(860, 780)
    App(root, cryptcp, certmgr)
    root.deiconify()
    root.mainloop()


if __name__ == "__main__":
    main()
