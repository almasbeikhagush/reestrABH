"""Сервер реестра врачей: вход, регистрация и общая база.

POST /api/auth/login and /api/auth/register check bcrypt passwords and set an
HttpOnly session cookie. Page routes redirect by role.
"""
import base64
import gzip
import hashlib
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import bcrypt

from mailer import registration_bodies, send_email

ROOT = Path(__file__).resolve().parent
HTML = ROOT / "Реестр врачей РА.html"
ENV_PATH = ROOT / ".env"
USERS_PATH = ROOT / "users.json"
REGISTRY_PATH = ROOT / "registry.json"
SECURITY_PATH = ROOT / "security-log.json"
COOKIE = "reestr_session"
MAX_AGE = 8 * 60 * 60
LOGIN_ATTEMPTS = {}
IP_BLOCK_UNTIL = {}
SEC_LOCK = threading.Lock()
REG_LOCK = threading.Lock()


def load_env(path):
    env = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip().strip('"').strip("'")
    return env


ENV = load_env(ENV_PATH)
SECRET = (ENV.get("AUTH_SECRET") or "reestr-ra-auth-secret").encode()
MIN_EMAIL = (ENV.get("MINISTRY_EMAIL") or "minzdrav@minzdrav.ra").lower()
MIN_PASSWORD = ENV.get("MINISTRY_PASSWORD") or "Abkhazia2026!"


def password_ok(password):
    return len(password) >= 8 and any(ch.isalpha() for ch in password) and any(ch.isdigit() for ch in password)


def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def check_password(password, hashed):
    stored = str(hashed or "")
    if stored.startswith("$2"):
        try:
            return bcrypt.checkpw(password.encode(), stored.encode())
        except ValueError:
            return False
    return bool(stored) and stored == password


def load_users():
    if not USERS_PATH.exists():
        return []
    try:
        data = json.loads(USERS_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def save_users(users):
    USERS_PATH.write_text(json.dumps(users, ensure_ascii=False, indent=2), encoding="utf-8")


def append_security(action, email, ip, role="", ok=False):
    with SEC_LOCK:
        rows = []
        if SECURITY_PATH.exists():
            try:
                loaded = json.loads(SECURITY_PATH.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    rows = [row for row in loaded if isinstance(row, dict)]
            except (OSError, json.JSONDecodeError):
                rows = []
        nxt = max((int(row.get("id") or 0) for row in rows), default=0) + 1
        rows.append({
            "id": nxt,
            "at": int(time.time() * 1000),
            "action": action,
            "email": email,
            "ip": ip,
            "role": role or "",
            "ok": bool(ok),
        })
        SECURITY_PATH.write_text(json.dumps(rows[-2000:], ensure_ascii=False, indent=2), encoding="utf-8")


def seed():
    users = load_users()
    by_email = {u["email"]: u for u in users}
    ministry = by_email.get(MIN_EMAIL)
    if ministry:
        ministry["passwordHash"] = hash_password(MIN_PASSWORD)
        ministry["role"] = "MINISTRY"
        ministry["blocked"] = False
        ministry["fullName"] = ministry.get("fullName") or "Министерство здравоохранения"
    else:
        users.append({
            "email": MIN_EMAIL,
            "passwordHash": hash_password(MIN_PASSWORD),
            "role": "MINISTRY",
            "fullName": "Министерство здравоохранения",
            "blocked": False,
        })
    users = [u for u in users if not str(u.get("email") or "").lower().endswith("@demo.ra")]
    upsert_account(users, "admin@reestr.ra", "Admin123!", "MINISTRY", "Администратор реестра")
    upsert_account(users, "doctor@reestr.ra", "Doctor123!", "DOCTOR", "Тестовый врач")
    save_users(users)
    ensure_registry_doctor("doctor@reestr.ra", "Тестовый врач", "+7 940 000-00-01")
    return users


def upsert_account(users, email, password, role, full_name):
    found = next((u for u in users if str(u.get("email") or "").lower() == email), None)
    if found:
        found["passwordHash"] = hash_password(password)
        found["role"] = role
        found["blocked"] = False
        found["fullName"] = full_name
        found.pop("resetTokenHash", None)
        found.pop("resetTokenExp", None)
        found["mustChange"] = False
        return found
    user = {"email": email, "passwordHash": hash_password(password), "role": role, "fullName": full_name, "blocked": False, "mustChange": False}
    users.append(user)
    return user


def _take_id(registry):
    number = int(registry.get("seq") or 1)
    registry["seq"] = number + 1
    return number


def ensure_registry_doctor(email, full_name, phone):
    with REG_LOCK:
        registry = load_registry()
        if not isinstance(registry, dict):
            return
        users = registry.setdefault("users", [])
        user = next((u for u in users if str(u.get("email") or "").lower() == email), None)
        changed = False
        if not user:
            user = {
                "id": _take_id(registry),
                "email": email,
                "password": "",
                "role": "DOCTOR",
                "blocked": False,
                "createdAt": int(time.time() * 1000),
            }
            users.append(user)
            changed = True
        profiles = registry.setdefault("profiles", [])
        profile = next((p for p in profiles if p.get("userId") == user.get("id")), None)
        if not profile:
            profiles.append({
                "id": _take_id(registry),
                "userId": user["id"],
                "fullName": full_name,
                "birthYear": None,
                "phone": phone,
                "phoneWork": "",
                "address": "",
                "telegram": "",
                "whatsapp": "",
                "specialtyId": None,
                "institutionId": None,
                "status": "DRAFT",
                "rejectionReason": None,
                "submittedAt": None,
                "approvedAt": None,
                "approvedBy": None,
                "consentAt": int(time.time() * 1000),
                "category": "NONE",
                "categoryDate": None,
            })
            changed = True
        elif phone and not str(profile.get("phone") or "").strip():
            profile["phone"] = phone
            profile["fullName"] = profile.get("fullName") or full_name
            changed = True
        if not changed:
            return
        registry["rev"] = int(registry.get("rev") or 0) + 1
        REGISTRY_PATH.write_text(json.dumps(registry, ensure_ascii=False), encoding="utf-8")


def load_registry():
    if not REGISTRY_PATH.exists():
        return None
    try:
        data = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def scrub_registry(data):
    users = []
    for user in data.get("users") or []:
        if not isinstance(user, dict):
            continue
        if str(user.get("email") or "").lower().endswith("@demo.ra"):
            continue
        user["password"] = ""
        users.append(user)
    ids = {user.get("id") for user in users}
    profiles = [p for p in data.get("profiles") or [] if isinstance(p, dict) and p.get("userId") in ids]
    pids = {p.get("id") for p in profiles}
    certs = [c for c in data.get("certs") or [] if isinstance(c, dict) and c.get("profileId") in pids]
    cids = {c.get("id") for c in certs}
    data["users"] = users
    data["profiles"] = profiles
    data["certs"] = certs
    data["docs"] = [d for d in data.get("docs") or [] if isinstance(d, dict) and (d.get("profileId") in pids or d.get("certId") in cids)]
    data["notifs"] = [n for n in data.get("notifs") or [] if isinstance(n, dict) and n.get("userId") in ids]
    data["audit"] = [a for a in data.get("audit") or [] if isinstance(a, dict) and (not a.get("profileId") or a.get("profileId") in pids)]
    if not isinstance(data.get("specs"), list):
        data["specs"] = []
    if not isinstance(data.get("insts"), list):
        data["insts"] = []
    return data


def _by_id(items):
    out = {}
    for item in items or []:
        if isinstance(item, dict) and item.get("id") is not None:
            out[item.get("id")] = item
    return out


def _own_profile(data, email):
    user = next((u for u in data.get("users") or [] if str(u.get("email") or "").lower() == email), None)
    if not user:
        return None, None
    profile = next((p for p in data.get("profiles") or [] if p.get("userId") == user.get("id")), None)
    return user, profile


def redact_for_doctor(data, email):
    """Врач получает только свои контакты и свои сканы. Чужие карточки в его копии пустые."""
    user, profile = _own_profile(data, email)
    pid = profile.get("id") if profile else None
    uid = user.get("id") if user else None
    cert_ids = {c.get("id") for c in data.get("certs") or [] if c.get("profileId") == pid}
    for other in data.get("users") or []:
        if other.get("id") != uid and other.get("role") != "MINISTRY":
            other["email"] = ""
    for other in data.get("profiles") or []:
        if other.get("id") == pid:
            continue
        for key in ("phone", "phoneWork", "address", "telegram", "whatsapp"):
            other[key] = ""
        other["birthYear"] = None
    data["docs"] = [d for d in data.get("docs") or [] if (pid is not None and d.get("profileId") == pid) or (d.get("certId") in cert_ids and d.get("certId") is not None)]
    data["notes"] = []
    return data


_STATUS_NEXT = {
    "DRAFT": {"DRAFT", "PENDING"},
    "REJECTED": {"REJECTED", "PENDING"},
    "PENDING": {"PENDING"},
    "APPROVED": {"APPROVED", "PENDING", "SUSPENDED"},
    "SUSPENDED": {"SUSPENDED"},
}
_PROFILE_FIELDS = ("fullName", "birthYear", "phone", "phoneWork", "address", "telegram", "whatsapp", "specialtyId", "institutionId", "category", "categoryDate", "status", "submittedAt", "rejectionReason")


def _apply_doctor(current, incoming, email):
    """Берёт чужие записи из текущей базы и переносит только разрешённые правки врача."""
    from datetime import date
    base = json.loads(json.dumps(current))
    me, profile = _own_profile(base, email)
    incoming_me, incoming_profile = _own_profile(incoming, email)
    if not incoming_me or not incoming_profile:
        return None, "Профиль врача не найден в реестре"
    if me and profile:
        new_status = incoming_profile.get("status")
        if new_status not in _STATUS_NEXT.get(profile.get("status"), {profile.get("status")}):
            return None, "Этот статус может поставить только министерство"
        for key in _PROFILE_FIELDS:
            if key in incoming_profile:
                profile[key] = incoming_profile[key]
        if str(incoming_me.get("role") or "") != "DOCTOR" or (bool(incoming_me.get("blocked")) and not me.get("blocked")):
            return None, "Нельзя менять роль или блокировку"
        me["blocked"] = bool(incoming_me.get("blocked"))
        me["email"] = str(incoming_me.get("email") or me.get("email")).lower()
        pid = profile.get("id")
    else:
        others = [u for u in incoming.get("users") or [] if str(u.get("email") or "").lower() == email and u.get("role") == "DOCTOR"]
        if len(others) != 1:
            return None, "Нельзя добавить чужого пользователя"
        added = json.loads(json.dumps(others[0]))
        added["password"] = ""
        added["role"] = "DOCTOR"
        added["blocked"] = False
        profiles = [p for p in incoming.get("profiles") or [] if p.get("userId") == added.get("id")]
        if len(profiles) != 1 or profiles[0].get("status") not in ("DRAFT", "PENDING"):
            return None, "Новая регистрация создаёт только черновик профиля"
        base.setdefault("users", []).append(added)
        profile = json.loads(json.dumps(profiles[0]))
        if profile.get("status") != "DRAFT":
            profile["status"] = "PENDING"
        base.setdefault("profiles", []).append(profile)
        me = added
        pid = profile.get("id")
    old_certs = _by_id(base.get("certs"))
    new_certs = _by_id(incoming.get("certs"))
    today = date.today().isoformat()
    for cid, cert in list(old_certs.items()):
        if cert.get("profileId") != pid:
            continue
        nxt = new_certs.get(cid)
        if nxt is None:
            if cert.get("status") not in ("PENDING", "REJECTED"):
                return None, "Нельзя удалить сертификат, который уже в реестре"
            del old_certs[cid]
            continue
        if nxt.get("profileId") != pid:
            return None, "Нельзя перенести сертификат другому врачу"
        status = cert.get("status")
        if status == "APPROVED" and nxt.get("status") == "EXPIRED" and str(cert.get("expiryDate") or "") < today:
            cert["status"] = "EXPIRED"
        elif status == "PENDING" and nxt.get("status") in ("PENDING", "REJECTED"):
            old_certs[cid] = nxt
        elif status == nxt.get("status"):
            if status in ("PENDING", "REJECTED"):
                old_certs[cid] = nxt
        else:
            return None, "Статус сертификата меняет министерство"
    for cid, cert in new_certs.items():
        if cid in old_certs:
            continue
        if cert.get("profileId") != pid or cert.get("status") != "PENDING":
            return None, "Новый сертификат можно отправить только на проверку"
        old_certs[cid] = cert
    base["certs"] = list(old_certs.values())
    own_cert_ids = {c.get("id") for c in base["certs"] if c.get("profileId") == pid}
    kept = [d for d in base.get("docs") or [] if d.get("profileId") != pid and d.get("certId") not in own_cert_ids]
    for doc in incoming.get("docs") or []:
        if not isinstance(doc, dict):
            continue
        if doc.get("profileId") != pid and doc.get("certId") not in own_cert_ids:
            continue
        if doc.get("data") and len(str(doc.get("data"))) > 16_000_000:
            return None, "Скан больше допустимого размера"
        kept.append(doc)
    base["docs"] = kept
    old_notifs = _by_id(base.get("notifs"))
    ministry_ids = {u.get("id") for u in base.get("users") or [] if u.get("role") == "MINISTRY"}
    for note in incoming.get("notifs") or []:
        if not isinstance(note, dict):
            continue
        prev = old_notifs.get(note.get("id"))
        if prev:
            if prev.get("userId") == me.get("id") and note.get("userId") == me.get("id"):
                prev["read"] = bool(note.get("read"))
            continue
        if note.get("userId") == me.get("id") or note.get("userId") in ministry_ids:
            old_notifs[note.get("id")] = note
    base["notifs"] = list(old_notifs.values())
    old_audit = base.get("audit") or []
    seen = {a.get("id") for a in old_audit}
    for row in incoming.get("audit") or []:
        if not isinstance(row, dict) or row.get("id") in seen:
            continue
        if row.get("profileId") == pid or row.get("targetId") == pid:
            old_audit.append(row)
    base["audit"] = old_audit
    base["seq"] = max(int(base.get("seq") or 1), int(incoming.get("seq") or 1))
    return base, None


def _initial_doctor(data, email):
    """Первая запись врача не может утвердить ни его, ни выдуманных коллег."""
    data = json.loads(json.dumps(data))
    users = []
    for user in data.get("users") or []:
        if user.get("role") == "MINISTRY" or str(user.get("email") or "").lower() == email:
            user["password"] = ""
            if str(user.get("email") or "").lower() == email:
                user["role"] = "DOCTOR"
                user["blocked"] = False
            users.append(user)
    ids = {u.get("id") for u in users}
    profiles = []
    for profile in data.get("profiles") or []:
        if profile.get("userId") not in ids:
            continue
        owner = next((u for u in users if u.get("id") == profile.get("userId")), None)
        if owner and owner.get("role") == "DOCTOR":
            profile["status"] = "DRAFT"
            profile["approvedAt"] = None
            profile["approvedBy"] = None
        profiles.append(profile)
    pids = {p.get("id") for p in profiles}
    certs = []
    for cert in data.get("certs") or []:
        if cert.get("profileId") not in pids:
            continue
        if cert.get("status") == "APPROVED":
            cert["status"] = "PENDING"
            cert["submittedAt"] = None
            cert["verifiedAt"] = None
            cert["verifiedBy"] = None
        certs.append(cert)
    data["users"] = users
    data["profiles"] = profiles
    data["certs"] = certs
    data["audit"] = []
    return data


def save_registry(data, actor):
    with REG_LOCK:
        return _save_registry(data, actor)


def _save_registry(data, actor):
    if not isinstance(data, dict) or not isinstance(data.get("users"), list) or not isinstance(data.get("profiles"), list):
        return False
    current = load_registry()
    if current is not None and int(data.get("rev") or 0) != int(current.get("rev") or 0):
        return "conflict"
    if actor.get("role") != "MINISTRY":
        email = str(actor.get("email") or "").lower()
        if current is None:
            data = _initial_doctor(data, email)
        else:
            merged, err = _apply_doctor(current, data, email)
            if err:
                return err
            data = merged
        server_user = next((u for u in load_users() if u.get("email") == email), None)
        me, _profile = _own_profile(data, email)
        if me is not None and server_user is not None:
            me["mustChange"] = bool(server_user.get("mustChange"))
    scrub_registry(data)
    data["rev"] = int((current or {}).get("rev") or 0) + 1
    REGISTRY_PATH.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return data["rev"]


def public_user(user):
    return {"email": user["email"], "role": user["role"], "fullName": user.get("fullName") or "", "mustChange": bool(user.get("mustChange"))}


def sign(payload):
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    sig = hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def unsign(token):
    if not token or "." not in token:
        return None
    body, sig = token.rsplit(".", 1)
    expected = hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return None
    pad = "=" * (-len(body) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(body + pad))
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or "email" not in data:
        return None
    return data


def cookie_header(handler):
    raw = handler.headers.get("Cookie") or ""
    for part in raw.split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE:
            return value
    return ""


def current_user(handler):
    data = unsign(cookie_header(handler))
    if not data:
        return None
    return next((u for u in load_users() if u["email"] == data.get("email")), None)


def home_for(user):
    return "/ministry" if user and user["role"] == "MINISTRY" else "/dashboard"


XLSX_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
IMPORT_FIELDS = {
    "фио": "name",
    "год рождения": "year",
    "телефон": "phone",
    "email": "email",
    "специальность": "spec",
    "учреждение": "inst",
    "номер сертификата": "number",
    "дата выдачи": "issue",
    "дата истечения": "expiry",
}


def xlsx_table(blob):
    import io
    import xml.etree.ElementTree as ET
    import zipfile
    with zipfile.ZipFile(io.BytesIO(blob)) as pack:
        shared = []
        if "xl/sharedStrings.xml" in pack.namelist():
            root = ET.fromstring(pack.read("xl/sharedStrings.xml"))
            for item in root.findall(XLSX_NS + "si"):
                shared.append("".join(node.text or "" for node in item.iter(XLSX_NS + "t")))
        sheet_name = "xl/worksheets/sheet1.xml"
        if sheet_name not in pack.namelist():
            sheets = [name for name in pack.namelist() if name.startswith("xl/worksheets/sheet")]
            if not sheets:
                raise ValueError("нет листа")
            sheet_name = sheets[0]
        root = ET.fromstring(pack.read(sheet_name))
        table = []
        for row in root.findall(XLSX_NS + "sheetData/" + XLSX_NS + "row"):
            vals = []
            for cell in row.findall(XLSX_NS + "c"):
                ref = cell.get("r") or ""
                col = 0
                for ch in ref:
                    if ch.isalpha():
                        col = col * 26 + ord(ch.upper()) - 64
                    else:
                        break
                while len(vals) < max(col - 1, 0):
                    vals.append("")
                text = ""
                kind = cell.get("t")
                value = cell.find(XLSX_NS + "v")
                if value is not None and value.text:
                    text = shared[int(value.text)] if kind == "s" else value.text
                inline = cell.find(XLSX_NS + "is")
                if inline is not None:
                    text = "".join(node.text or "" for node in inline.iter(XLSX_NS + "t"))
                vals.append(text.strip())
            table.append(vals)
        return table


def parse_import_date(value):
    from datetime import date, datetime, timedelta
    raw = str(value or "").strip()
    if not raw:
        return ""
    head = raw.split("T")[0].split(" ")[0]
    for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%d/%m/%Y"):
        try:
            return datetime.strptime(head, fmt).date().isoformat()
        except ValueError:
            continue
    try:
        serial = float(raw.replace(",", "."))
    except ValueError:
        return ""
    if 20000 < serial < 80000:
        return (date(1899, 12, 30) + timedelta(days=int(serial))).isoformat()
    return ""


def temp_password():
    import secrets
    letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    return "Vr" + "".join(secrets.choice(letters) for _ in range(4)) + "".join(secrets.choice(digits) for _ in range(3)) + secrets.choice(letters)


def import_rows(blob):
    table = xlsx_table(blob)
    if not table:
        return None, "Файл пустой"
    header_at = None
    for pos, raw in enumerate(table):
        names = [str(cell or "").strip().lower().replace("ё", "е") for cell in raw]
        if "фио" in names and "email" in names:
            header_at = pos
            break
    if header_at is None:
        return None, "Не найдена строка заголовков. Скачайте шаблон и не меняйте названия колонок."
    header = [str(cell or "").strip().lower().replace("ё", "е") for cell in table[header_at]]
    index = {}
    for pos, name in enumerate(header):
        key = IMPORT_FIELDS.get(name)
        if key:
            index[key] = pos
    missing = [title for title, key in (("ФИО", "name"), ("Email", "email"), ("Специальность", "spec"), ("Номер сертификата", "number"), ("Дата выдачи", "issue"), ("Дата истечения", "expiry")) if key not in index]
    if missing:
        return None, "В шаблоне нет колонок: " + ", ".join(missing)

    def cell(row, key):
        pos = index.get(key)
        if pos is None or pos >= len(row):
            return ""
        return str(row[pos] or "").strip()

    rows = []
    for line, raw in enumerate(table[header_at + 1:], start=header_at + 2):
        if not any(str(item or "").strip() for item in raw):
            continue
        rows.append({
            "line": line,
            "name": cell(raw, "name"),
            "year": cell(raw, "year"),
            "phone": cell(raw, "phone"),
            "email": cell(raw, "email").lower(),
            "spec": cell(raw, "spec"),
            "inst": cell(raw, "inst"),
            "number": cell(raw, "number"),
            "issue": parse_import_date(cell(raw, "issue")),
            "expiry": parse_import_date(cell(raw, "expiry")),
            "issueRaw": cell(raw, "issue"),
            "expiryRaw": cell(raw, "expiry"),
        })
    return rows, None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except Exception:
            try:
                self.send_json(500, {"error": "Не удалось выполнить действие. Повторите ещё раз."})
            except Exception:
                pass
    def log_message(self, fmt, *args):
        print("[%s] %s" % (self.log_date_time_string(), fmt % args))

    def send_json(self, code, payload, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for item in extra_headers or []:
            self.send_header(*item)
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, location, extra_headers=None):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        for item in extra_headers or []:
            self.send_header(*item)
        self.end_headers()

    def wants_form(self):
        return "application/x-www-form-urlencoded" in (self.headers.get("Content-Type") or "").lower()

    def finish_auth(self, user, location):
        cookie = self.session_cookie(user)
        if self.wants_form():
            self.redirect(location, [cookie])
            return
        self.send_json(200, public_user(user), [cookie])

    def session_cookie(self, user):
        token = sign({"email": user["email"], "role": user["role"]})
        return ("Set-Cookie", f"{COOKIE}={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={MAX_AGE}")

    def clear_cookie(self):
        return ("Set-Cookie", f"{COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0")

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if self.wants_form():
            parsed = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
            return {key: (values[-1] if values else "") for key, values in parsed.items()}
        try:
            data = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            return None
        return data if isinstance(data, dict) else None

    def send_html(self):
        body = HTML.read_bytes()
        if "gzip" in (self.headers.get("Accept-Encoding") or ""):
            body = gzip.compress(body)
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
        else:
            self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def do_GET(self):
        path = urlparse(self.path).path
        user = current_user(self)
        if path == "/api/auth/session":
            if not user:
                self.send_json(401, {"error": "Нет сессии"})
                return
            self.send_json(200, public_user(user))
            return
        if path == "/" and user:
            self.redirect(home_for(user))
            return
        if path in ("/login", "/register") and user:
            self.redirect(home_for(user))
            return
        if path == "/ministry" or path.startswith("/ministry/"):
            if not user:
                self.redirect("/login?msg=auth")
                return
            if user["role"] != "MINISTRY":
                self.redirect("/dashboard")
                return
        if path == "/dashboard":
            if not user:
                self.redirect("/login?msg=auth")
                return
            if user["role"] == "MINISTRY":
                self.redirect("/ministry")
                return
        if path == "/api/registry":
            if not user:
                self.send_json(401, {"error": "Нет сессии"})
                return
            data = load_registry()
            if data is None:
                self.send_json(404, {"error": "Реестр ещё не создан"})
                return
            payload = scrub_registry(json.loads(json.dumps(data)))
            if user["role"] != "MINISTRY":
                redact_for_doctor(payload, user["email"])
            self.send_json(200, payload)
            return
        if path == "/api/security-log":
            if not user:
                self.send_json(401, {"error": "Нет сессии"})
                return
            if user["role"] != "MINISTRY":
                self.send_json(403, {"error": "Журнал безопасности доступен только министерству"})
                return
            rows = []
            if SECURITY_PATH.exists():
                try:
                    loaded = json.loads(SECURITY_PATH.read_text(encoding="utf-8"))
                    if isinstance(loaded, list):
                        rows = loaded
                except (OSError, json.JSONDecodeError):
                    rows = []
            self.send_json(200, {"events": rows[-500:]})
            return
        if path.startswith("/api/"):
            self.send_json(404, {"error": "Не найдено"})
            return
        self.send_html()

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/auth/logout":
            self.send_json(200, {"ok": True}, [self.clear_cookie()])
            return
        data = self.read_json()
        if data is None:
            self.send_json(400, {"error": "Некорректный запрос"})
            return
        if path in ("/api/auth/login", "/login"):
            self.login(data)
            return
        if path == "/api/ministry/import":
            self.import_doctors(data)
            return
        if path == "/api/ministry/archive":
            self.archive_profile(data)
            return
        if path in ("/api/auth/register", "/register"):
            self.register(data)
            return
        if path == "/api/auth/set-password":
            self.set_password(data)
            return
        if path == "/api/auth/rename-email":
            self.rename_email(data)
            return
        if path == "/api/auth/block":
            self.block_user(data)
            return
        if path == "/api/auth/forgot":
            self.forgot_password(data)
            return
        if path == "/api/auth/reset-password":
            self.reset_password(data)
            return
        if path == "/api/public/check":
            self.public_check(data)
            return
        self.send_json(404, {"error": "Не найдено"})

    def do_PUT(self):
        path = urlparse(self.path).path
        if path != "/api/registry":
            self.send_json(404, {"error": "Не найдено"})
            return
        if not current_user(self):
            self.send_json(401, {"error": "Нет сессии"})
            return
        actor = current_user(self)
        data = self.read_json()
        result = save_registry(data if isinstance(data, dict) else {}, actor)
        if result == "conflict":
            self.send_json(409, {"error": "Реестр уже изменил другой сотрудник. Обновите страницу и повторите действие."})
            return
        if isinstance(result, str):
            self.send_json(403, {"error": result})
            return
        if result is False:
            self.send_json(400, {"error": "Некорректные данные реестра"})
            return
        self.send_json(200, {"ok": True, "rev": result})

    def public_check(self, data):
        from datetime import date
        raw = str(data.get("q") or "").strip()
        q = raw.lower().replace("ё", "е")
        digits = "".join(ch for ch in raw if ch.isdigit())
        if len(q) < 3 and len(digits) < 3:
            self.send_json(400, {"error": "Введите не меньше 3 символов: номер сертификата, ФИО или телефон."})
            return
        db = scrub_registry(load_registry() or {})
        specs = {s.get("id"): s.get("name") or "" for s in db.get("specs") or [] if isinstance(s, dict)}
        insts = {s.get("id"): s.get("name") or "" for s in db.get("insts") or [] if isinstance(s, dict)}
        hits = []
        today = date.today()
        for profile in db.get("profiles") or []:
            if profile.get("isArchived") or profile.get("status") not in ("APPROVED", "SUSPENDED"):
                continue
            certs = [c for c in db.get("certs") or [] if c.get("profileId") == profile.get("id")]
            name = str(profile.get("fullName") or "")
            phones = "".join(ch for ch in (str(profile.get("phone") or "") + str(profile.get("phoneWork") or "")) if ch.isdigit())
            numbers = [str(c.get("number") or "") for c in certs]
            blob = name.lower().replace("ё", "е")
            if q not in blob and not any(q in n.lower().replace("ё", "е") for n in numbers) and not (len(digits) >= 3 and digits in phones):
                continue
            verified = [c for c in certs if c.get("status") in ("APPROVED", "EXPIRED")]
            current = max(verified, key=lambda c: c.get("expiryDate") or "", default=None)
            revoked = [c for c in certs if c.get("status") == "REVOKED"]
            rev = max(revoked, key=lambda c: c.get("expiryDate") or "", default=None)
            use = rev if rev and (not current or (rev.get("expiryDate") or "") >= (current.get("expiryDate") or "")) else current
            status = "none"
            days = 0
            if use and use.get("status") == "REVOKED":
                status = "revoked"
            elif use and use.get("expiryDate"):
                try:
                    days = (date.fromisoformat(use["expiryDate"]) - today).days
                except ValueError:
                    days = 0
                status = "expired" if days < 0 else "expiring" if days <= 90 else "valid"
            hits.append({
                "id": profile.get("id"),
                "fullName": name,
                "specialty": specs.get(profile.get("specialtyId")) or "",
                "institution": insts.get(profile.get("institutionId")) or "",
                "profileStatus": profile.get("status"),
                "certNumber": (use or {}).get("number") or "",
                "certExpiry": (use or {}).get("expiryDate") or "",
                "certStatus": status,
                "days": days,
            })
        self.send_json(200, {"hits": hits})

    def login(self, data):
        email = str(data.get("email") or "").strip().lower()
        password = str(data.get("password") or "")
        if not email or not password:
            self.send_json(400, {"error": "Заполните все поля"})
            return
        ip = self.client_address[0]
        now = time.time()
        blocked_until = IP_BLOCK_UNTIL.get(ip, 0)
        if now < blocked_until:
            append_security("LOGIN_FAILED", email, ip, ok=False)
            self.send_json(429, {"error": "Слишком много неудачных попыток. Этот адрес заблокирован на 15 минут."})
            return
        recent = [t for t in LOGIN_ATTEMPTS.get(ip, []) if now - t < 600]
        users = load_users()
        user = next((u for u in users if u["email"] == email), None)
        stored = str((user or {}).get("passwordHash") or "")
        legacy = bool(user) and bool(stored) and not stored.startswith("$2")
        if not user or not check_password(password, stored):
            recent.append(now)
            LOGIN_ATTEMPTS[ip] = recent
            append_security("LOGIN_FAILED", email, ip, ok=False)
            if len(recent) > 5:
                IP_BLOCK_UNTIL[ip] = now + 15 * 60
                LOGIN_ATTEMPTS.pop(ip, None)
                self.send_json(429, {"error": "Слишком много неудачных попыток. Этот адрес заблокирован на 15 минут."})
                return
            self.send_json(401, {"error": "Неверный email или пароль"})
            return
        LOGIN_ATTEMPTS.pop(ip, None)
        IP_BLOCK_UNTIL.pop(ip, None)
        if legacy:
            user["passwordHash"] = hash_password(password)
            save_users(users)
        if user.get("blocked"):
            append_security("LOGIN_FAILED", email, ip, user.get("role") or "", ok=False)
            self.send_json(403, {"error": "Аккаунт заблокирован. Обратитесь в министерство здравоохранения."})
            return
        append_security("LOGIN_SUCCESS", email, ip, user.get("role") or "", ok=True)
        self.finish_auth(user, home_for(user))

    def require_user(self):
        user = current_user(self)
        if not user:
            self.send_json(401, {"error": "Нет сессии"})
            return None
        if user.get("blocked"):
            self.send_json(403, {"error": "Аккаунт заблокирован. Обратитесь в министерство здравоохранения."})
            return None
        return user

    def set_password(self, data):
        actor = self.require_user()
        if not actor:
            return
        email = str(data.get("email") or actor["email"]).strip().lower()
        password = str(data.get("password") or "")
        if actor["role"] != "MINISTRY" and email != actor["email"]:
            self.send_json(403, {"error": "Нельзя менять чужой пароль"})
            return
        if not password_ok(password):
            self.send_json(400, {"error": "Пароль — не менее 8 символов, нужны буквы и цифры"})
            return
        users = load_users()
        user = next((u for u in users if u["email"] == email), None)
        if not user:
            self.send_json(404, {"error": "Пользователь не найден на сервере"})
            return
        user["passwordHash"] = hash_password(password)
        user["mustChange"] = actor["role"] == "MINISTRY" and email != actor["email"]
        user.pop("resetTokenHash", None)
        user.pop("resetTokenExp", None)
        save_users(users)
        append_security("PASSWORD_CHANGED", user["email"], self.client_address[0], user.get("role") or "", ok=True)
        self.send_json(200, {"ok": True})

    def rename_email(self, data):
        actor = self.require_user()
        if not actor:
            return
        nxt = str(data.get("nextEmail") or "").strip().lower()
        if "@" not in nxt or "." not in nxt.split("@")[-1]:
            self.send_json(400, {"error": "Некорректный email"})
            return
        users = load_users()
        user = next((u for u in users if u["email"] == actor["email"]), None)
        if not user:
            self.send_json(404, {"error": "Пользователь не найден на сервере"})
            return
        if any(u["email"] == nxt and u is not user for u in users):
            self.send_json(409, {"error": "Этот email уже зарегистрирован"})
            return
        user["email"] = nxt
        save_users(users)
        self.send_json(200, public_user(user), [self.session_cookie(user)])

    def block_user(self, data):
        actor = self.require_user()
        if not actor or actor["role"] != "MINISTRY":
            if actor:
                self.send_json(403, {"error": "Блокировать может только министерство"})
            return
        email = str(data.get("email") or "").strip().lower()
        users = load_users()
        user = next((u for u in users if u["email"] == email), None)
        if not user:
            self.send_json(404, {"error": "Пользователь не найден на сервере"})
            return
        if user["role"] == "MINISTRY":
            self.send_json(400, {"error": "Аккаунт министерства здесь не блокируется"})
            return
        user["blocked"] = bool(data.get("blocked"))
        save_users(users)
        self.send_json(200, {"ok": True, "blocked": user["blocked"]})

    def forgot_password(self, data):
        import secrets
        email = str(data.get("email") or "").strip().lower()
        ip = self.client_address[0]
        now = time.time()
        recent = [t for t in LOGIN_ATTEMPTS.get("forgot:" + ip, []) if now - t < 600]
        if len(recent) >= 5:
            self.send_json(429, {"error": "Слишком много запросов. Попробуйте позже."})
            return
        recent.append(now)
        LOGIN_ATTEMPTS["forgot:" + ip] = recent
        users = load_users()
        user = next((u for u in users if u.get("email") == email and u.get("role") == "DOCTOR" and not u.get("blocked")), None)
        if user:
            token = secrets.token_urlsafe(32)
            user["resetTokenHash"] = hashlib.sha256(token.encode()).hexdigest()
            user["resetTokenExp"] = now + 3600
            save_users(users)
            env_site = ENV.get("SITE_URL") or f"http://127.0.0.1:{os.environ.get('PORT') or 8765}"
            link = env_site.rstrip("/") + "/reset?token=" + token
            text = (
                f"Здравствуйте!\n\nЧтобы задать новый пароль, откройте ссылку в течение часа:\n{link}\n\n"
                "Если вы не запрашивали сброс, это письмо можно не учитывать. Старый пароль перестанет действовать только после сохранения нового.\n\n"
                "Министерство здравоохранения Республики Абхазия"
            )
            html = (
                "<div style='background:#121212;color:#f2f2f2;font-family:Segoe UI,Arial,sans-serif;padding:24px'>"
                "<p>Здравствуйте!</p><p>Чтобы задать новый пароль, откройте ссылку. Она действует один час.</p>"
                f"<p><a href='{link}' style='color:#00c2b2'>{link}</a></p>"
                "<p>Старый пароль перестанет действовать после сохранения нового.</p></div>"
            )
            try:
                send_email(email, "Сброс пароля в реестре врачей", html, text)
            except Exception:
                self.send_json(500, {"error": "Не удалось отправить письмо. Обратитесь в министерство."})
                return
            append_security("PASSWORD_RESET_REQUEST", email, ip, "DOCTOR", ok=True)
        self.send_json(200, {"ok": True, "message": "Если такой email зарегистрирован, на него отправлена ссылка для сброса пароля. Она действует 1 час."})

    def reset_password(self, data):
        token = str(data.get("token") or "")
        password = str(data.get("password") or "")
        confirm = str(data.get("confirm") or password)
        if not password_ok(password):
            self.send_json(400, {"error": "Пароль — не менее 8 символов, нужны буквы и цифры"})
            return
        if password != confirm:
            self.send_json(400, {"error": "Пароли не совпадают"})
            return
        digest = hashlib.sha256(token.encode()).hexdigest()
        users = load_users()
        now = time.time()
        user = next((u for u in users if u.get("resetTokenHash") == digest), None)
        if not user or float(user.get("resetTokenExp") or 0) < now:
            self.send_json(400, {"error": "Ссылка недействительна или её срок истёк. Запросите сброс ещё раз."})
            return
        user["passwordHash"] = hash_password(password)
        user["mustChange"] = False
        user.pop("resetTokenHash", None)
        user.pop("resetTokenExp", None)
        save_users(users)
        append_security("PASSWORD_CHANGED", user["email"], self.client_address[0], user.get("role") or "", ok=True)
        self.send_json(200, {"ok": True})

    def import_doctors(self, data):
        from datetime import date
        actor = self.require_user()
        if not actor or actor.get("role") != "MINISTRY":
            if actor:
                self.send_json(403, {"error": "Импорт доступен только министерству"})
            return
        raw = data.get("file") or ""
        try:
            blob = base64.b64decode(raw)
        except (ValueError, TypeError):
            self.send_json(400, {"error": "Файл повреждён"})
            return
        if not blob or len(blob) > 5_000_000:
            self.send_json(400, {"error": "Нужен файл Excel до 5 МБ"})
            return
        try:
            rows, err = import_rows(blob)
        except Exception:
            self.send_json(400, {"error": "Не удалось прочитать Excel. Скачайте шаблон и сохраните его как .xlsx"})
            return
        if err:
            self.send_json(400, {"error": err})
            return
        create_missing = bool(data.get("createMissing"))
        apply = bool(data.get("apply"))
        with REG_LOCK:
            registry = load_registry() or {"rev": 0, "seq": 1, "users": [], "profiles": [], "certs": [], "docs": [], "specs": [], "insts": [], "notifs": [], "audit": [], "notes": []}
            users = load_users()
            preview = self._import_plan(registry, users, rows, create_missing)
            if not apply:
                self.send_json(200, {"preview": preview})
                return
            created = []
            ready = [row for row in preview if row.get("ok")]
            if not ready:
                self.send_json(400, {"error": "Нет строк, которые можно импортировать", "preview": preview})
                return
            ministry = next((u for u in registry.get("users") or [] if u.get("role") == "MINISTRY"), None)
            author = ministry.get("id") if ministry else 1
            now_ms = int(time.time() * 1000)
            today = date.today().isoformat()
            made_specs = {}
            made_insts = {}
            for row in ready:
                if row.get("newSpec"):
                    if row["spec"] in made_specs:
                        row["specId"] = made_specs[row["spec"]]
                        row["newSpec"] = False
                if row.get("newInst"):
                    if row["inst"] in made_insts:
                        row["instId"] = made_insts[row["inst"]]
                        row["newInst"] = False
                if row.get("newSpec"):
                    sid = int(registry.get("seq") or 1)
                    registry["seq"] = sid + 1
                    registry.setdefault("specs", []).append({"id": sid, "name": row["spec"], "active": True})
                    row["specId"] = sid
                    made_specs[row["spec"]] = sid
                    registry.setdefault("audit", []).append({"id": registry["seq"], "actor": author, "targetType": "Specialty", "targetId": sid, "profileId": None, "action": "CREATE", "details": f"Импорт: добавлена специальность «{row['spec']}»", "at": now_ms})
                    registry["seq"] += 1
                if row.get("newInst"):
                    iid = int(registry.get("seq") or 1)
                    registry["seq"] = iid + 1
                    registry.setdefault("insts", []).append({"id": iid, "name": row["inst"], "active": True})
                    row["instId"] = iid
                    made_insts[row["inst"]] = iid
                    registry.setdefault("audit", []).append({"id": registry["seq"], "actor": author, "targetType": "Institution", "targetId": iid, "profileId": None, "action": "CREATE", "details": f"Импорт: добавлено учреждение «{row['inst']}»", "at": now_ms})
                    registry["seq"] += 1
                password = temp_password()
                uid = int(registry.get("seq") or 1)
                registry["seq"] = uid + 1
                registry.setdefault("users", []).append({"id": uid, "email": row["email"], "password": "", "role": "DOCTOR", "blocked": False, "mustChange": True, "createdAt": now_ms})
                users.append({"email": row["email"], "role": "DOCTOR", "fullName": row["name"], "passwordHash": hash_password(password), "mustChange": True, "blocked": False})
                pid = int(registry.get("seq") or 1)
                registry["seq"] = pid + 1
                expired = row["expiry"] < today
                registry.setdefault("profiles", []).append({
                    "id": pid, "userId": uid, "fullName": row["name"], "birthYear": row.get("year") or None, "phone": row.get("phone") or "",
                    "phoneWork": "", "address": "", "telegram": "", "whatsapp": "", "specialtyId": row["specId"], "institutionId": row.get("instId"),
                    "status": "SUSPENDED" if expired else "APPROVED", "rejectionReason": None, "submittedAt": now_ms, "approvedAt": now_ms, "approvedBy": author,
                    "consentAt": None, "category": "NONE", "categoryDate": None, "suspensionReason": "Сертификат уже истёк на момент импорта" if expired else None,
                })
                cid = int(registry.get("seq") or 1)
                registry["seq"] = cid + 1
                registry.setdefault("certs", []).append({
                    "id": cid, "profileId": pid, "number": row["number"], "issueDate": row["issue"], "expiryDate": row["expiry"], "specialtyId": row["specId"],
                    "status": "EXPIRED" if expired else "APPROVED", "submittedAt": now_ms, "verifiedAt": now_ms, "verifiedBy": author, "rejectionReason": None,
                })
                registry.setdefault("audit", []).append({"id": registry["seq"], "actor": author, "targetType": "DoctorProfile", "targetId": pid, "profileId": pid, "action": "CREATE", "details": f"Импорт из Excel: {row['name']}, {row['email']}, сертификат № {row['number']}. Временный пароль выдан, при входе нужна смена.", "at": now_ms})
                registry["seq"] += 1
                created.append({"fullName": row["name"], "email": row["email"], "password": password, "specialty": row["spec"], "number": row["number"]})
            registry["rev"] = int(registry.get("rev") or 0) + 1
            REGISTRY_PATH.write_text(json.dumps(registry, ensure_ascii=False), encoding="utf-8")
            save_users(users)
        self.send_json(200, {"created": created, "preview": preview, "skipped": [row for row in preview if not row.get("ok")]})

    def _import_plan(self, registry, users, rows, create_missing):
        from datetime import date
        known_email = {str(u.get("email") or "").lower() for u in users}
        known_cert = {str(c.get("number") or "").strip().lower() for c in registry.get("certs") or [] if c.get("status") != "REJECTED"}
        specs = {str(s.get("name") or "").strip().lower().replace("ё", "е"): s for s in registry.get("specs") or []}
        insts = {str(s.get("name") or "").strip().lower().replace("ё", "е"): s for s in registry.get("insts") or []}
        seen_email = set()
        seen_cert = set()
        planned = []
        for row in rows:
            problems = []
            year = None
            if row["year"]:
                if row["year"].isdigit() and 1930 <= int(row["year"]) <= date.today().year - 18:
                    year = int(row["year"])
                else:
                    problems.append("Год рождения некорректный")
            if len(row["name"]) < 5:
                problems.append("Укажите ФИО полностью")
            digits = "".join(ch for ch in row["phone"] if ch.isdigit())
            if not row["phone"]:
                problems.append("Укажите телефон")
            elif any(ch not in "+0123456789 -()" for ch in row["phone"]) or len(digits) < 10:
                problems.append("Укажите телефон полностью: не меньше 10 цифр")
            if "@" not in row["email"] or "." not in row["email"].split("@")[-1]:
                problems.append("Некорректный email")
            elif row["email"] in known_email or row["email"] in seen_email:
                problems.append("Такой email уже есть")
            if len(row["number"]) < 3:
                problems.append("Укажите номер сертификата")
            elif row["number"].lower() in known_cert or row["number"].lower() in seen_cert:
                problems.append("Такой номер сертификата уже есть")
            if not row["issue"]:
                problems.append("Дата выдачи не читается")
            if not row["expiry"]:
                problems.append("Дата истечения не читается")
            elif row["issue"] and row["expiry"] <= row["issue"]:
                problems.append("Дата истечения должна быть позже даты выдачи")
            spec_key = row["spec"].lower().replace("ё", "е")
            spec = specs.get(spec_key)
            new_spec = False
            if not row["spec"]:
                problems.append("Укажите специальность")
            elif not spec:
                if create_missing:
                    new_spec = True
                else:
                    problems.append("Специальности нет в справочнике")
            inst = None
            new_inst = False
            if row["inst"]:
                inst = insts.get(row["inst"].lower().replace("ё", "е"))
                if not inst:
                    if create_missing:
                        new_inst = True
                    else:
                        problems.append("Учреждения нет в справочнике")
            item = {**row, "year": year, "ok": not problems, "problems": problems, "newSpec": new_spec, "newInst": new_inst, "specId": spec.get("id") if spec else None, "instId": inst.get("id") if inst else None}
            if item["ok"]:
                seen_email.add(row["email"])
                seen_cert.add(row["number"].lower())
                if new_spec:
                    specs[spec_key] = {"id": None, "name": row["spec"]}
                if new_inst:
                    insts[row["inst"].lower().replace("ё", "е")] = {"id": None, "name": row["inst"]}
            planned.append(item)
        return planned

    def archive_profile(self, data):
        actor = self.require_user()
        if not actor or actor.get("role") != "MINISTRY":
            if actor:
                self.send_json(403, {"error": "Архив доступен только министерству"})
            return
        try:
            pid = int(data.get("profileId"))
        except (TypeError, ValueError):
            self.send_json(400, {"error": "Не указан врач"})
            return
        archived = bool(data.get("archived"))
        with REG_LOCK:
            registry = load_registry()
            if not registry:
                self.send_json(404, {"error": "Реестр ещё не создан"})
                return
            profile = next((p for p in registry.get("profiles") or [] if p.get("id") == pid), None)
            if not profile:
                self.send_json(404, {"error": "Врач не найден"})
                return
            user = next((u for u in registry.get("users") or [] if u.get("id") == profile.get("userId")), None)
            accounts = load_users()
            now_ms = int(time.time() * 1000)
            message = "Врач отправлен в архив. Его email снова можно использовать при регистрации." if archived else "Врач возвращён в реестр."
            if user and not user.get("noLogin"):
                email = str(user.get("email") or "").lower()
                account = next((a for a in accounts if str(a.get("email") or "").lower() == email), None)
                if archived and email and not email.endswith("@reestr.ra"):
                    user["originalEmail"] = email
                    freed = f"archived.{pid}.{now_ms}@reestr.ra"
                    user["email"] = freed
                    if account:
                        account["originalEmail"] = email
                        account["email"] = freed
                elif not archived:
                    original = str(user.get("originalEmail") or (account or {}).get("originalEmail") or "").lower()
                    taken = original and any(str(a.get("email") or "").lower() == original for a in accounts)
                    if original and taken:
                        message = "Врач возвращён в реестр. Прежний email уже занят новым аккаунтом."
                    elif original:
                        user["email"] = original
                        user.pop("originalEmail", None)
                        if account:
                            account["email"] = original
                            account.pop("originalEmail", None)
                        message = "Врач возвращён в реестр. Прежний email снова принадлежит ему."
            profile["isArchived"] = archived
            profile["archivedAt"] = now_ms if archived else None
            if user:
                user["isArchived"] = archived
                user["archivedAt"] = now_ms if archived else None
            aid = int(registry.get("seq") or 1)
            registry["seq"] = aid + 1
            registry.setdefault("audit", []).append({
                "id": aid, "actor": next((u.get("id") for u in registry.get("users") or [] if u.get("role") == "MINISTRY"), None),
                "targetType": "DoctorProfile", "targetId": pid, "profileId": pid,
                "action": "ARCHIVE" if archived else "RESTORE",
                "details": ("Отправлен в архив: " if archived else "Возвращён из архива: ") + str(profile.get("fullName") or ""),
                "at": now_ms,
            })
            registry["rev"] = int(registry.get("rev") or 0) + 1
            REGISTRY_PATH.write_text(json.dumps(registry, ensure_ascii=False), encoding="utf-8")
            save_users(accounts)
        self.send_json(200, {"ok": True, "message": message})

    def register(self, data):
        company = str(data.get("company") or "").strip().lower()
        if "http://" in company or "https://" in company:
            self.send_json(400, {"error": "Не удалось зарегистрироваться"})
            return
        full_name = str(data.get("fullName") or "").strip()
        email = str(data.get("email") or "").strip().lower()
        phone = str(data.get("phone") or "").strip()
        password = str(data.get("password") or "")
        confirm = str(data.get("confirm") or "")
        if not data.get("consent"):
            self.send_json(400, {"error": "Нужно согласие на обработку персональных данных"})
            return
        if len(full_name) < 5:
            self.send_json(400, {"error": "Укажите ФИО полностью"})
            return
        if "@" not in email or "." not in email.split("@")[-1]:
            self.send_json(400, {"error": "Некорректный email"})
            return
        phone_digits = "".join(ch for ch in phone if ch.isdigit())
        if not phone or any(ch not in "+0123456789 -()" for ch in phone) or len(phone_digits) < 10:
            self.send_json(400, {"error": "Укажите телефон полностью: не меньше 10 цифр"})
            return
        if not password_ok(password):
            self.send_json(400, {"error": "Пароль — не менее 8 символов, нужны буквы и цифры"})
            return
        if password != confirm:
            self.send_json(400, {"error": "Пароли не совпадают"})
            return
        users = load_users()
        if any(u["email"] == email for u in users):
            self.send_json(409, {"error": "Пользователь с таким email уже существует. Войдите или используйте другой email"})
            return
        user = {"email": email, "passwordHash": hash_password(password), "role": "DOCTOR", "fullName": full_name, "blocked": False, "mustChange": False}
        users.append(user)
        save_users(users)
        ensure_registry_doctor(email, full_name, phone)
        site = (ENV.get("SITE_URL") or f"http://127.0.0.1:{os.environ.get('PORT') or 8765}").rstrip("/")
        text, html = registration_bodies(full_name, email, site + "/login")
        try:
            send_email(email, "Регистрация в реестре врачей подтверждена", html, text)
        except Exception:
            print("Не удалось отправить письмо о регистрации", flush=True)
        self.finish_auth(user, "/dashboard")


def main():
    seed()
    port = int(os.environ.get("PORT", "8765"))
    host = os.environ.get("HOST") or ("0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
    print("Реестр врачей — сервер авторизации", flush=True)
    print(f"Вход:  http://{host}:{port}/login", flush=True)
    print(f"MINISTRY email:    {MIN_EMAIL}", flush=True)
    print(f"MINISTRY password: {MIN_PASSWORD}", flush=True)
    print("Проверка входа:", flush=True)
    print("  Министр  admin@reestr.ra   пароль Admin123!", flush=True)
    print("  Врач     doctor@reestr.ra  пароль Doctor123!", flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
