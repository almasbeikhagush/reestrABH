"""Письма реестра. Без SMTP текст уходит в консоль сервера."""
import smtplib
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def load_env(path=None):
    env = {}
    file = path or (ROOT / ".env")
    if file.exists():
        for line in file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip().strip('"').strip("'")
    return env


def send_email(to, subject, html, text):
    env = load_env()
    host = env.get("SMTP_HOST") or ""
    print("--- ПИСЬМО ---", flush=True)
    print(f"Кому: {to}", flush=True)
    print(f"Тема: {subject}", flush=True)
    print(text, flush=True)
    if not host:
        print("SMTP не настроен: письмо показано только в консоли.", flush=True)
        print("--- КОНЕЦ ПИСЬМА ---", flush=True)
        return "console"
    port = int(env.get("SMTP_PORT") or 587)
    user = env.get("SMTP_USER") or ""
    password = env.get("SMTP_PASSWORD") or ""
    sender = env.get("SMTP_FROM") or user or "reestr@minzdrav.ra"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = to
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    with smtplib.SMTP(host, port, timeout=20) as smtp:
        smtp.starttls()
        if user:
            smtp.login(user, password)
        smtp.send_message(msg)
    print("Письмо отправлено через SMTP.", flush=True)
    print("--- КОНЕЦ ПИСЬМА ---", flush=True)
    return "smtp"


def registration_bodies(name, email, link):
    text = (
        f"Здравствуйте, {name}!\n\n"
        "Вы зарегистрированы в реестре врачей Министерства здравоохранения Республики Абхазия.\n"
        f"Email для входа: {email}\n"
        "Пароль — тот, который вы указали при регистрации. В письме его нет.\n\n"
        "В кабинете заполните профиль, загрузите скан сертификата и отправьте заявку на проверку.\n"
        f"Вход: {link}\n\n"
        "Министерство здравоохранения Республики Абхазия"
    )
    html = f"""<!doctype html><html><body style="margin:0;background:#121212;color:#f2f2f2;font-family:Segoe UI,Arial,sans-serif">
<div style="max-width:560px;margin:0 auto;padding:28px 20px">
<div style="font-size:13px;letter-spacing:.04em;color:#00c2b2">МИНИСТЕРСТВО ЗДРАВООХРАНЕНИЯ РЕСПУБЛИКИ АБХАЗИЯ</div>
<h1 style="font-size:22px;margin:12px 0">Регистрация подтверждена</h1>
<p>Здравствуйте, {name}!</p>
<p>Вы зарегистрированы в реестре врачей. Email для входа: <b>{email}</b>. Пароль в письме не отправляется: используйте тот, который указали при регистрации.</p>
<p>В кабинете заполните профиль, загрузите скан сертификата и отправьте заявку на проверку.</p>
<p><a href="{link}" style="color:#00c2b2">{link}</a></p>
</div></body></html>"""
    return text, html


def reminder_bodies(name, specialty, expiry, days, link):
    shown = expiry
    if len(expiry) >= 10 and expiry[4] == "-":
        shown = f"{expiry[8:10]}.{expiry[5:7]}.{expiry[0:4]}"
    if days < 0:
        when = f"истёк {shown}"
        lead = "Срок действия сертификата уже прошёл."
    elif days <= 7:
        when = f"истекает {shown}"
        lead = "Критический срок! Сертификат истекает через неделю. Если вы не продлите его, вы будете исключены из реестра."
    elif days <= 30:
        when = f"истекает {shown}"
        lead = "Внимание! Осталось 30 дней. Загрузите новый скан."
    else:
        when = f"истекает {shown}"
        lead = f"Напоминаем, что срок действия вашего сертификата истекает {shown}. Пожалуйста, начните процедуру продления."
    spec = specialty or "не указана"
    text = (
        f"Уважаемый {name}!\n\n"
        f"{lead}\n"
        f"Ваш сертификат по специальности «{spec}» {when}.\n"
        f"Пожалуйста, загрузите новый скан в личном кабинете: {link}\n\n"
        "Министерство здравоохранения Республики Абхазия"
    )
    html = f"""<!doctype html><html><body style="margin:0;background:#121212;color:#f2f2f2;font-family:Segoe UI,Arial,sans-serif">
<div style="max-width:560px;margin:0 auto;padding:28px 20px">
<div style="font-size:13px;letter-spacing:.04em;color:#00c2b2">МИНИСТЕРСТВО ЗДРАВООХРАНЕНИЯ РЕСПУБЛИКИ АБХАЗИЯ</div>
<h1 style="font-size:22px;margin:12px 0">Реестр врачей</h1>
<div style="background:#2b2b2b;border:1px solid #3f3f3f;border-radius:10px;padding:18px 20px">
<p style="margin:0 0 12px">Уважаемый {name}!</p>
<p style="margin:0 0 12px">{lead}</p>
<p style="margin:0 0 12px">Ваш сертификат по специальности <b>{spec}</b> {when}.</p>
<p style="margin:0 0 16px">Пожалуйста, загрузите новый скан в личном кабинете.</p>
<a href="{link}" style="display:inline-block;background:#00c2b2;color:#121212;text-decoration:none;font-weight:700;padding:10px 16px;border-radius:8px">Открыть личный кабинет</a>
</div>
</div></body></html>"""
    return text, html
