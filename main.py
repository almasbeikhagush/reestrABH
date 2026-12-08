"""Запуск реестра врачей Минздрава РА.

Страницы отдаёт server.py. Отдельных FastAPI, Jinja2 и SQLite здесь нет:
интерфейс — один HTML-файл, данные — registry.json и users.json.
"""
import server
from init_test_users import main as create_test_users
from server import main


def ensure_test_users():
    try:
        emails = {str(user.get("email") or "").lower() for user in server.load_users()}
        if "admin@reestr.ra" in emails:
            print("Тестовый министр уже есть, создание пропущено", flush=True)
            return
        create_test_users()
    except (Exception, SystemExit) as exc:
        print("Тестовые учётки пропущены:", exc, flush=True)


if __name__ == "__main__":
    ensure_test_users()
    main()
