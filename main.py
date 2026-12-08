"""Запуск реестра врачей Минздрава РА.

Страницы отдаёт server.py. Отдельных FastAPI, Jinja2 и SQLite здесь нет:
интерфейс — один HTML-файл, данные — registry.json и users.json.
"""
from server import main

if __name__ == "__main__":
    main()
