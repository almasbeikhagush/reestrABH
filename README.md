# Реестр врачей Минздрава РА

Реестр врачей Министерства здравоохранения Республики Абхазия.

Программа на Python 3.10+ и библиотеке bcrypt. Интерфейс — один файл `Реестр врачей РА.html`. Папок `templates/` и `static/` нет. База создаётся при первом запуске: `users.json` и `registry.json`. Эти файлы в Git не входят.

## Установка

В каталоге проекта:

```bash
python -m venv venv
```

Windows:

```bat
venv\Scripts\activate
```

Linux:

```bash
source venv/bin/activate
```

Дальше:

```bash
pip install -r requirements.txt
```

## Переменные окружения

```bash
copy .env.example .env
```

На Linux: `cp .env.example .env`.

Откройте `.env` и задайте свои значения:

- `MINISTRY_EMAIL` — email входа министерства
- `MINISTRY_PASSWORD` — пароль министерства
- `AUTH_SECRET` — длинная случайная строка

Файл `.env` не загружайте на GitHub.

## База

Отдельного `init_db.py` нет. При первом запуске сервер сам создаёт `users.json` и учётную запись министерства из `.env`.

Справочники специальностей и учреждений записываются в `registry.json`, когда сайт открывают в браузере в первый раз.

Проверочные входы, по желанию:

```bash
python init_test_users.py
```

Скрипт создаёт `admin@reestr.ra` / `Admin123!` (министерство) и `doctor@reestr.ra` / `Doctor123!` (врач).

## Запуск

```bash
python main.py
```

Откройте http://127.0.0.1:8765/login

Сервер слушает только этот компьютер. Для других компьютеров в локальной сети задайте `HOST=0.0.0.0` и смените пароль и `AUTH_SECRET` до того, как откроете порт.

## Тесты

Запускайте после первого старта, когда `users.json` и `registry.json` уже созданы:

```bash
pytest tests/
```
