"""Создаёт две проверочные учётки в users.json и профиль врача в registry.json."""
import server


def main():
    users = server.load_users()
    server.upsert_account(users, "admin@reestr.ra", "Admin123!", "MINISTRY", "Администратор реестра")
    server.upsert_account(users, "doctor@reestr.ra", "Doctor123!", "DOCTOR", "Тестовый врач")
    server.save_users(users)
    server.ensure_registry_doctor("doctor@reestr.ra", "Тестовый врач", "+7 940 000-00-01")
    fresh = {u["email"]: u for u in server.load_users()}
    print("Тестовые учётки:")
    for email, password, role in (
        ("admin@reestr.ra", "Admin123!", "MINISTRY"),
        ("doctor@reestr.ra", "Doctor123!", "DOCTOR"),
    ):
        user = fresh[email]
        hashed = str(user.get("passwordHash") or "")
        if user.get("role") != role or not hashed.startswith("$2") or not server.check_password(password, hashed):
            raise SystemExit(f"Учётка {email} не сохранилась")
        print(f"  {role:8} {email}  пароль {password}")


if __name__ == "__main__":
    main()
