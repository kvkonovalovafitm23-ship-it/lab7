"""Створення користувачів. Паролі зберігаються як PBKDF2-HMAC-SHA256 + сіль.
Використання:
  python create_users.py alice bob              (паролі вводяться інтерактивно)
  python create_users.py alice:Pass1 bob:Pass2  (неінтерактивно, для тестів)
"""
import json, os, hashlib, sys, getpass

def make(password: str):
    salt = os.urandom(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return {"salt": salt.hex(), "hash": h.hex()}

users = {}
for arg in sys.argv[1:] or ["alice"]:
    if ":" in arg:
        name, pwd = arg.split(":", 1)
    else:
        name, pwd = arg, getpass.getpass(f"Пароль для {arg}: ")
    users[name] = make(pwd)
json.dump(users, open("users.json", "w"), indent=2)
print("users.json створено для:", ", ".join(users))
