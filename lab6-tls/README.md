# Лабораторна робота №6. Безпечний клієнт-серверний застосунок з SSL/TLS

**Мова:** Python 3 (лише стандартна бібліотека: `ssl`, `socket`, `threading`, `hashlib`, `hmac`, `json`, `logging`).
Повний звіт з поясненнями та скриншотами: `Lab6_Report.docx`.

## Структура проєкту

| Файл | Призначення |
|---|---|
| `server.py` | TLS-сервер: автентифікація, перевірка цілісності, журналювання, блокування після 3 невдач |
| `client.py` | TLS-клієнт: перевірка сертифіката, вивід параметрів сесії, відправка повідомлення/файлу |
| `create_users.py` | створення `users.json` (PBKDF2-HMAC-SHA256 + сіль) |
| `analyze_logs.py` | аналіз `logs/server.log`, виявлення нетипових подій |
| `attack.py` | тести: доступ без входу (403), хибний хеш (422), невідома дія (400) |
| `certs/server.crt` | самопідписаний сертифікат (приватний ключ у репозиторії відсутній) |
| `logs/` | `server.log`, `client.log`, `analysis.txt` |
| `screenshots/` | знімки виконання |

## Як запустити

```bash
# 1. Сертифікат (Git Bash / Linux / macOS)
openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/server.key -out certs/server.crt -days 365 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=digitalSignature,keyEncipherment,keyCertSign"

# 2. Користувачі (паролі запитуються інтерактивно)
python create_users.py alice bob

# 3. Сервер (термінал 1)
python server.py

# 4. Клієнт (термінал 2)
python client.py --user alice
python client.py --user alice --file test.txt
python attack.py

# 5. Аналіз логів
python analyze_logs.py > logs/analysis.txt
```
`certs/server.key` та `users.json` не зберігаються в Git (див. `.gitignore`) і створюються командами 1–2.
Для тестів без інтерактивного вводу: `python create_users.py alice:Alice#2025 bob:Bob#2025`.

## Результати (скорочено)

- TLS 1.3, шифр `TLS_AES_256_GCM_SHA384`; сервер приймає TLS ≥ 1.2.
- Сертифікат RSA-2048, CN=localhost, SAN: `DNS:localhost`, `IP:127.0.0.1`.
- Автентифікація за логіном/паролем; доступ до `send` лише після входу (інакше 403).
- Цілісність: AEAD-запис TLS + SHA-256 повідомлення (хибний хеш → 422); відповідь сервера теж містить SHA-256.
- Блокування пари (IP, користувач) на 20 с після 3 невдалих входів (429).
- Зафіксовано та проаналізовано: недовірений сертифікат, невідповідність імені хоста, трафік без TLS, TLS 1.1, підбір пароля, неіснуючий користувач, 403, 422, 400.

Знімки: `screenshots/01…15`. Детальний аналіз і висновки: `Lab6_Report.docx`, `logs/analysis.txt`.

## Обмеження
Самопідписаний сертифікат; лічильник блокувань у пам'яті процесу; немає mTLS; логи не захищені від змін і не ротуються.
