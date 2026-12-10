import re, collections

events = collections.Counter()
auth_fail_ip = collections.Counter()
auth_fail_user = collections.Counter()
hs_fail, versions, ciphers = [], collections.Counter(), collections.Counter()
total_bytes = 0
first = last = None

for line in open("logs/server.log", encoding="utf-8"):
    ts = line[:19]; first = first or ts; last = ts
    m = re.search(r"\s(TLS_OK|TLS_HANDSHAKE_FAIL|AUTH_OK|AUTH_FAIL|LOCKOUT|BLOCKED|ACCESS_DENIED|DATA_OK|DATA_BAD_HASH|BAD_REQUEST|CONN_ERROR)\b", line)
    if not m: continue
    ev = m.group(1); events[ev] += 1
    ip = (re.search(r"ip=([\d.]+)", line) or [None, "?"])[1]
    if ev == "AUTH_FAIL":
        auth_fail_ip[ip] += 1
        auth_fail_user[re.search(r"user=(\S+)", line).group(1)] += 1
    elif ev == "TLS_HANDSHAKE_FAIL":
        hs_fail.append(line.strip())
    elif ev == "TLS_OK":
        versions[re.search(r"version=(\S+)", line).group(1)] += 1
        ciphers[re.search(r"cipher=(\S+)", line).group(1)] += 1
    elif ev == "DATA_OK":
        total_bytes += int(re.search(r"bytes=(\d+)", line).group(1))

print(f"Період логу: {first} — {last}\n")
print("== Кількість подій =="); [print(f"  {k:20}{v}") for k, v in events.items()]
print("\n== TLS-версії ==", dict(versions)); print("== Шифри ==", dict(ciphers))
print(f"== Передано даних: {total_bytes} байт ==")
print("\n== Нетипові випадки ==")
for ip, n in auth_fail_ip.items():
    if n >= 3: print(f"  [!] {n} невдалих автентифікацій з IP {ip} (можливий підбір пароля)")
for u, n in auth_fail_user.items():
    print(f"  Користувач '{u}': {n} невдач")
print(f"  [!] Невдалих TLS-рукостискань: {len(hs_fail)}")
for l in hs_fail: print("     ", l[:160])
if events["LOCKOUT"]: print(f"  [!] Блокувань (LOCKOUT, код 429): {events['LOCKOUT']}")
if events["BLOCKED"]: print(f"  [!] Спроб входу під час блокування (BLOCKED): {events['BLOCKED']}")
if events["ACCESS_DENIED"]: print(f"  [!] Запитів без автентифікації (код 403): {events['ACCESS_DENIED']}")
if events["DATA_BAD_HASH"]: print(f"  [!] Порушень цілісності: {events['DATA_BAD_HASH']}")
