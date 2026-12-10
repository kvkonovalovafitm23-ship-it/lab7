import socket, ssl, json, hashlib, hmac, logging, os, threading, time

HOST, PORT = "0.0.0.0", 8443
MAX_FAILS = 3        # допустима кількість невдалих входів
LOCK_SECONDS = 20    # тривалість блокування пари (IP, користувач)
FAILS = {}           # (ip, user) -> [кількість невдач, час розблокування]
FAILS_LOCK = threading.Lock()
os.makedirs("logs", exist_ok=True)
logging.basicConfig(filename="logs/server.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s", encoding="utf-8")
log = logging.getLogger("server")
USERS = json.load(open("users.json"))

def check_password(user, password):
    rec = USERS.get(user)
    if not rec:  # однаковий час відповіді для неіснуючого користувача
        hashlib.pbkdf2_hmac("sha256", password.encode(), b"x" * 16, 200_000)
        return False
    h = hashlib.pbkdf2_hmac("sha256", password.encode(),
                            bytes.fromhex(rec["salt"]), 200_000)
    return hmac.compare_digest(h.hex(), rec["hash"])

def is_locked(key):
    with FAILS_LOCK:
        rec = FAILS.get(key)
        return bool(rec and rec[1] > time.time())

def register_fail(key):
    """Повертає True, якщо після цієї невдачі пару заблоковано."""
    with FAILS_LOCK:
        rec = FAILS.setdefault(key, [0, 0.0])
        if rec[1] and rec[1] <= time.time():   # блокування закінчилось
            rec[0], rec[1] = 0, 0.0
        rec[0] += 1
        if rec[0] >= MAX_FAILS:
            rec[1] = time.time() + LOCK_SECONDS
            return True
        return False

def reset_fails(key):
    with FAILS_LOCK:
        FAILS.pop(key, None)

def send(f, obj):
    f.write(json.dumps(obj).encode() + b"\n"); f.flush()

def handle(raw, addr, ctx):
    ip = f"{addr[0]}:{addr[1]}"
    raw.settimeout(15)
    try:
        conn = ctx.wrap_socket(raw, server_side=True)
    except (ssl.SSLError, OSError) as e:
        log.warning("TLS_HANDSHAKE_FAIL ip=%s err=%s", ip, e)
        raw.close(); return
    log.info("TLS_OK ip=%s version=%s cipher=%s", ip, conn.version(), conn.cipher()[0])
    f = conn.makefile("rwb")
    authed, fails, user = False, 0, None
    try:
        while True:
            line = f.readline(65536)
            if not line:
                log.info("DISCONNECT ip=%s user=%s", ip, user); break
            try:
                req = json.loads(line)
            except ValueError:
                log.warning("BAD_REQUEST ip=%s code=400", ip)
                send(f, {"status": 400, "msg": "bad json"}); continue

            if req.get("action") == "auth":
                name = req.get("user", "")
                key = (addr[0], name)
                if is_locked(key):
                    log.error("BLOCKED ip=%s user=%s code=429", ip, name)
                    send(f, {"status": 429, "msg": "temporarily locked"}); break
                if check_password(name, req.get("password", "")):
                    reset_fails(key)
                    authed, user = True, name
                    log.info("AUTH_OK ip=%s user=%s code=200", ip, user)
                    send(f, {"status": 200, "msg": "authenticated"})
                else:
                    locked = register_fail(key)
                    fails += 1
                    log.warning("AUTH_FAIL ip=%s user=%s attempt=%d code=401",
                                ip, name, FAILS[key][0])
                    send(f, {"status": 401, "msg": "invalid credentials"})
                    if locked or fails >= MAX_FAILS:
                        log.error("LOCKOUT ip=%s user=%s seconds=%d code=429", ip, name, LOCK_SECONDS)
                        send(f, {"status": 429, "msg": "too many attempts"}); break

            elif req.get("action") == "send":
                if not authed:
                    log.warning("ACCESS_DENIED ip=%s code=403", ip)
                    send(f, {"status": 403, "msg": "authenticate first"}); continue
                data = req.get("data", "")
                digest = hashlib.sha256(data.encode()).hexdigest()
                if not hmac.compare_digest(digest, req.get("sha256", "")):
                    log.warning("DATA_BAD_HASH ip=%s user=%s code=422", ip, user)
                    send(f, {"status": 422, "msg": "integrity check failed"}); continue
                log.info("DATA_OK ip=%s user=%s bytes=%d sha256=%s code=200",
                         ip, user, len(data.encode()), digest[:16])
                reply = f"Сервер отримав {len(data.encode())} байт"
                send(f, {"status": 200, "msg": reply,
                         "sha256": hashlib.sha256(reply.encode()).hexdigest()})
            else:
                send(f, {"status": 400, "msg": "unknown action"})
    except (ssl.SSLError, OSError) as e:
        log.warning("CONN_ERROR ip=%s err=%s", ip, e)
    finally:
        try: conn.close()
        except OSError: pass

def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain("certs/server.crt", "certs/server.key")
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT)); s.listen(5)
        log.info("SERVER_START port=%d", PORT); print(f"TLS-сервер на порту {PORT}", flush=True)
        while True:
            raw, addr = s.accept()
            threading.Thread(target=handle, args=(raw, addr, ctx), daemon=True).start()

if __name__ == "__main__":
    main()
