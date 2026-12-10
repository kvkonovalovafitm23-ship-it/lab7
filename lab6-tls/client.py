import socket, ssl, json, hashlib, argparse, logging, os, getpass

os.makedirs("logs", exist_ok=True)
logging.basicConfig(filename="logs/client.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s", encoding="utf-8")
log = logging.getLogger("client")

p = argparse.ArgumentParser()
p.add_argument("--host", default="localhost")
p.add_argument("--port", type=int, default=8443)
p.add_argument("--user", required=True)
p.add_argument("--password")
p.add_argument("--ca", default="certs/server.crt", help="довірений сертифікат; 'system' = системне сховище")
p.add_argument("--message", default="Тестове повідомлення")
p.add_argument("--file")
a = p.parse_args()
password = a.password or getpass.getpass("Пароль: ")

ctx = ssl.create_default_context(cafile=None if a.ca == "system" else a.ca)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2   # перевірка сертифіката та hostname увімкнена за замовчуванням

def rpc(f, obj):
    f.write(json.dumps(obj).encode() + b"\n"); f.flush()
    return json.loads(f.readline())

try:
    with socket.create_connection((a.host, a.port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=a.host) as s:
            cert, cipher = s.getpeercert(), s.cipher()
            print("=== Параметри TLS-сесії ===")
            print("Протокол      :", s.version())
            print("Набір шифрів  :", cipher[0], f"({cipher[2]} біт)")
            print("Subject       :", dict(x[0] for x in cert["subject"]))
            print("Issuer        :", dict(x[0] for x in cert["issuer"]))
            print("Дійсний до    :", cert["notAfter"])
            print("SAN           :", cert.get("subjectAltName"))
            print("SHA-256 серт. :", hashlib.sha256(s.getpeercert(True)).hexdigest())
            log.info("TLS_OK host=%s version=%s cipher=%s", a.host, s.version(), cipher[0])

            f = s.makefile("rwb")
            r = rpc(f, {"action": "auth", "user": a.user, "password": password})
            print("Автентифікація:", r); log.info("AUTH user=%s code=%s", a.user, r["status"])
            if r["status"] != 200:
                raise SystemExit(1)

            data = open(a.file, encoding="utf-8").read() if a.file else a.message
            digest = hashlib.sha256(data.encode()).hexdigest()
            r = rpc(f, {"action": "send", "data": data, "sha256": digest})
            ok = hashlib.sha256(r["msg"].encode()).hexdigest() == r.get("sha256")
            print("Відповідь:", r["msg"], "| код", r["status"], "| цілісність відповіді:", "OK" if ok else "ПОМИЛКА")
            log.info("SEND code=%s bytes=%d resp_integrity=%s", r["status"], len(data.encode()), ok)
except ssl.SSLCertVerificationError as e:
    print("ПОМИЛКА СЕРТИФІКАТА:", e.verify_message); log.error("CERT_VERIFY_FAIL %s", e.verify_message)
except (ssl.SSLError, OSError) as e:
    print("Помилка з'єднання:", e); log.error("CONN_FAIL %s", e)
