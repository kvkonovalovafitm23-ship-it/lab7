"""Тестові сценарії: доступ без автентифікації (403) та порушення цілісності (422)."""
import socket, ssl, json
ctx = ssl.create_default_context(cafile="certs/server.crt")
with ctx.wrap_socket(socket.create_connection(("localhost", 8443)), server_hostname="localhost") as s:
    f = s.makefile("rwb")
    def rpc(o):
        f.write(json.dumps(o).encode() + b"\n"); f.flush(); return f.readline().decode().strip()
    print("1) send без входу        :", rpc({"action": "send", "data": "x", "sha256": "00"}), "(очікується 403)")
    print("2) вхід alice            :", rpc({"action": "auth", "user": "alice", "password": "Alice#2025"}))
    print("3) send з хибним SHA-256 :", rpc({"action": "send", "data": "x", "sha256": "00"}), "(очікується 422)")
    print("4) невідома дія          :", rpc({"action": "foo"}), "(очікується 400)")
