#!/usr/bin/env python3
"""Replies for services that have no free server in Debian. They follow the public
protocol documents, so they show that parsing works, not that real servers agree."""
import json, socketserver, struct, threading, sys, base64
WEAK = len(sys.argv) < 2 or sys.argv[1] != "strict"
S = {}
def tcp(port):
    def d(f):
        class H(socketserver.BaseRequestHandler):
            def handle(self):
                try: f(self.request)
                except Exception: pass
        S[port] = H; return f
    return d
def need(s, n):
    b = b""
    while len(b) < n:
        x = s.recv(n - len(b))
        if not x: raise EOFError
        b += x
    return b
def ntlm():
    u = lambda s: s.encode("utf-16-le")
    info = b"".join(struct.pack("<HH", i, len(u(s))) + u(s) for i, s in [(2, "MOCK"), (1, "MOCKSRV"), (4, "mock.lab"), (3, "mocksrv.mock.lab"), (5, "mock.lab")]) + bytes(4)
    return b"NTLMSSP\0" + struct.pack("<IHHII", 2, 0, 0, 56, 0xe2898215) + b"12345678" + bytes(8) + struct.pack("<HHI", len(info), len(info), 56) + bytes([10, 0]) + struct.pack("<H", 20348) + bytes([0, 0, 0, 15]) + info
def http(s, fn):
    b = b""
    while b"\r\n\r\n" not in b:
        x = s.recv(4096)
        if not x: return
        b += x
    l = b.decode("latin1").split("\r\n"); m, p, _ = l[0].split(" ", 2)
    st, h, body = fn(m, p, {k.lower(): v.strip() for k, v in (x.split(":", 1) for x in l[1:] if ":" in x)})
    s.sendall((f"HTTP/1.1 {st} X\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h) + f"Content-Length: {len(body)}\r\n\r\n{body}").encode())
@tcp(9200)
def es(s):
    def f(m, p, h):
        H = [("X-elastic-product", "Elasticsearch"), ("Content-Type", "application/json")]
        if not WEAK: return 401, H, '{"error":{}}'
        if p == "/": return 200, H, json.dumps({"cluster_name": "lab", "version": {"number": "7.10.0"}, "tagline": "You Know, for Search"})
        return 200, H, '[{"index":"a"},{"index":"b"}]'
    http(s, f)
@tcp(2375)
def dock(s):
    http(s, lambda m, p, h: (200 if WEAK else 403, [("Api-Version", "1.41"), ("Server", "Docker/20.10.5 (linux)")], '{"ApiVersion":"1.41","Version":"20.10.5","Os":"linux"}' if WEAK and p == "/version" else "{}"))
@tcp(5985)
def winrm(s):
    def f(m, p, h):
        a = [("Server", "Microsoft-HTTPAPI/2.0")]
        if p != "/wsman": return 404, a, ""
        if "authorization" in h: return 401, a + [("WWW-Authenticate", "Negotiate " + base64.b64encode(ntlm()).decode())], ""
        return 401, a + [("WWW-Authenticate", "Negotiate")] + ([("WWW-Authenticate", 'Basic realm="WSMAN"')] if WEAK else []), ""
    http(s, f)
@tcp(1433)
def mssql(s):
    h = need(s, 8); need(s, struct.unpack(">H", h[2:4])[0] - 8)
    if h[0] != 0x12: return
    b = bytes([0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 255]) + (bytes([12, 0, 0x07, 0xd0, 0, 0]) if WEAK else bytes([16, 0, 0x10, 0x04, 0, 0])) + bytes([0 if WEAK else 3])
    s.sendall(bytes([4, 1]) + struct.pack(">H", len(b) + 8) + bytes(4) + b)
def bson(d):
    o = b""
    for k, v in d.items():
        k = k.encode() + b"\0"
        if isinstance(v, bool): o += b"\x08" + k + bytes([v])
        elif isinstance(v, float): o += b"\x01" + k + struct.pack("<d", v)
        elif isinstance(v, int): o += b"\x10" + k + struct.pack("<i", v)
        elif isinstance(v, str): o += b"\x02" + k + struct.pack("<i", len(v) + 1) + v.encode() + b"\0"
        elif isinstance(v, list): o += b"\x04" + k + bson({str(i): x for i, x in enumerate(v)})
        else: o += b"\x03" + k + bson(v)
    return struct.pack("<i", len(o) + 5) + o + b"\0"
@tcp(27017)
def mongo(s):
    while True:
        h = need(s, 16); n, rid, _, op = struct.unpack("<4i", h)
        if op != 2013: return
        b = need(s, n - 16)
        if b"buildInfo" in b: r = {"version": "4.4.1", "ok": 1.0}
        elif b"listDatabases" in b: r = {"databases": [{"name": "admin"}, {"name": "shop"}], "ok": 1.0} if WEAK else {"ok": 0.0, "code": 13}
        else: r = {"isWritablePrimary": True, "setName": "rs0", "ok": 1.0}
        d = bson(r); s.sendall(struct.pack("<4i", 21 + len(d), 1, rid, 2013) + bytes(5) + d)
@tcp(23)
def telnet(s):
    s.sendall(b"\xff\xfd\x18\xff\xfb\x01\r\nMock router\r\nlogin: "); s.recv(100)
@tcp(5900)
def vnc(s):
    s.sendall(b"RFB 003.008\n"); need(s, 12); s.sendall(b"\x01\x13"); need(s, 1); s.sendall(b"\0\x02"); need(s, 2)
    s.sendall(b"\0\x01" + struct.pack(">I", 257 if WEAK else 262)); s.recv(10)
@tcp(6000)
def x11(s):
    need(s, 12)
    s.sendall(struct.pack("<BBHHH", 1, 0, 11, 0, 10) + bytes(16) + struct.pack("<H", 4) + bytes(14) + b"Mock" + bytes(4) if WEAK else struct.pack("<BBHHH", 0, 12, 11, 0, 3) + b"Unauthorized")
@tcp(1521)
def ora(s):
    s.recv(4096); m = b"(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=1189)(ERROR_STACK=(ERROR=(CODE=1189)(EMFI=4))))"
    s.sendall(struct.pack(">H", len(m) + 12) + b"\0\0\x04\0\0\0\x22\0" + struct.pack(">H", len(m)) + m)
@tcp(20048)
def mountd(s):
    while True:
        n = struct.unpack(">I", need(s, 4))[0] & 0x7fffffff; b = need(s, n); xid, _, _, prog, _, proc = struct.unpack(">6I", b[:24])
        st = lambda t: struct.pack(">I", len(t)) + t + bytes(-len(t) % 4)
        body = struct.pack(">I", 0) if prog == 100005 else struct.pack(">I", 1)
        if prog == 100005 and proc == 5: body += struct.pack(">I", 1) + st(b"/srv/share") + struct.pack(">I", 1) + st(b"*" if WEAK else b"10.0.0.5") + bytes(8)
        r = struct.pack(">6I", xid, 1, 0, 0, 0, 0)[:20] + body; s.sendall(struct.pack(">I", 0x80000000 | len(r)) + r)
@tcp(4444)
def silent(s): s.recv(1); import time; time.sleep(60)
@tcp(4445)
def hostile(s):  # endless rubbish
    while True: s.sendall(b"\xff\x00\x80\x30\x84\xff\xff\xff" * 500)
@tcp(4446)
def drip(s):
    import time
    while True: s.sendall(b"2"); time.sleep(.5)
class IPMI(socketserver.BaseRequestHandler):
    def handle(self):
        d, k = self.request
        if d[4] == 6: k.sendto(bytes([6, 0, 255, 7, 6, 0x11]) + bytes(8) + bytes([36, 0, 0, 0 if WEAK else 0x11]) + bytes(34), self.client_address)
        else: k.sendto(bytes([6, 0, 255, 7]) + bytes(9) + bytes([16, 0x81, 0x1c, 0x63, 0x20, 0, 0x38, 0, 1, 0x94, 0x02 if WEAK else 4, 2, 0, 0, 0, 0]), self.client_address)
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer.daemon_threads = True
for p, h in S.items(): threading.Thread(target=socketserver.ThreadingTCPServer(("0.0.0.0", p), h).serve_forever, daemon=True).start()
print("ready", flush=True)
socketserver.ThreadingUDPServer(("0.0.0.0", 623), IPMI).serve_forever()
