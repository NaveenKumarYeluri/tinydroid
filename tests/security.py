#!/usr/bin/env python3
"""security.py <tinydroid binary> <image>: the local surfaces of Tinydroid are not open to the world.

The page of --serve answers only to loopback names, refuses malformed requests and frames, and does not
let a dropped file leave the folders it belongs in. A malformed command line is a message, not a crash.
"""
import base64, hashlib, json, os, random, shutil, signal, socket, struct, subprocess, sys, tempfile, time, zipfile

BIN, SYS = (os.path.abspath(x) for x in sys.argv[1:3])
ok = failed = 0
def check(name, cond, detail=''):
    global ok, failed
    if cond:
        ok += 1
    else:
        failed += 1
        print(f'FAILED: {name}' + (f': {detail}' if detail else ''), flush=True)

def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p

DEF_HEAD = 'Content-Type: text/html; charset=utf-8'
def request(port, raw, timeout=4):
    s = socket.create_connection(('127.0.0.1', port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(raw if isinstance(raw, bytes) else raw.encode())
        out = b''
        while True:
            try:
                b = s.recv(65536)
            except (ConnectionResetError, socket.timeout):
                break
            if not b:
                break
            out += b
        return out
    finally:
        s.close()

def status_of(response):
    try:
        return int(response.split(b'\r\n', 1)[0].split()[1])
    except Exception:
        return 0

def headers_of(response):
    head = response.split(b'\r\n\r\n', 1)[0].decode('latin1')
    out = {}
    for line in head.split('\r\n')[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            out.setdefault(k.strip().lower(), []).append(v.strip())
    return out

def ws_frame(op, data=b'', fin=True, mask=True, rsv=0, force_len=None):
    n = len(data) if force_len is None else force_len
    b0 = (0x80 if fin else 0) | rsv | op
    flag = 0x80 if mask else 0
    if n < 126 and force_len is None:
        hdr = bytes([b0, flag | n])
    elif n < 65536 and force_len != 127:
        hdr = bytes([b0, flag | 126]) + struct.pack('>H', n)
    else:
        hdr = bytes([b0, flag | 127]) + struct.pack('>Q', n)
    if not mask:
        return hdr + data
    key = b'\x13\x57\x9b\xdf'
    return hdr + key + bytes(c ^ key[i % 4] for i, c in enumerate(data))

def recv_exact(s, n):
    out = b''
    while len(out) < n:
        b = s.recv(n - len(out))
        if not b:
            return None
        out += b
    return out

def read_ws(s, timeout=4):
    s.settimeout(timeout)
    h = recv_exact(s, 2)
    if h is None:
        return None
    op = h[0] & 15
    n = h[1] & 127
    if n == 126:
        b = recv_exact(s, 2)
        if b is None:
            return None
        n = struct.unpack('>H', b)[0]
    elif n == 127:
        b = recv_exact(s, 8)
        if b is None:
            return None
        n = struct.unpack('>Q', b)[0]
        if n > (4 << 20):
            return None
    masked = h[1] & 0x80
    key = recv_exact(s, 4) if masked else b''
    if masked and key is None:
        return None
    d = recv_exact(s, n)
    if d is None:
        return None
    if masked:
        d = bytes(c ^ key[i % 4] for i, c in enumerate(d))
    return op, d

def ws_open(port, host=None, origin=None, key='dGhlIHNhbXBsZSBub25jZQ=='):
    host = host if host is not None else f'127.0.0.1:{port}'
    origin = origin if origin is not None else f'http://{host}'
    req = (f'GET /ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
           f'Sec-WebSocket-Key: {key}\r\nOrigin: {origin}\r\n\r\n')
    s = socket.create_connection(('127.0.0.1', port), timeout=5)
    s.settimeout(5)
    s.sendall(req.encode())
    # one byte at a time, so that nothing that follows the head is lost
    out = b''
    while not out.endswith(b'\r\n\r\n') and len(out) < 8192:
        b = s.recv(1)
        if not b:
            break
        out += b
    head, _, rest = out.partition(b'\r\n\r\n')
    return s, head, rest

def expect_text(s, want, timeout=4):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            f = read_ws(s, max(0.05, end - time.monotonic()))
        except (socket.timeout, TimeoutError):
            continue
        if f is None:
            return False
        op, d = f
        if op == 1 and d == want.encode():
            return True
        if op == 8:
            return False
    return False

def closed_soon(s, timeout=4):
    end = time.monotonic() + timeout
    s.settimeout(0.2)
    while time.monotonic() < end:
        try:
            b = s.recv(65536)
            if not b:
                return True
        except (ConnectionResetError, BrokenPipeError):
            return True
        except socket.timeout:
            continue
        except OSError:
            return True
    return False

def find_files(root):
    out = []
    for d, _, names in os.walk(root):
        for n in names:
            out.append(os.path.join(d, n))
    return out

def wait_file(path, timeout=3):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if os.path.isfile(path):
            return True
        time.sleep(0.05)
    return False

def main():
    tmp = tempfile.mkdtemp(prefix='tinydroid-security-')
    data = os.path.join(tmp, 'data')
    os.makedirs(data)
    port = free_port()
    proc = subprocess.Popen([BIN, '--sys', SYS, '--data', data, '--no-adb', '--serve', str(port)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    try:
        # wait until the page answers
        up = False
        end = time.monotonic() + 60
        while time.monotonic() < end:
            if proc.poll() is not None:
                break
            try:
                r = request(port, f'GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n', timeout=2)
                if status_of(r) == 200:
                    up = True
                    break
            except OSError:
                time.sleep(0.1)
        check('the page of --serve starts', up)
        if not up:
            return

        # ---- the page and its headers ----
        r = request(port, f'GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n')
        h = headers_of(r)
        check('a page for 127.0.0.1 is served', status_of(r) == 200 and b'Tinydroid' in r)
        check('the page carries safety headers',
              h.get('x-content-type-options') == ['nosniff'] and h.get('x-frame-options') == ['DENY']
              and h.get('referrer-policy') == ['no-referrer'] and h.get('cache-control') == ['no-store'],
              str(h))
        for host in (f'localhost:{port}', f'[::1]:{port}'):
            r = request(port, f'GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n')
            check(f'a page for {host} is served', status_of(r) == 200, str(status_of(r)))
        for name, host in [
            ('a page for a foreign Host is not served', 'evil.example'),
            ('a page for a look-alike Host is not served', f'127.0.0.1.evil.example:{port}'),
            ('a page for a bad port is not served', f'localhost:99999'),
            ('a page without Host is not served', ''),
            ('a page for a userinfo Host is not served', f'evil.example@localhost:{port}'),
        ]:
            hdr = f'Host: {host}\r\n' if host else ''
            r = request(port, f'GET / HTTP/1.1\r\n{hdr}Connection: close\r\n\r\n')
            check(name, status_of(r) == 404, f'{status_of(r)} {r[:80]!r}')
        r = request(port, f'GET / HTTP/1.1\r\nHost: localhost:{port}\r\nHost: evil.example\r\nConnection: close\r\n\r\n')
        check('a doubled Host is not served', status_of(r) == 404, str(status_of(r)))
        r = request(port, f'GET /nope HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n')
        check('another path is not served', status_of(r) == 404, str(status_of(r)))

        # an oversized head is cut off and the server stays alive
        s = socket.create_connection(('127.0.0.1', port), timeout=5)
        s.settimeout(5)
        try:
            s.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: ' + b'a' * (20 << 10))
            s.shutdown(socket.SHUT_WR)
            out = b''
            while True:
                try:
                    b = s.recv(8192)
                except (ConnectionResetError, socket.timeout):
                    break
                if not b:
                    break
                out += b
            check('an oversized request head is cut off', b'200 OK' not in out, f'{len(out)} bytes')
        finally:
            s.close()
        r = request(port, f'GET / HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n')
        check('the server lives after an oversized head', status_of(r) == 200)

        # random malformed requests are cut off without taking the server down
        rng = random.Random(7)
        for _ in range(25):
            try:
                s = socket.create_connection(('127.0.0.1', port), timeout=2)
                s.settimeout(0.2)
                s.sendall(bytes(rng.randrange(256) for _ in range(rng.randrange(1, 400))))
                s.close()
            except OSError:
                pass
        r = request(port, f'GET / HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n')
        check('the server lives after random malformed requests', status_of(r) == 200)

        # it listens on loopback only
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            ip = ''
        if ip and not ip.startswith('127.'):
            s = socket.socket()
            s.settimeout(1)
            try:
                s.connect((ip, port))
                outside = True
            except OSError:
                outside = False
            finally:
                s.close()
            check('the page is not reachable on another address', not outside, ip)

        # ---- the web socket ----
        s, head, _ = ws_open(port)
        try:
            check('a local page may open the socket', head.startswith(b'HTTP/1.1 101'), head[:80].decode('latin1', 'replace'))
            key = b'dGhlIHNhbXBsZSBub25jZQ=='
            accept = base64.b64encode(hashlib.sha1(key + b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())
            check('the upgrade answer has the right key', accept in head, head.decode('latin1', 'replace'))
            # a ping is answered by a pong, masked as the client must be
            s.sendall(ws_frame(9, b'ping'))
            got = None
            for _ in range(50):
                try:
                    f = read_ws(s, 2)
                except (socket.timeout, TimeoutError):
                    break
                if f is None:
                    break
                if f[0] == 10:
                    got = f[1]
                    break
            check('a ping is answered', got == b'ping', repr(got))
        finally:
            s.close()
        for name, kwargs in [
            ('a foreign Origin may not open the socket', {'origin': 'http://evil.example'}),
            ('a missing Origin may not open the socket', {'origin': ''}),
            ('a look-alike Origin may not open the socket', {'origin': 'http://localhost.evil.example'}),
        ]:
            s, head, _ = ws_open(port, **kwargs)
            try:
                check(name, head.startswith(b'HTTP/1.1 404'), head[:60].decode('latin1', 'replace'))
            finally:
                s.close()
        s, head, _ = ws_open(port, host='evil.example', origin='http://evil.example')
        try:
            check('a foreign Host may not open the socket', head.startswith(b'HTTP/1.1 404'))
        finally:
            s.close()

        # frames that a browser would never send end the connection, and the server goes on
        bad_frames = [
            ('a frame with reserved bits', ws_frame(1, b'x', rsv=0x40)),
            ('an unmasked frame', ws_frame(1, b'x', mask=False)),
            ('a frame with an unknown opcode', ws_frame(3, b'x')),
            ('a fragmented control frame', ws_frame(8, b'', fin=False)),
            ('an oversized control frame', ws_frame(9, b'x' * 126)),
            ('a frame whose length is over the limit', b'\x81\xff' + struct.pack('>Q', 1 << 40) + b'\x13\x57\x9b\xdf'),
        ]
        for name, frame in bad_frames:
            s, head, _ = ws_open(port)
            if not head.startswith(b'HTTP/1.1 101'):
                check(name, False, 'no handshake: ' + head[:60].decode('latin1', 'replace'))
                s.close()
                continue
            try:
                try:
                    s.sendall(frame)
                except OSError:
                    pass
                check(name, closed_soon(s))
            finally:
                s.close()
        s, head, _ = ws_open(port)
        check('the socket works after bad frames', head.startswith(b'HTTP/1.1 101'))

        # ---- files dropped on the page ----
        dl = os.path.join(data, 'storage', 'emulated', '0', 'Download')
        appdir = os.path.join(data, 'data', 'app')
        def send_text(sock, txt):
            sock.sendall(ws_frame(1, txt.encode()))
        def upload(sock, name, content, size=None, last=True):
            send_text(sock, f'file {len(content) if size is None else size} {name}')
            for i in range(0, len(content), 32768):
                sock.sendall(ws_frame(2, content[i:i + 32768]))
                if not expect_text(sock, 'more'):
                    return False
            if last:
                send_text(sock, 'done')
            return True

        check('a file dropped on the page is saved', upload(s, 'hello.txt', b'hello') and wait_file(os.path.join(dl, 'hello.txt')))
        check('the saved file has the right bytes', open(os.path.join(dl, 'hello.txt'), 'rb').read() == b'hello')
        check('a second file of the same name does not overwrite', upload(s, 'hello.txt', b'world') and wait_file(os.path.join(dl, 'hello (1).txt')))
        check('the first file is unchanged', open(os.path.join(dl, 'hello.txt'), 'rb').read() == b'hello')

        # names that Windows does not take, overlong names, and names with paths are tamed
        upload(s, 'CON.apk', b'x')
        upload(s, 'NUL.txt', b'x')
        upload(s, 'a' * 201 + '.txt', b'x')
        upload(s, '..\\..\\escape.txt', b'x')
        upload(s, '../../escape2.txt', b'x')
        upload(s, 'trim.txt. ', b't')
        time.sleep(0.5)
        files = find_files(data)
        names = {os.path.basename(p) for p in files}
        check('reserved names are refused', 'CON.apk' not in names and 'NUL.txt' not in names, str(sorted(names)))
        check('overlong names are refused', not any(len(n) > 200 for n in names))
        check('names with paths stay in Download', 'escape.txt' not in names and 'escape2.txt' not in names,
              str([p for p in files if 'escape' in p]))
        check('a name with a trailing dot is trimmed', 'trim.txt' in names and os.path.join(dl, 'trim.txt') in files)
        check('nothing was written outside the data folder', not os.path.exists(os.path.join(tmp, 'escape.txt'))
              and not os.path.exists(os.path.join(tmp, 'escape2.txt')))

        # an upload that stops halfway leaves no part behind
        s2, head, _ = ws_open(port)
        try:
            check('the socket reconnects for a partial upload', head.startswith(b'HTTP/1.1 101'))
            send_text(s2, 'file 10 partial.bin')
            s2.sendall(ws_frame(2, b'abc'))
            expect_text(s2, 'more')
        finally:
            s2.close()
        for _ in range(40):
            if not any(p.endswith('.part') for p in find_files(data)):
                break
            time.sleep(0.05)
        check('an incomplete upload leaves no part file', not any(p.endswith('.part') for p in find_files(data)))
        check('an incomplete upload has no final name', not os.path.exists(os.path.join(dl, 'partial.bin')))

        # a whole upload still works after that
        s3, head, _ = ws_open(port)
        try:
            check('the socket works after a partial upload', head.startswith(b'HTTP/1.1 101'))
            check('a later upload is saved', upload(s3, 'after.txt', b'ok') and wait_file(os.path.join(dl, 'after.txt')))
        finally:
            s3.close()
    finally:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)

    # ---- a malformed command line is a message, not a crash ----
    cli = tempfile.mkdtemp(prefix='tinydroid-cli-')
    try:
        bad = [
            (['--size', '0x10'], '--size'),
            (['--size', 'abc'], '--size'),
            (['--size', '16385x10'], '--size'),
            (['--dpi', '0'], '--dpi'),
            (['--dpi', '2001'], '--dpi'),
            (['--dpi', 'abc'], '--dpi'),
            (['--log', '9'], '--log'),
            (['--log', '-1'], '--log'),
            (['--log', 'abc'], '--log'),
            (['--budget', 'abc'], '--budget'),
            (['--age', '-1'], '--age'),
            (['--age', 'nan'], '--age'),
            (['--age', '1e10'], '--age'),
            (['--serve', 'abc'], '--serve'),
            (['--serve', '65536'], '--serve'),
            (['--serve', '-1'], '--serve'),
            (['--gl', 'nonsense'], '--gl'),
            (['--prop', 'x=y'], '--prop'),
            (['--not-an-option'], '--not-an-option'),
            (['--screenshot'], '--screenshot'),
            ([os.path.join(cli, 'missing.apk')], 'There is no file'),
        ]
        for args, word in bad:
            try:
                p = subprocess.run([BIN, '--sys', SYS, '--data', os.path.join(cli, 'data'), '--no-adb'] + args,
                                   capture_output=True, text=True, timeout=15)
                err = p.stderr
                check(f'bad option {" ".join(args)} is refused cleanly',
                      p.returncode == 2 and word in err and 'panicked' not in err and 'RUST_BACKTRACE' not in err,
                      f'code={p.returncode} stderr={err[:160]!r}')
            except subprocess.TimeoutExpired:
                check(f'bad option {" ".join(args)} is refused cleanly', False, 'timed out')
    finally:
        shutil.rmtree(cli, ignore_errors=True)

    # ---- the command line conveniences ----
    v = subprocess.run([BIN, '--version'], capture_output=True, text=True, timeout=15)
    check('--version names the version and the original authors',
          v.returncode == 0 and 'tinydroid ' in v.stdout and 'The Tinydroid Authors' in v.stdout
          and 'PolyForm Noncommercial' in v.stdout, f'{v.returncode} {v.stdout[:160]!r}')
    mini = tempfile.mkdtemp(prefix='tinydroid-list-')
    try:
        d = os.path.join(mini, 'data', 'data', 'system', 'apps')
        os.makedirs(d)
        with open(os.path.join(d, 'data-app-com.example.demo.apk.txt'), 'w', encoding='utf-8') as f:
            f.write('2 123\ncom.example.demo\nDemo App\ncom.example.demo.Main\n1.2\n1 30 0 0 0 en-US\n')
        os.makedirs(os.path.join(mini, 'data', 'data', 'app'))
        with open(os.path.join(mini, 'data', 'data', 'app', 'com.example.demo.apk'), 'wb') as f:
            f.write(b'PK-demo-apk')
        other = os.path.join(mini, 'data', 'data', 'user', '0', 'com.example.other')
        os.makedirs(other)
        with open(os.path.join(other, 'secret.bin'), 'wb') as f:
            f.write(b'not mine')
        r = subprocess.run([BIN, '--list-apps', '--data', os.path.join(mini, 'data'), '--sys', os.path.join(mini, 'nosys')],
                           capture_output=True, text=True, timeout=15)
        check('--list-apps prints package, name and version',
              r.returncode == 0 and 'com.example.demo\tDemo App\t1.2' in r.stdout, f'{r.returncode} {r.stdout[:160]!r}')
        with open(os.path.join(mini, 'data', 'data', 'system', 'prefs'), 'w', encoding='utf-8') as f:
            f.write('netblock.com.example.demo=1\n')
        with open(os.path.join(mini, 'data', 'data', 'system', 'netlog'), 'w', encoding='utf-8') as f:
            f.write('com.example.demo\tdns\texample.org\n')
        os.makedirs(os.path.join(mini, 'data', 'data', 'user', '0', 'com.example.demo'))
        payload = b''.join(hashlib.sha256(str(i).encode()).digest() for i in range(32))
        with open(os.path.join(mini, 'data', 'data', 'user', '0', 'com.example.demo', 'save.bin'), 'wb') as f:
            f.write(payload)
        r = subprocess.run([BIN, '--privacy-report', '--data', os.path.join(mini, 'data'), '--sys', os.path.join(mini, 'nosys')],
                           capture_output=True, text=True, timeout=15)
        check('--privacy-report mentions apps, blocking and local data',
              r.returncode == 0 and 'com.example.demo' in r.stdout and '[network blocked]' in r.stdout
              and '1.0 KB' in r.stdout and 'sends no telemetry' in r.stdout and 'com.example.demo: dns example.org' in r.stdout, f'{r.returncode} {r.stdout[:240]!r}')
        r = subprocess.run([BIN, '--privacy-report-json', '--data', os.path.join(mini, 'data'), '--sys', os.path.join(mini, 'nosys')],
                           capture_output=True, text=True, timeout=15)
        try:
            j = json.loads(r.stdout)
            jok = (r.returncode == 0 and j.get('telemetry') is False and len(j.get('apps', [])) == 1
                   and j['apps'][0]['package'] == 'com.example.demo' and j['apps'][0]['blocked'] is True
                   and j['network_attempts'][0]['target'] == 'example.org')
        except Exception as e:
            jok = False
        check('--privacy-report-json prints the same report as JSON', jok, f'{r.returncode} {r.stdout[:200]!r}')
        # backup and restore
        src = os.path.join(mini, 'data')
        arc = os.path.join(mini, 'backup.zip')
        r = subprocess.run([BIN, '--backup', arc, '--data', src, '--sys', os.path.join(mini, 'nosys')],
                           capture_output=True, text=True, timeout=30)
        check('--backup writes a zip file', r.returncode == 0 and os.path.isfile(arc), f'{r.returncode} {r.stderr[:160]!r}')
        if os.path.isfile(arc):
            with zipfile.ZipFile(arc) as z:
                names = z.namelist()
                good = ('data/user/0/com.example.demo/save.bin' in names and 'data/system/prefs' in names
                        and z.read('data/user/0/com.example.demo/save.bin') == payload
                        and z.testzip() is None)
            check('the backup is a readable zip with the data in it', good, str(names))
            dst = os.path.join(mini, 'restored')
            r = subprocess.run([BIN, '--restore', arc, '--data', dst, '--sys', os.path.join(mini, 'nosys')],
                               capture_output=True, text=True, timeout=30)
            restored = os.path.join(dst, 'data', 'user', '0', 'com.example.demo', 'save.bin')
            check('--restore puts the files back', r.returncode == 0 and os.path.isfile(restored)
                  and open(restored, 'rb').read() == payload, f'{r.returncode} {r.stderr[:160]!r}')
            evil = os.path.join(mini, 'evil.zip')
            with zipfile.ZipFile(evil, 'w') as z:
                z.writestr('../escaped.txt', b'bad')
            safe = os.path.join(mini, 'safe')
            r = subprocess.run([BIN, '--restore', evil, '--data', safe, '--sys', os.path.join(mini, 'nosys')],
                               capture_output=True, text=True, timeout=30)
            check('--restore refuses a path that would leave the data folder',
                  r.returncode != 0 and not os.path.exists(os.path.join(mini, 'escaped.txt')),
                  f'{r.returncode} {r.stderr[:160]!r}')
            # a damaged entry leaves no half-written file behind
            raw = bytearray(open(arc, 'rb').read())
            at = raw.find(payload)
            bad = os.path.join(mini, 'badcrc.zip')
            if at >= 0:
                raw[at] ^= 1
            open(bad, 'wb').write(raw)
            broken = os.path.join(mini, 'broken')
            r = subprocess.run([BIN, '--restore', bad, '--data', broken, '--sys', os.path.join(mini, 'nosys')],
                               capture_output=True, text=True, timeout=30)
            check('--restore rejects a checksum mismatch and keeps no partial file',
                  r.returncode != 0 and not os.path.exists(os.path.join(broken, 'data', 'user', '0', 'com.example.demo', 'save.bin')),
                  f'{r.returncode} {r.stderr[:160]!r}')
            short = os.path.join(mini, 'short.zip')
            open(short, 'wb').write(open(arc, 'rb').read()[:-10])
            r = subprocess.run([BIN, '--restore', short, '--data', os.path.join(mini, 'short'), '--sys', os.path.join(mini, 'nosys')],
                               capture_output=True, text=True, timeout=30)
            check('--restore rejects a truncated archive', r.returncode != 0, f'{r.returncode} {r.stderr[:160]!r}')
            deflated = os.path.join(mini, 'deflated.zip')
            with zipfile.ZipFile(deflated, 'w', compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr('a.txt', b'hello compressed')
            ddir = os.path.join(mini, 'deflated')
            r = subprocess.run([BIN, '--restore', deflated, '--data', ddir, '--sys', os.path.join(mini, 'nosys')],
                               capture_output=True, text=True, timeout=30)
            check('--restore accepts a deflated entry',
                  r.returncode == 0 and open(os.path.join(ddir, 'a.txt'), 'rb').read() == b'hello compressed',
                  f'{r.returncode} {r.stderr[:160]!r}')
            bzipped = os.path.join(mini, 'bzipped.zip')
            try:
                with zipfile.ZipFile(bzipped, 'w', compression=zipfile.ZIP_BZIP2) as z:
                    z.writestr('a.txt', b'hello')
                r = subprocess.run([BIN, '--restore', bzipped, '--data', os.path.join(mini, 'bzipped'), '--sys', os.path.join(mini, 'nosys')],
                                   capture_output=True, text=True, timeout=30)
                check('--restore rejects an unsupported compression method', r.returncode != 0, f'{r.returncode} {r.stderr[:160]!r}')
            except NotImplementedError:
                pass
            # a link inside the way of a restored file is not followed
            links = os.path.join(mini, 'links')
            outside = os.path.join(mini, 'outside')
            os.makedirs(links); os.makedirs(outside)
            target_link = os.path.join(links, 'link')
            try:
                os.symlink(outside, target_link)
            except (OSError, NotImplementedError):
                target_link = ''
            if target_link:
                through = os.path.join(mini, 'through.zip')
                with zipfile.ZipFile(through, 'w') as z:
                    z.writestr('link/escaped.txt', b'bad')
                r = subprocess.run([BIN, '--restore', through, '--data', links, '--sys', os.path.join(mini, 'nosys')],
                                   capture_output=True, text=True, timeout=30)
                check('--restore refuses to write through a symlink',
                      r.returncode != 0 and not os.path.exists(os.path.join(outside, 'escaped.txt')),
                      f'{r.returncode} {r.stderr[:160]!r}')
            # random damage to an archive must not crash the restore command
            rng = random.Random(42)
            base = open(arc, 'rb').read()
            crashed = False
            for k in range(20):
                mut = bytearray(base)
                if k % 2 == 0 and mut:
                    for _ in range(rng.randint(1, 8)):
                        mut[rng.randrange(len(mut))] ^= 1 << rng.randrange(8)
                else:
                    mut = mut[:rng.randrange(len(mut) + 1)]
                path = os.path.join(mini, f'fuzz{k}.zip')
                open(path, 'wb').write(mut)
                r = subprocess.run([BIN, '--restore', path, '--data', os.path.join(mini, f'fuzz{k}'), '--sys', os.path.join(mini, 'nosys')],
                                   capture_output=True, text=True, timeout=30)
                if r.returncode < 0 or 'panicked' in r.stderr or 'RUST_BACKTRACE' in r.stderr:
                    crashed = True
                    break
            check('damaged random archives do not crash --restore', not crashed, f'iteration {k}')
        # per-app export and import
        one = os.path.join(mini, 'one.zip')
        r = subprocess.run([BIN, '--export-app', 'com.example.demo', one, '--data', src, '--sys', os.path.join(mini, 'nosys')],
                           capture_output=True, text=True, timeout=30)
        one_ok = r.returncode == 0 and os.path.isfile(one)
        if one_ok:
            with zipfile.ZipFile(one) as z:
                one_names = z.namelist()
                one_ok = ('data/app/com.example.demo.apk' in one_names
                          and 'data/user/0/com.example.demo/save.bin' in one_names
                          and z.testzip() is None)
                one_ok = one_ok and not any('com.example.other' in n for n in one_names)
        check('--export-app saves one app with APK, metadata and data only', one_ok, f'{r.returncode} {r.stderr[:160]!r}')
        if one_ok:
            only = os.path.join(mini, 'only')
            r = subprocess.run([BIN, '--import-app', one, '--data', only, '--sys', os.path.join(mini, 'nosys')],
                               capture_output=True, text=True, timeout=30)
            ok2 = r.returncode == 0 and os.path.isfile(os.path.join(only, 'data', 'app', 'com.example.demo.apk')) \
                and os.path.isfile(os.path.join(only, 'data', 'user', '0', 'com.example.demo', 'save.bin')) \
                and not os.path.exists(os.path.join(only, 'data', 'user', '0', 'com.example.other'))
            check('--import-app restores that app', ok2, f'{r.returncode} {r.stderr[:160]!r}')
        r = subprocess.run([BIN, '--export-app', 'no.such.app', one, '--data', src, '--sys', os.path.join(mini, 'nosys')],
                           capture_output=True, text=True, timeout=30)
        check('--export-app refuses an unknown package', r.returncode != 0, f'{r.returncode}')
        # CLI app management
        inp = os.path.join(mini, 'sample.apk')
        open(inp, 'wb').write(b'PK-sample')
        r = subprocess.run([BIN, '--install-app', inp, '--data', src, '--sys', os.path.join(mini, 'nosys')],
                           capture_output=True, text=True, timeout=30)
        check('--install-app copies an APK into the app folder',
              r.returncode == 0 and os.path.isfile(os.path.join(src, 'data', 'app', 'sample.apk')),
              f'{r.returncode} {r.stderr[:160]!r}')
        badfile = os.path.join(mini, 'sample.txt')
        open(badfile, 'wb').write(b'not an apk')
        r = subprocess.run([BIN, '--install-app', badfile, '--data', src, '--sys', os.path.join(mini, 'nosys')],
                           capture_output=True, text=True, timeout=30)
        check('--install-app refuses a file that is not an APK', r.returncode != 0, f'{r.returncode}')
        r = subprocess.run([BIN, '--open-app', 'no.such.app', '--data', src, '--sys', os.path.join(mini, 'nosys')],
                           capture_output=True, text=True, timeout=30)
        check('--open-app refuses an unknown package', r.returncode == 2, f'{r.returncode} {r.stderr[:160]!r}')
        r = subprocess.run([BIN, '--remove-app', 'com.example.demo', '--data', src, '--sys', os.path.join(mini, 'nosys')],
                           capture_output=True, text=True, timeout=30)
        check('--remove-app deletes the app, metadata and data',
              r.returncode == 0 and not os.path.exists(os.path.join(src, 'data', 'app', 'com.example.demo.apk'))
              and not os.path.exists(os.path.join(src, 'data', 'system', 'apps', 'data-app-com.example.demo.apk.txt'))
              and not os.path.exists(os.path.join(src, 'data', 'user', '0', 'com.example.demo')),
              f'{r.returncode} {r.stderr[:160]!r}')
    finally:
        shutil.rmtree(mini, ignore_errors=True)

if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        import traceback
        traceback.print_exc()
        failed += 1
    print(f'{ok} ok, {failed} failed')
    sys.exit(1 if failed else 0)
