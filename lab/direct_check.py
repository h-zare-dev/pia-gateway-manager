"""Private, short-lived Shadowsocks clients for the direct profile."""
import contextlib
import json
import os
import socket
import subprocess as sp
import tempfile
import time


class Clients(list):
    def poll(self):
        return next((p.returncode for p in self if p.poll() is not None), None)


def stop(p):
    p.terminate()
    try:
        p.wait(2)
    except sp.TimeoutExpired:
        p.kill()
        p.wait()


@contextlib.contextmanager
def clients(items, folder, cipher, read):
    group = Clients()
    with contextlib.ExitStack() as stack:
        for slot in items:
            # Anonymous config descriptor: no key in argv, logs or named files.
            config = stack.enter_context(tempfile.TemporaryFile(dir=folder))
            config.write(json.dumps(dict(
                server='127.0.0.1', server_port=slot.ss,
                local_address='127.0.0.1', local_port=slot.probe,
                method=cipher, password=read(folder/(slot.tag+'.env'))['SHADOWSOCKS_PASSWORD']
            )).encode())
            config.seek(0)
            fd = config.fileno()
            p = sp.Popen(['ss-local', '-c', f'/proc/self/fd/{fd}'],
                         pass_fds=(fd,), stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            stack.callback(stop, p)
            group.append(p)
            deadline = time.monotonic() + 3
            while True:
                if group.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError('local probe startup failed')
                try:
                    with socket.create_connection(('127.0.0.1',slot.probe), timeout=.2):
                        break
                except OSError:
                    time.sleep(.05)
        yield group


def request(proxy, url):
    clean = {k:v for k,v in os.environ.items() if not k.lower().endswith('_proxy')}
    result = sp.run(['curl','-q','-fsS','--noproxy','','--proxy',proxy,
                     '--proto','=https','--connect-timeout','4','--max-time','7',
                     '-w','\\n%{http_code}',url], env=clean, capture_output=True, timeout=9)
    if result.returncode:
        raise RuntimeError('gateway check failed')
    body, code = result.stdout.decode().rsplit('\n',1)
    return body, code


def fetch(slot, address, url):
    http, status = request(f'http://{address}:8888', url)
    ss, code = request(f'socks5h://127.0.0.1:{slot.probe}', url)
    if status != code:
        raise RuntimeError('proxy status mismatch')
    if url.endswith('/cdn-cgi/trace'):
        def identity(body):
            data = dict(line.split('=',1) for line in body.splitlines() if '=' in line)
            return data['ip'], data['loc']
        if identity(http) != identity(ss):
            raise RuntimeError('proxy exit mismatch')
    return ss, code
