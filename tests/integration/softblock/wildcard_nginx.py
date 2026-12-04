#!/usr/bin/env python3
"""Real Nginx, LogBan rule, checker and browser, all on isolated resources."""
import base64
import grp
import http.server
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[3]

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_GET(self):
        body = ("application " + self.path).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def wait_path(path, process):
    for _ in range(150):
        if path.exists(): return
        if process.poll() is not None: raise RuntimeError(f"process exited: {process.args}")
        time.sleep(.05)
    raise RuntimeError(f"socket not ready: {path}")

def main(binary):
    with tempfile.TemporaryDirectory(prefix="antiddos-wildcard-") as temp:
        root = Path(temp)
        site = "web_access-captcha"
        log = root / "captcha.log"
        conf = root / "config.json"
        snippets = root / "snippets"
        feedpath = root / "feed.sock"
        checkpath = root / "check" / "check.sock"
        cfg = {"log_sources":{"web":{"path":str(log),"format":"nginx_custom","log_format":'$remote_addr [$time_local] "$request" $status $antiddos_response_origin'}},"database_path":str(root/"state.sqlite"),"start_position":"end","block_mode":"hybrid","block_duration":"2m","soft_block":{"cookie_ttl":"30m","sites":{site:{"hosts":["example.test","*.example.test"],"log_sources":["web"]}}},"engine":{"rules":[{"id":"trigger","action":"soft_block","log_source":"web","path_regex":"^/trigger$","query_regex":"^captcha-test=isolated$","window":"5s","threshold":1,"group_by":"ip"}]}}
        cfg["soft_block"]["cookie_ttl"] = "1m"
        cfg["engine"]["ignore_ips"] = ["127.0.0.2"]
        conf.write_text(json.dumps(cfg))
        subprocess.run([binary,"nginx-snippet","--config",str(conf),"--site",site,"--output",str(snippets),"--write"],check=True)
        server_file = snippets / "server-context.conf"
        server_file.write_text(server_file.read_text().replace("/run/antiddos-challenge-check/check.sock",str(checkpath)))
        app = http.server.ThreadingHTTPServer(("127.0.0.1",0),App)
        threading.Thread(target=app.serve_forever,daemon=True).start()
        php_binary = shutil.which("php-fpm8.4") or shutil.which("php-fpm8.3") or shutil.which("php-fpm")
        if not php_binary: raise RuntimeError("php-fpm is required for the FastCGI test")
        php_port = port()
        php = root / "index.php"
        php.write_text('<?php echo "php ".($_SERVER["REQUEST_URI"] ?? "");')
        php_config = root / "php-fpm.conf"
        php_config.write_text(f'''[global]
pid = {root}/php.pid
error_log = {root}/php.log
daemonize = no
[www]
user = {os.environ.get("USER", "nobody")}
group = {grp.getgrgid(os.getgid()).gr_name}
listen = 127.0.0.1:{php_port}
pm = static
pm.max_children = 2
''')
        php_process = None
        secret = lambda: base64.b64encode(os.urandom(32)).decode()
        keys = root / "keys.json"
        keys.write_text(json.dumps({"provider_secret":secret(),"current":{"id":"test","secret":secret()},"previous":[]}))
        keys.chmod(0o600)
        cert, key = root / "tls.crt", root / "tls.key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=example.test","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        https = port()
        nginxconf = root / "nginx.conf"
        variable = site.replace("_","_5f").replace("-","_2d")
        nginxconf.write_text(f'''pid {root}/nginx.pid;
error_log {root}/error.log notice;
events {{ worker_connections 128; }}
http {{
access_log off;
include {snippets}/http-shared.conf;
include {snippets}/http-site.conf;
server {{ listen 127.0.0.1:{https} ssl; server_name _;
ssl_certificate {cert}; ssl_certificate_key {key};
include {snippets}/server-context.conf;
location ^~ /php/ {{ try_files /missing /index.php$is_args$args; }}
location = /index.php {{
internal;
include {snippets}/fastcgi-location.conf;
include /etc/nginx/fastcgi_params;
fastcgi_param SCRIPT_FILENAME {php};
fastcgi_pass 127.0.0.1:{php_port};
access_log {log} antiddos_{site}_web if=$antiddos_{variable}_host;
}}
location / {{
include {snippets}/proxy-location.conf;
access_log {log} antiddos_{site}_web if=$antiddos_{variable}_host;
proxy_pass http://127.0.0.1:{app.server_port};
}}
}}
}}
''')
        group = grp.getgrgid(os.getgid()).gr_name
        checker_args = [binary,"challenge","--credential-file",str(keys),"--feed-socket",str(feedpath),"--check-socket",str(checkpath),"--check-group",group,"--admin-socket",str(root/"admin"/"admin.sock"),"--admin-group",group,"--metrics-db",str(root/"metrics.sqlite")]
        checker = subprocess.Popen(checker_args)
        nginx = None
        daemon = None
        try:
            php_process = subprocess.Popen([php_binary,"-F","-y",str(php_config)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            wait_path(checkpath,checker)
            subprocess.run(["nginx","-t","-e",str(root/"error.log"),"-p",str(root)+"/","-c",str(nginxconf)],check=True)
            nginx = subprocess.Popen(["nginx","-e",str(root/"error.log"),"-p",str(root)+"/","-c",str(nginxconf),"-g","daemon off;"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            context = ssl._create_unverified_context()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
            def request(host, path=None):
                path = path or f"/protected?host_marker={host}"
                req = urllib.request.Request(f"https://127.0.0.1:{https}{path}",headers={"Host":f"{host}:{https}"})
                try: response = opener.open(req,timeout=3)
                except urllib.error.HTTPError as error: response = error
                with response: return response.status, response.read().decode()
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", https), timeout=.2): break
                except OSError:
                    if nginx.poll() is not None: raise RuntimeError("nginx exited")
                    time.sleep(.05)
            daemon = subprocess.Popen([binary,"run","--config",str(conf),"--soft-feed-socket",str(feedpath),"--soft-feed-group",group],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            wait_path(feedpath,daemon)
            time.sleep(1.2)
            code, _ = request("city.example.test")
            assert code == 200, ("before rule",code)
            print("PASS ordinary visitor before rule: 200",flush=True)
            for path in ("/trigger?captcha-test=isolated", "/protected?whitelist=1"):
                connection = http.client.HTTPSConnection("127.0.0.1", https, context=context,
                                                         source_address=("127.0.0.2", 0), timeout=3)
                try:
                    connection.request("GET", path, headers={"Host": f"city.example.test:{https}"})
                    response = connection.getresponse()
                    body = response.read().decode()
                    assert response.status == 200 and body == "application " + path
                finally:
                    connection.close()
                time.sleep(.5)
            print("PASS whitelisted client triggers the same test URL and reaches application", flush=True)
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", php_port), timeout=.2): break
                except OSError:
                    if php_process.poll() is not None: raise RuntimeError("php-fpm exited")
                    time.sleep(.05)
            code, body = request("city.example.test", "/php/page?before=1")
            assert code == 200 and "php /php/page?before=1" in body, ("before rule fastcgi",code,body)
            print("PASS FastCGI rewrite before rule: 200",flush=True)
            code, _ = request("city.example.test", "/trigger?captcha-test=isolated")
            assert code == 200, ("trigger",code)
            for _ in range(100):
                try:
                    with socket.socket(socket.AF_UNIX) as sock:
                        sock.settimeout(1); sock.connect(str(checkpath))
                        sock.sendall(b'GET /__antiddos_check HTTP/1.1\r\nHost: localhost\r\nX-AntiDDoS-Host: example.test\r\nX-AntiDDoS-Authority: example.test\r\nX-AntiDDoS-Scheme: https\r\nX-AntiDDoS-IP: 127.0.0.1\r\nX-AntiDDoS-URI: /\r\nConnection: close\r\n\r\n')
                        if b' 403 ' in sock.recv(256): break
                except OSError: pass
                if daemon.poll() is not None: raise RuntimeError("LogBan daemon exited")
                time.sleep(.1)
            else: raise RuntimeError("LogBan rule did not create a soft-block decision")
            print("PASS ordinary request triggered real LogBan rule",flush=True)
            for host, expected in [("example.test",429),("city.example.test",429),("deep.city.example.test",429),("evil-example.test",200),("other.test",200)]:
                code, body = request(host)
                assert code == expected, (host,code,body[:200])
                if expected == 429: assert '<altcha-widget' in body, (host, body[:200])
                print(f"PASS {host}: {code}",flush=True)
            for path, expected_body in (
                ("/protected?retry=a%2Bb", "application /protected?retry=a%2Bb"),
                ("/php/page?retry=a%2Bb", "php /php/page?retry=a%2Bb"),
            ):
                code, body = request("city.example.test", path)
                assert code == 200 and body == expected_body, ("capacity fallback", code, body[:200])
            print("PASS challenge capacity fallback: proxy and FastCGI preserve URL", flush=True)
            # The checker limits outstanding tasks per IP; reset the isolated
            # process after probing several hostnames before the browser test.
            checker.terminate(); checker.wait(timeout=5)
            checker = subprocess.Popen(checker_args)
            wait_path(checkpath,checker)
            time.sleep(1.2)
            code, body = request("city.example.test", "/php/page?after=1")
            assert code == 429 and "<altcha-widget" in body, ("blocked fastcgi",code,body[:200])
            code, body = request("other.test", "/php/page?after=1")
            assert code == 200 and "php /php/page?after=1" in body, ("unrelated fastcgi",code,body[:200])
            print("PASS FastCGI rewrite: site 429, unrelated host 200",flush=True)
            checker.terminate(); checker.wait(timeout=5)
            checker = subprocess.Popen(checker_args)
            wait_path(checkpath,checker)
            time.sleep(1.2)
            subprocess.run(["node",str(ROOT/"tests/integration/softblock/wildcard_browser.mjs"),str(https)],cwd=ROOT,check=True,timeout=180)
            time.sleep(.2)
            lines = log.read_text().splitlines()
            # Unrelated hosts must not be written to the site-specific source.
            assert all("evil-example.test" not in line and "other.test" not in line for line in lines)
        finally:
            if nginx:
                nginx.terminate()
                nginx.wait(timeout=5)
            checker.terminate()
            checker.wait(timeout=5)
            if daemon:
                daemon.terminate(); daemon.wait(timeout=5)
            if php_process:
                php_process.terminate(); php_process.wait(timeout=5)
            app.shutdown(); app.server_close()

if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
