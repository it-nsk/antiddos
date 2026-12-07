#!/usr/bin/env python3
"""Real single-site MVP acceptance using generated includes and ordinary GETs."""
import argparse
import base64
from contextlib import ExitStack
import grp
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
FORMAT = '$remote_addr [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" $antiddos_response_origin'


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main(directory):
    group = grp.getgrgid(os.getgid()).gr_name
    binary = directory / "antiddos"
    check_socket = directory / "check" / "check.sock"
    feed_socket = directory / "feed.sock"
    admin_socket = directory / "admin" / "admin.sock"
    config_path = directory / "daemon.json"
    nginx_port, app_port = free_port(), free_port()
    commands, results = [], {}

    def record():
        (directory / "results.json").write_text(json.dumps(results, indent=2) + "\n")
        (directory / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")

    def run(*args):
        process = subprocess.run(args, cwd=ROOT, text=True, capture_output=True)
        commands.append({"args": args, "exit": process.returncode,
                         "stdout": process.stdout, "stderr": process.stderr})
        record()
        process.check_returncode()
        return (process.stdout + process.stderr).strip()

    def start(stack, name, *args):
        log = stack.enter_context((directory / (name + ".log")).open("wb"))
        process = subprocess.Popen(args, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        entry = {"args": args, "pid": process.pid}
        commands.append(entry)

        def stop():
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            entry["exit"] = process.returncode
            record()

        stack.callback(stop)
        record()
        return process

    def request(path, client="127.0.0.1"):
        connection = http.client.HTTPSConnection("127.0.0.1", nginx_port, timeout=3,
                     source_address=(client, 0), context=ssl._create_unverified_context())
        try:
            connection.request("GET", path, headers={"Host": f"example.test:{nginx_port}"})
            response = connection.getresponse()
            body = response.read().decode()
            return {"status": response.status, "origin": response.getheader("X-AntiDDoS-Response-Origin"),
                    "widget": "<altcha-widget" in body}
        finally:
            connection.close()

    def checker_health():
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(2)
            sock.connect(str(admin_socket))
            sock.sendall(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            response = http.client.HTTPResponse(sock)
            response.begin()
            return json.loads(response.read())["health"]

    def wait_for(probe, expected, process, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and process.poll() is None:
            try:
                observed = probe()
                if observed == expected:
                    return observed
            except OSError:
                pass
            time.sleep(.05)
        raise RuntimeError(f"probe did not reach {expected!r}; inspect process logs")

    def expect(name, observed, expected):
        results[name] = observed
        record()
        if observed != expected:
            raise RuntimeError(f"{name}: expected {expected!r}, observed {observed!r}")

    allow = {"status": 200, "origin": "application", "widget": False}
    captcha = {"status": 429, "origin": "challenge", "widget": True}
    config = {
        "log_sources": {"web": {"path": str(directory / "access.log"), "format": "nginx_custom",
                               "log_format": FORMAT}},
        "database_path": str(directory / "state.sqlite"),
        "start_position": "beginning", "block_mode": "hybrid", "block_duration": "2m",
        "soft_block": {"cookie_ttl": "1m", "sites": {"main": {"hosts": ["example.test"], "log_sources": ["web"]}}},
        "engine": {"ignore_ips": ["127.0.0.2"], "rules": [
            {"id": "captcha", "action": "soft_block", "log_source": "web",
             "path_regex": "^/trigger$", "window": "10s", "threshold": 2, "group_by": "ip"}]},
    }
    config_path.write_text(json.dumps(config, indent=2) + "\n")
    results["build"] = {"commit": run("git", "rev-parse", "HEAD"), "nginx": run("nginx", "-v"),
                        "go": run("go", "version"), "https_port": nginx_port, "upstream_port": app_port}
    run("go", "build", "-o", str(binary), "./cmd/antiddos")
    keys = directory / "keys.json"
    tls_key = directory / "tls.key"
    with ExitStack() as stack:
        stack.callback(keys.unlink, missing_ok=True)
        stack.callback(tls_key.unlink, missing_ok=True)
        with open(keys, "w", opener=lambda path, flags: os.open(path, flags, 0o600)) as key_file:
            provider, cookie = (base64.b64encode(os.urandom(32)).decode() for _ in range(2))
            json.dump({"provider_secret": provider, "current": {"id": "test", "secret": cookie}}, key_file)
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", str(tls_key), "-out", str(directory / "tls.crt"), "-subj", "/CN=example.test")
        snippets = directory / "snippets"
        run(str(binary), "nginx-snippet", "--config", str(config_path),
            "--site", "main", "--output", str(snippets), "--write")
        server = snippets / "server-context.conf"
        server.write_text(server.read_text().replace("/run/antiddos-challenge-check/check.sock", str(check_socket)))
        nginx_config = (ROOT / "tests/integration/softblock/nginx_mvp.conf").read_text()
        (directory / "nginx.conf").write_text(nginx_config.replace("@DIR@", str(directory))
            .replace("@HTTPS@", str(nginx_port)).replace("@APP@", str(app_port)))
        nginx_args = ("nginx", "-e", str(directory / "bootstrap.log"), "-p", str(directory) + "/", "-c", "nginx.conf")
        run(*nginx_args, "-t")
        checker = start(stack, "checker", str(binary), "challenge", "--credential-file", str(keys),
                        "--feed-socket", str(feed_socket), "--check-socket", str(check_socket), "--check-group", group,
                        "--admin-socket", str(admin_socket), "--admin-group", group,
                        "--metrics-db", str(directory / "metrics.sqlite"))
        wait_for(check_socket.exists, True, checker)
        start(stack, "upstream", sys.executable, str(Path(__file__).with_name("nginx_contract.py")),
              "--serve", "upstream", str(app_port))
        nginx = start(stack, "nginx", *nginx_args, "-g", "daemon off; master_process off;")
        daemon = start(stack, "daemon", str(binary), "run", "--config", str(config_path),
                       "--soft-feed-socket", str(feed_socket), "--soft-feed-group", group)
        wait_for(feed_socket.exists, True, daemon)
        expect("checker_health", wait_for(checker_health, "ready", checker), "ready")
        wait_for(lambda: request("/page"), allow, nginx)
        expect("ordinary", request("/page"), allow)
        for ip in ("127.0.0.2", "127.0.0.1"):
            for count in (1, 2):
                expect(f"trigger_{ip}_{count}", request("/trigger", ip), allow)

        def decisions():
            with sqlite3.connect(config["database_path"]) as db:
                return db.execute("SELECT site_id,rule_id,source_id,ip,created_at_unix_ms,expires_at_unix_ms "
                                  "FROM soft_block_decisions").fetchall()

        expect("active_captcha", wait_for(lambda: request("/page"), captcha, nginx), captcha)
        rows = decisions()
        expect("decision_keys", [list(row[:4]) for row in rows], [["main", "captcha", "web", "127.0.0.1"]])
        created, expires = rows[0][4:]
        expect("decision_duration_ms", expires - created, 120000)
        results["decision_expires_unix_ms"] = expires
        expect("whitelist", request("/page", "127.0.0.2"), allow)
        browser_output = directory / "browser.json"
        browser = start(stack, "browser", "node", str(Path(__file__).with_name("mvp_browser.mjs")),
                        f"https://example.test:{nginx_port}", str(browser_output))
        if browser.wait(timeout=105):
            raise RuntimeError("browser failed; see browser.log")
        results["browser"] = json.loads(browser_output.read_text())
        record()
        expect("pass_expired_before_decision", results["browser"]["after_pass_expiry_unix_ms"] < expires, True)
        expect("no_extension", decisions(), rows)
        time.sleep(max(0, expires / 1000 - time.time() + .2))
        expect("decision_expired", request("/page"), allow)
        expect("checker_healthy_after_expiry", checker_health(), "ready")
        lines = (directory / "access.log").read_text().splitlines()
        expect("response_origins", sorted({line.rsplit(" ", 1)[-1] for line in lines}),
               ["application", "challenge", "service"])


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    output = parser.parse_args().output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    main(output)
    print(f"MVP acceptance passed: {output / 'results.json'}")
