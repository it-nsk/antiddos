"""Validate the Quick Start includes with real Nginx and the built CLI."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("nginx_discovery", Path(__file__).with_name("discover-nginx-domains.py"))
discovery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(discovery)


def main(binary):
    with tempfile.TemporaryDirectory(prefix="logban-captcha-nginx-") as directory:
        root = Path(directory)
        nginx_config = root / "nginx.conf"
        snippets = root / "snippets"
        log_path = root / "captcha.log"
        private_key = root / "tls.key"
        certificate = root / "tls.crt"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=example.test", "-keyout", str(private_key), "-out", str(certificate)],
                       check=True, capture_output=True)
        config = f"""
pid {root / 'nginx.pid'};
events {{}}
http {{
    access_log {root / 'business.log'} combined;
    server {{
        listen 127.0.0.1:18443 ssl;
        server_name example.test;
        ssl_certificate {certificate};
        ssl_certificate_key {private_key};
        location = / {{
            proxy_pass http://127.0.0.1:18444;
        }}
    }}
}}
"""
        report = {str(nginx_config): config}
        assert len(discovery.active_https_servers(report, "example.test")) == 1
        assert discovery.active_https_servers(report, "ample.test") == []
        duplicate = config.replace("server_name example.test;", "server_name example.test;", 1)
        duplicate = duplicate.replace("    server {", "    server { listen 18445 ssl; server_name example.test; }\n    server {", 1)
        assert len(discovery.active_https_servers({str(nginx_config): duplicate}, "example.test")) == 2
        selected = discovery.captcha_locations(report)
        multi = config.replace("server_name example.test;", "server_name example.test *.example.test;")
        multi = multi.replace("        location /", "        location = / { proxy_pass http://127.0.0.1:18444; }\n        location = /assets/app.js { root /srv/www; }\n        location ~ \\.php$ { fastcgi_pass 127.0.0.1:18445; }\n        location /")
        planned = discovery.plan_existing_site({str(nginx_config): multi}, "example.test",
                                               snippets, "quickstart", "web", log_path,
                                               protected_paths=["^/$"])
        assert sum(len(items) for items in planned.values()) == 4
        assert sum("proxy-location.conf" in insertion for _, insertion in planned[str(nginx_config)]) == 1
        assert not any("antiddos_quickstart_web" in insertion
                       for _, insertion in planned[str(nginx_config)])
        # No explicit --location means all eligible application locations are
        # connected; arbitrary detection regexes are intentionally ignored.
        automatic = discovery.plan_existing_site({str(nginx_config): multi}, "example.test",
                                                  snippets, "quickstart", "web", log_path)
        assert sum("proxy-location.conf" in insertion for _, insertion in automatic[str(nginx_config)]) == 1
        try:
            discovery.plan_existing_site({str(nginx_config): multi}, "example.test",
                                         snippets, "quickstart", "web", log_path,
                                         protected_paths=["^/api/"])
        except ValueError as error:
            assert "prefix regex" in str(error)
        else:
            raise AssertionError("a URL prefix without a matching Nginx location was accepted")
        selective_config = multi.replace(
            "        location / {",
            "        location /assets/ { root /srv/www; }\n        location /login/ {\n            access_log " + str(root / "business.log") + " combined;\n            proxy_pass http://127.0.0.1:18444;\n        }\n        location / {",
        )
        selective = discovery.plan_existing_site({str(nginx_config): selective_config}, "example.test",
                                                  snippets, "quickstart", "web", log_path,
                                                  protected_paths=["^/$"])
        assert sum(len(items) for items in selective.values()) == 4, selective
        vhost_edits = selective[str(nginx_config)]
        assert all("/assets/" not in insertion for _, insertion in vhost_edits)
        assert sum("proxy-location.conf" in insertion for _, insertion in vhost_edits) == 1
        assert not any("antiddos_quickstart_web" in insertion
                       for _, insertion in vhost_edits)
        prefix_config = multi.replace(
            "        location = / {",
            "        location /api/ { proxy_pass http://127.0.0.1:18444; }\n        location = / {",
        )
        prefix_plan = discovery.plan_existing_site({str(nginx_config): prefix_config}, "example.test",
                                                    snippets, "quickstart", "web", log_path,
                                                    protected_paths=["/api/"])
        prefix_insertions = [insertion for _, insertion in prefix_plan[str(nginx_config)]]
        assert sum("proxy-location.conf" in insertion for insertion in prefix_insertions) == 1
        assert not any("antiddos_quickstart_web" in insertion
                       for insertion in prefix_insertions)
        front_controller = config.replace(
            "        location = / {\n            proxy_pass http://127.0.0.1:18444;\n        }",
            "        location / { try_files $uri /index.php$is_args$args; }\n"
            "        location ~ ^/index\\.php(/|$) { internal; fastcgi_pass 127.0.0.1:18445; }",
        )
        front_plan = discovery.plan_existing_site({str(nginx_config): front_controller}, "example.test",
                                                   snippets, "quickstart", "web", log_path,
                                                   protected_paths=["^/$"])
        assert sum("fastcgi-location.conf" in insertion for _, insertion in front_plan[str(nginx_config)]) == 1
        assert not any("http-location.conf" in insertion for _, insertion in front_plan[str(nginx_config)])
        for offset, insertion in sorted(planned[str(nginx_config)], reverse=True):
            multi = multi[:offset] + insertion + multi[offset:]
        assert multi.count(f"access_log {root / 'business.log'} combined;") == 1
        assert not any('antiddos_quickstart_web if=$antiddos_quickstart_host' in insertion
                       for _, insertion in planned[str(nginx_config)])
        already_connected = multi
        already_files = {str(nginx_config): already_connected,
                         str(snippets / "http-shared.conf"): "map $sent_http_x_antiddos_response_origin $antiddos_response_origin { default application; }\n",
                         str(snippets / "http-site.conf"): "log_format antiddos_quickstart_web '$remote_addr $antiddos_response_origin';\n",
                         str(snippets / "server-context.conf"): "# Include inside each matching HTTPS server block for site quickstart.\n"}
        repeat = discovery.plan_existing_site(already_files, "example.test",
                                               snippets, "quickstart", "web", log_path,
                                               protected_paths=["^/$"])
        assert not any("proxy-location.conf" in insertion and insertion.endswith("\n")
                       for insertions in repeat.values() for _, insertion in insertions)
        edits = discovery.captcha_edits(*selected, snippets, log_path, "web")
        updated = config
        for offset, text in sorted(edits[str(nginx_config)], reverse=True):
            updated = updated[:offset] + text + updated[offset:]
        assert updated.count(f"access_log {root / 'business.log'} combined;") == 1
        assert f'access_log "{log_path}" antiddos_quickstart_web' not in updated
        nginx_config.write_text(updated)
        daemon = root / "daemon.json"
        daemon.write_text(json.dumps({
            "log_sources": {"web": {"path": str(log_path), "format": "nginx_custom",
                                      "log_format": '$remote_addr [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" $antiddos_response_origin'}},
            "block_mode": "dry_run",
            "soft_block": {"cookie_ttl": "30m", "sites": {
                "quickstart": {"hosts": ["example.test"], "log_sources": ["web"]},
            }},
            "engine": {"rules": [{"id": "test", "action": "soft_block", "log_source": "web",
                                  "path_regex": "^/$", "window": "5s", "threshold": 2, "group_by": "ip"}]},
        }))
        subprocess.run([binary, "nginx-snippet", "--config", str(daemon), "--site", "quickstart",
                        "--output", str(snippets), "--write"], check=True)
        subprocess.run(["nginx", "-t", "-e", str(root / "nginx.log"), "-p", directory + "/", "-c", "nginx.conf"], check=True)
        nginx_config.write_text(multi)
        subprocess.run(["nginx", "-t", "-e", str(root / "nginx.log"), "-p", directory + "/", "-c", "nginx.conf"], check=True)
        dump = subprocess.run(["nginx", "-T", "-e", "stderr", "-p", directory + "/", "-c",
                               str(nginx_config)], check=True, capture_output=True, text=True)
        repeat = discovery.plan_existing_site(discovery.config_files(dump.stdout), "example.test",
                                               snippets, "quickstart", "web", log_path,
                                               protected_paths=["^/$"])
        assert not any(repeat.values()), repeat
        print("PASS repeat connection leaves application config unchanged")
        for directive in ("uwsgi_pass 127.0.0.1:18444", "scgi_pass 127.0.0.1:18444",
                          "set $memcached_key $uri; memcached_pass 127.0.0.1:18444"):
            candidate = config.replace("proxy_pass http://127.0.0.1:18444", directive)
            plan = discovery.plan_existing_site({str(nginx_config): candidate}, "example.test",
                                                snippets, "quickstart", "web", root / "business.log",
                                                protected_paths=["^/$"])
            for offset, insertion in sorted(plan[str(nginx_config)], reverse=True):
                candidate = candidate[:offset] + insertion + candidate[offset:]
            nginx_config.write_text(candidate)
            checked = subprocess.run(["nginx", "-t", "-e", "stderr", "-p", directory + "/", "-c",
                                      str(nginx_config)], capture_output=True, text=True)
            assert checked.returncode == 0, (directive, checked.stderr)
        static_candidate = config.replace("proxy_pass http://127.0.0.1:18444", f"root {root}")
        try:
            discovery.plan_existing_site({str(nginx_config): static_candidate}, "example.test",
                                         snippets, "quickstart", "web", root / "business.log",
                                         protected_paths=["^/$"])
        except ValueError as error:
            assert "no exact Nginx application location" in str(error)
        else:
            raise AssertionError("static-only site unexpectedly received CAPTCHA checker")
        stale_static = static_candidate.replace(f"root {root};", f"root {root};\n            include {snippets}/proxy-location.conf;")
        try:
            discovery.plan_existing_site({str(nginx_config): stale_static}, "example.test",
                                         snippets, "quickstart", "web", root / "business.log",
                                         protected_paths=["^/$"])
        except ValueError as error:
            assert "no exact Nginx application location" in str(error)
        else:
            raise AssertionError("static-only stale location unexpectedly accepted")
        mixed_stale = multi.replace("        location = /assets/app.js { root /srv/www; }",
                                    "        location = /assets/app.js {\n            include " + str(snippets / "proxy-location.conf") + ";\n            root /srv/www;\n        }")
        migration_files = {str(nginx_config): mixed_stale,
                           str(snippets / "http-shared.conf"): "map $sent_http_x_antiddos_response_origin $antiddos_response_origin { default application; }\n",
                           str(snippets / "http-site.conf"): "log_format antiddos_quickstart_web '$remote_addr $antiddos_response_origin';\n",
                           str(snippets / "server-context.conf"): "# Include inside each matching HTTPS server block for site quickstart.\n"}
        migration = discovery.plan_existing_site(migration_files, "example.test",
                                                  snippets, "quickstart", "web", root / "business.log")
        migrated = discovery.apply_location_plan(mixed_stale, migration[str(nginx_config)], snippets)
        assert "/assets/app.js {\n            include" not in migrated
        assert migrated.count(str(snippets / "proxy-location.conf")) == 1
        already_all = mixed_stale.replace("location = / { proxy_pass", "location = / {\n            include " + str(snippets / "proxy-location.conf") + ";\n            proxy_pass")
        already_plan = discovery.plan_existing_site(migration_files | {str(nginx_config): already_all}, "example.test",
                                                     snippets, "quickstart", "web", root / "business.log")
        assert str(nginx_config) in already_plan
        already_migrated = discovery.apply_location_plan(already_all, already_plan[str(nginx_config)], snippets)
        assert "/assets/app.js {\n            include" not in already_migrated
        assert already_migrated.count(str(snippets / "proxy-location.conf")) == 1
        quantifier = "location ~ ^/item/[0-9]{1,2}$ {\n    include " + str(snippets / "proxy-location.conf") + ";\n    root /srv/www;\n}\n"
        quantifier_out = discovery.apply_location_plan(quantifier, [(0, "\n    include " + str(snippets / "fastcgi-location.conf") + ";\n")], snippets)
        assert str(snippets / "proxy-location.conf") not in quantifier_out
        assert str(snippets / "fastcgi-location.conf") in quantifier_out
        print("PASS real nginx -t for uWSGI, SCGI and memcached; static root stays unprotected")
        for unsupported in (
            config.replace("server_name example.test", "server_name example.test *.example.test"),
            config.replace("proxy_pass", "auth_request /existing; proxy_pass"),
            config.replace("proxy_pass", "add_header X-Test 1; proxy_pass"),
        ):
            try:
                discovery.captcha_locations({str(nginx_config): unsupported})
            except ValueError:
                continue
            raise AssertionError("an incompatible vhost was selected")
        # A stale sites-enabled copy must never be selected when Nginx
        # loads only conf.d. Exercise the public preview command.
        active = root / "conf.d"
        active.mkdir()
        inactive = root / "sites-enabled"
        inactive.mkdir()
        start = config.index("    server {")
        vhost = config[start:config.rfind("}")]
        (active / "site.conf").write_text(vhost)
        (inactive / "site.conf").write_text(vhost)
        nginx_config.write_text(config[:start] + f"include {active}/*.conf;\n}}\n")
        (active / "site.conf").write_text(vhost)
        result = subprocess.run(
            [sys.executable, "-B", discovery.__file__, "-p", directory + "/", "-c",
             str(nginx_config), "--connect-site", "quickstart", "--logban-config",
             str(daemon), "--snippets", str(snippets)],
            capture_output=True, text=True, check=True,
        )
        assert str(active / "site.conf") in result.stdout, result.stdout
        assert str(inactive) not in result.stdout, result.stdout
        assert (active / "site.conf").read_text() == vhost
        preview = [sys.executable, "-B", discovery.__file__, "-p", directory + "/", "-c",
                   str(nginx_config), "--connect-site", "quickstart", "--logban-config",
                   str(daemon), "--snippets", str(snippets), "--https-port", "18443"]
        site_file = active / "site.conf"
        panel_file = active / "admin.conf"
        public = vhost
        panel = vhost.replace("127.0.0.1:18443 ssl", "127.0.0.1:17002 ssl")
        standard = vhost.replace("127.0.0.1:18443 ssl", "443 ssl")
        for listen in ("443", "127.0.0.1:443", "[::1]:443"):
            public_443 = standard.replace("listen 443", f"listen {listen}")
            in_memory = {str(nginx_config): config[:start] + public_443 + panel + "}\n"}
            matches = discovery.connection_https_servers(in_memory, "example.test")
            assert len(matches) == 1 and any(item.words == ["listen", listen, "ssl"] for item in matches[0][1].children)
        site_file.write_text(public)
        panel_file.write_text(panel)
        distinct_ports = subprocess.run(preview, capture_output=True, text=True)
        assert distinct_ports.returncode == 0, distinct_ports.stderr
        assert str(site_file) in distinct_ports.stdout and str(panel_file) not in distinct_ports.stdout
        assert site_file.read_text() == public and panel_file.read_text() == panel
        panel_file.write_text(public.replace("127.0.0.1:18443", "127.0.0.2:18443"))
        same_port = subprocess.run(preview, capture_output=True, text=True)
        assert same_port.returncode != 0 and "found 2" in same_port.stderr, same_port
        print("PASS default selection prefers port 443; real Nginx preview selects an explicit port and rejects ambiguity")
        site_file.write_text(vhost)
        panel_file.unlink()
        backup = root / "backup"
        backup.mkdir()
        main_text = nginx_config.read_text()
        active_file = active / "site.conf"
        new_fragment = root / "new-fragment.conf"
        previous_fragment = root / "previous-fragment.conf"
        previous_fragment.write_text("# old version\n")
        try:
            discovery.write_and_validate({
                nginx_config: (main_text, main_text + "# staged\n", nginx_config.stat()),
                active_file: (vhost, vhost + "\ninvalid_logban_test_directive;\n", active_file.stat()),
                new_fragment: (None, "# new\n", None),
                previous_fragment: ("# old version\n", "# new version\n", previous_fragment.stat()),
            }, backup, ["nginx", "-t", "-e", "stderr", "-p", directory + "/", "-c", str(nginx_config)])
        except subprocess.CalledProcessError as error:
            assert "invalid_logban_test_directive" in error.stderr
        else:
            raise AssertionError("invalid configuration unexpectedly passed nginx -t")
        assert nginx_config.read_bytes() == main_text.encode()
        assert active_file.read_bytes() == vhost.encode()
        assert (backup / "1.original").read_bytes() == vhost.encode()
        assert not new_fragment.exists()
        assert previous_fragment.read_text() == "# old version\n"
        print("PASS failed nginx -t restores both files byte for byte")
        print("Quick Start nginx -t and unsupported-configuration checks passed")


if __name__ == "__main__":
    main(os.path.abspath(sys.argv[1]))
