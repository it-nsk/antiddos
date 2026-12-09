package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestMigrateLegacyInstall exercises the real migration script after rewriting
// its absolute host paths into a temporary tree. No host service or account is
// touched; the command stubs model the small systemctl/account surface used by
// the script.
func TestMigrateLegacyInstall(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeStub := func(name, body string) {
		t.Helper()
		path := filepath.Join(binDir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeStub("getent", "exit 2")
	writeStub("id", "exit 1")
	writeStub("getfacl", "exit 1")
	writeStub("setfacl", "exit 1")
	writeStub("groupadd", "exit 0")
	writeStub("useradd", "exit 0")
	writeStub("usermod", "exit 0")
	writeStub("chown", "exit 0")
	writeStub("install", `
args=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o|-g) shift 2 ;;
    *) args="$args \"$1\""; shift ;;
  esac
done
eval /usr/bin/install $args`)
	writeStub("systemctl", `
case "$1" in
  stop) exit 0 ;;
  disable) exit 0 ;;
  daemon-reload) exit 0 ;;
  is-active) exit 1 ;;
  *) exit 0 ;;
esac`)

	etc := filepath.Join(root, "etc")
	state := filepath.Join(root, "var", "lib")
	for _, dir := range []string{
		filepath.Join(etc, "antiddos"), filepath.Join(etc, "default"),
		filepath.Join(etc, "systemd", "system", "antiddos.service.d"),
		filepath.Join(etc, "nginx", "snippets", "antiddos-soft-block"),
		filepath.Join(state, "antiddos"), filepath.Join(state, "antiddos-web"), filepath.Join(state, "antiddos-challenge"),
		filepath.Join(etc, "antiddos-challenge"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, value string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), mode); err != nil {
			t.Fatal(err)
		}
	}
	oldDB := filepath.Join(state, "antiddos", "antiddos.sqlite")
	write(oldDB, "sqlite", 0o660)
	write(oldDB+"-wal", "wal", 0o660)
	write(oldDB+"-shm", "shm", 0o660)
	challengeDB := filepath.Join(state, "antiddos-challenge", "metrics.sqlite")
	write(challengeDB, "metrics", 0o600)
	write(challengeDB+"-wal", "wal", 0o600)
	write(challengeDB+"-shm", "shm", 0o600)
	write(filepath.Join(etc, "antiddos", "config.json"), `{"database_path":"`+oldDB+`"}`, 0o640)
	write(filepath.Join(etc, "default", "antiddos"), "ANTIDDOS_LOG_FILE=/var/log/nginx/access.log\n", 0o640)
	write(filepath.Join(etc, "default", "antiddos-web"), "ANTIDDOS_WEB_ORIGIN=https://example.test\n", 0o640)
	write(filepath.Join(etc, "systemd", "system", "antiddos.service"), "[Service]\n", 0o644)
	write(filepath.Join(etc, "nginx", "snippets", "antiddos-soft-block", "site.conf"), "proxy_pass http://unix:/run/antiddos-challenge-check/check.sock;\n", 0o644)
	legacyBin := filepath.Join(root, "usr", "local", "bin")
	if err := os.MkdirAll(legacyBin, 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(legacyBin, "antiddos"), "binary", 0o755)

	script := migrationScriptCopy(t, root)
	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("migration failed: %v\n%s", err, output)
	}
	newDB := filepath.Join(state, "logban", "logban.sqlite")
	if _, err := os.Stat(newDB); err != nil {
		t.Fatalf("new database missing: %v", err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(newDB + suffix); err != nil {
			t.Errorf("database sidecar %q missing: %v", suffix, err)
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(filepath.Join(state, "logban-challenge", "metrics.sqlite") + suffix); err != nil {
			t.Errorf("challenge metrics sidecar %q missing: %v", suffix, err)
		}
	}
	if target, err := os.Readlink(filepath.Join(etc, "antiddos")); err != nil || target != filepath.Join(etc, "logban") {
		t.Errorf("legacy config link = %q, %v", target, err)
	}
	config, _ := os.ReadFile(filepath.Join(etc, "logban", "config.json"))
	if !strings.Contains(string(config), filepath.Join(state, "logban", "logban.sqlite")) {
		t.Errorf("database path was not migrated: %s", config)
	}
	env, _ := os.ReadFile(filepath.Join(etc, "default", "logban"))
	if strings.Contains(string(env), "ANTIDDOS_") || !strings.Contains(string(env), "LOGBAN_") {
		t.Errorf("environment keys were not migrated: %s", env)
	}
	snippet, _ := os.ReadFile(filepath.Join(etc, "nginx", "snippets", "antiddos-soft-block", "site.conf"))
	if !strings.Contains(string(snippet), "/run/logban-challenge-check/") {
		t.Errorf("socket path was not migrated: %s", snippet)
	}
}

func TestMigrateLegacyInstallRefusesActiveUnit(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	for _, dir := range []string{binDir, filepath.Join(root, "etc", "antiddos"), filepath.Join(root, "etc", "systemd", "system"), filepath.Join(root, "var", "lib", "antiddos")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"getent", "groupadd", "useradd", "usermod", "chown"} {
		stub(name, "exit 0")
	}
	stub("systemctl", `if [ "$1" = stop ]; then exit 1; fi; if [ "$1" = is-active ]; then exit 0; fi; exit 0`)
	oldDB := filepath.Join(root, "var", "lib", "antiddos", "antiddos.sqlite")
	if err := os.WriteFile(oldDB, []byte("live"), 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "antiddos", "config.json"), []byte(`{"database_path":"`+oldDB+`"}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "systemd", "system", "antiddos.service"), []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", migrationScriptCopy(t, root))
	cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if output, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("migration unexpectedly succeeded: %s", output)
	}
	if _, err := os.Stat(filepath.Join(root, "etc", "logban")); !os.IsNotExist(err) {
		t.Fatalf("migration copied config despite active legacy unit: %v", err)
	}
}

func TestMigrateLegacyInstallCopiesNamedLogACL(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	for _, dir := range []string{binDir, filepath.Join(root, "etc", "antiddos"), filepath.Join(root, "etc", "default"), filepath.Join(root, "var", "log", "legacy"), filepath.Join(root, "var", "lib", "antiddos")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"getent", "groupadd", "useradd", "usermod", "chown"} {
		stub(name, "exit 0")
	}
	stub("id", `case "$1" in -Gn) echo "antiddos adm" ;; -u) case "$2" in antiddos) echo 1001 ;; logban) echo 1002 ;; esac ;; esac`)
	stub("systemctl", `case "$1" in is-active) exit 1 ;; *) exit 0 ;; esac`)
	stub("getfacl", `printf 'user::rwx\nuser:1001:r-x #effective:r--\ndefault:user:1001:r-x\n'`)
	aclLog := filepath.Join(root, "setfacl.log")
	stub("setfacl", `printf '%s\n' "$*" >> "$ACL_LOG"`)
	oldLog := filepath.Join(root, "var", "log", "legacy", "access.log")
	if err := os.WriteFile(oldLog, []byte("log"), 0o640); err != nil {
		t.Fatal(err)
	}
	oldDB := filepath.Join(root, "var", "lib", "antiddos", "antiddos.sqlite")
	if err := os.WriteFile(oldDB, []byte("db"), 0o660); err != nil {
		t.Fatal(err)
	}
	mappedLog := filepath.Join(root, "var", "log", "legacy", "access.log")
	config := `{"log_sources":{"web":{"path":"` + mappedLog + `"}},"database_path":"` + oldDB + `"}`
	if err := os.WriteFile(filepath.Join(root, "etc", "antiddos", "config.json"), []byte(config), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "default", "antiddos"), []byte("ANTIDDOS_LOG_FILE="+mappedLog+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", migrationScriptCopy(t, root))
	cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"), "ACL_LOG="+aclLog)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("migration failed: %v\n%s", err, output)
	}
	log, err := os.ReadFile(aclLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "-n -m u:logban:r-x") || !strings.Contains(string(log), "-n -m d:u:logban:r-x") {
		t.Fatalf("ACL was not copied without recalculating the mask: %s", log)
	}
}

func migrationScriptCopy(t *testing.T, root string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "scripts", "migrate-legacy-install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	script = regexp.MustCompile(`(?s)if \[\[ \$\{EUID.*?\nfi\n\n`).ReplaceAllString(script, "")
	for _, path := range []string{"/etc", "/var/lib", "/usr/local", "/var/log"} {
		script = strings.ReplaceAll(script, path, filepath.Join(root, strings.TrimPrefix(path, "/")))
	}
	path := filepath.Join(root, "migrate.sh")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}
