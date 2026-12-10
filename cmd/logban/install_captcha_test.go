package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallerMissingCaptchaLog(t *testing.T) {
	data, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	start := strings.Index(text, "missing_logs_only_captcha() {")
	if start < 0 {
		t.Fatal("missing installer function")
	}
	end := strings.Index(text[start:], "\n}\n")
	if end < 0 {
		t.Fatal("missing installer function end")
	}
	function := text[start : start+end+2]
	path := filepath.Join(t.TempDir(), "config.json")
	config := `{"log_sources":{"captcha":{"path":"/tmp/captcha.log"},"web":{"path":"/tmp/web.log"}},"soft_block":{"sites":{"site":{"log_sources":["captcha"]}}}}`
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, messages string
		ok             bool
	}{
		{"prepared", `level=WARN msg="log file does not exist; waiting for creation" path=/tmp/captcha.log`, true},
		{"ordinary", `level=WARN msg="log file does not exist; waiting for creation" path=/tmp/web.log`, false},
		{"mixed", "level=WARN msg=\"log file does not exist; waiting for creation\" path=/tmp/captcha.log\nlevel=WARN msg=\"log file does not exist; waiting for creation\" path=/tmp/web.log", false},
		{"missing path", `level=WARN msg="log file does not exist; waiting for creation"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", function+"\nmissing_logs_only_captcha \"$TEST_MESSAGES\"")
			cmd.Env = append(os.Environ(), "config_path="+path, "TEST_MESSAGES="+tc.messages)
			err := cmd.Run()
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestInstallerRepairsExistingHistoryStateACL(t *testing.T) {
	data, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		`test -r "$path/history-jobs.json"`,
		`os.open("history-jobs.json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)`,
		`stat.S_ISREG(state_metadata.st_mode)`,
		`state_metadata.st_nlink != 1`,
		`grant(state_fd, "rw-")`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("installer history ACL repair is missing %q", want)
		}
	}
}
