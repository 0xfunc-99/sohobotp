// Package pamsetup shows the QR code of a new SohobOTP user during a Linux sign-in.
//
// PAM runs "sohobotp-agent pam-setup" (pam_exec, as root) after the password step and before
// the code step, when the policy lets users set up their code at sign-in. What it prints is
// shown to the person signing in, so it prints a QR code only when:
//   - the account is a local one, not root;
//   - the password typed is right: checked here again (unix_chkpwd), because on some
//     distributions PAM goes on to the next step after a wrong password;
//   - the portal says this account has no code yet.
//
// In every other case, and on any error, it prints nothing and the sign-in goes on as usual: the
// code step that follows always decides.
package pamsetup

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Result is the portal's answer for an account without a code.
type Result struct {
	User   string   `json:"user"`
	Secret string   `json:"secret"`
	QR     []string `json:"qr"`
}

// Env is what Run needs from the machine; replaced in tests.
type Env struct {
	Getenv        func(string) string
	ReadFile      func(string) ([]byte, error)
	CheckPassword func(user string, password []byte) bool
	Ask           func(user string) (*Result, error) // nil: nothing to set up
}

var (
	userRe = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	// a lock-out after wrong passwords must not be bypassed by the check here
	lockoutRe = regexp.MustCompile(`(?m)^\s*-?auth\s[^#\n]*\bpam_(faillock|tally2?)\.so\b`)
	rowRe     = regexp.MustCompile(`^[01]+$`)
	secretRe  = regexp.MustCompile(`^[A-Z2-7 ]{16,80}$`)
)

// Run prints the QR code to out, or nothing.
func Run(env Env, in io.Reader, out io.Writer) error {
	user := env.Getenv("PAM_USER")
	if env.Getenv("PAM_TYPE") != "auth" || !userRe.MatchString(user) {
		return nil
	}
	if !localUser(env, user) || lockout(env) {
		return nil
	}
	password, err := io.ReadAll(io.LimitReader(in, 4096))
	if err != nil {
		return err
	}
	if i := bytes.IndexByte(password, 0); i >= 0 {
		password = password[:i]
	}
	if len(password) == 0 || !env.CheckPassword(user, password) {
		return nil
	}
	result, err := env.Ask(user)
	if err != nil || result == nil {
		return err
	}
	if result.User != user {
		return errors.New("the portal answered for another account")
	}
	text, err := Screen(result)
	if err != nil {
		return err
	}
	_, err = io.WriteString(out, text)
	return err
}

func localUser(env Env, user string) bool {
	raw, err := env.ReadFile("/etc/passwd")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) == 7 && f[0] == user {
			return f[2] != "0"
		}
	}
	return false
}

func lockout(env Env) bool {
	files := []string{"common-auth", "password-auth", "system-auth", "system-login"}
	if s := env.Getenv("PAM_SERVICE"); regexp.MustCompile(`^[a-z0-9_-]+$`).MatchString(s) {
		files = append(files, s)
	}
	for _, f := range files {
		if raw, err := env.ReadFile("/etc/pam.d/" + f); err == nil && lockoutRe.Match(raw) {
			return true
		}
	}
	return false
}

// Screen is the text shown in the terminal. SSH programs remove colours, so the light parts of
// the QR code are drawn with block characters, two rows per line: right on a dark terminal. The
// QR code comes last but for two lines, so that it fits a window of 24 lines.
func Screen(r *Result) (string, error) {
	n := len(r.QR)
	if n < 21 || n > 177 || !secretRe.MatchString(r.Secret) {
		return "", errors.New("unexpected answer from the portal")
	}
	for _, row := range r.QR {
		if len(row) != n || !rowRe.MatchString(row) {
			return "", errors.New("unexpected QR code from the portal")
		}
	}
	const quiet = 2
	light := func(y, x int) bool {
		y, x = y-quiet, x-quiet
		if y >= n+quiet {
			return false // below the last row, when the number of rows is odd
		}
		return y < 0 || x < 0 || y >= n || x >= n || r.QR[y][x] == '0'
	}
	var b strings.Builder
	b.WriteString("\nThis account has no SohobOTP code yet. Set it up now:\n")
	b.WriteString("scan this QR code with an authenticator app on your phone\n")
	b.WriteString("(Google Authenticator, Microsoft Authenticator, ...).\n")
	for y := 0; y < n+2*quiet; y += 2 {
		for x := 0; x < n+2*quiet; x++ {
			switch top, bottom := light(y, x), light(y+1, x); {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\n")
	}
	b.WriteString("Or type this key: " + r.Secret + "\n")
	b.WriteString("Then type the 6-digit code the app shows.\n")
	return b.String(), nil
}

// CheckPassword asks unix_chkpwd, the helper of pam_unix: the password goes through a pipe,
// never on the command line.
func CheckPassword(user string, password []byte) bool {
	for _, path := range []string{"/usr/sbin/unix_chkpwd", "/sbin/unix_chkpwd"} {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		cmd := exec.Command(path, user, "nonull")
		cmd.Env = []string{}
		cmd.Stdin = bytes.NewReader(append(append([]byte{}, password...), 0))
		timer := time.AfterFunc(10*time.Second, func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		})
		defer timer.Stop()
		return cmd.Run() == nil
	}
	return false
}
