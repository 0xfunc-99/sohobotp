package pamsetup

import (
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

func result(user string) *Result {
	qr := make([]string, 37)
	for i := range qr {
		qr[i] = strings.Repeat("10", 18) + "1"
	}
	return &Result{User: user, Secret: "ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567", QR: qr}
}

type world struct {
	user, service, typ, password string
	files                        map[string]string
	answer                       *Result
	err                          error
	checked, asked               int
}

func (w *world) run(t *testing.T, stdin string) string {
	t.Helper()
	var out strings.Builder
	env := Env{
		Getenv: func(k string) string {
			return map[string]string{"PAM_USER": w.user, "PAM_SERVICE": w.service, "PAM_TYPE": w.typ}[k]
		},
		ReadFile: func(p string) ([]byte, error) {
			if s, ok := w.files[p]; ok {
				return []byte(s), nil
			}
			return nil, os.ErrNotExist
		},
		CheckPassword: func(_ string, p []byte) bool { w.checked++; return string(p) == w.password },
		Ask:           func(string) (*Result, error) { w.asked++; return w.answer, w.err },
	}
	if err := Run(env, strings.NewReader(stdin), &out); err != nil && w.err == nil && w.answer != nil && w.answer.User == w.user {
		t.Fatal(err)
	}
	return out.String()
}

func good() *world {
	return &world{user: "dina", service: "sshd", typ: "auth", password: "right", answer: result("dina"),
		files: map[string]string{"/etc/passwd": "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\ndina:x:1001:1001::/home/dina:/bin/bash\n"}}
}

func TestRightPasswordShowsTheQRCode(t *testing.T) {
	for _, stdin := range []string{"right", "right\x00", "right\x00rest"} {
		w := good()
		out := w.run(t, stdin)
		if !strings.Contains(out, "ABCD EFGH") || !strings.Contains(out, "█") {
			t.Fatalf("no QR code for %q:\n%s", stdin, out)
		}
		lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
		qr := 0
		for _, l := range lines {
			if utf8.RuneCountInString(l) > 80 {
				t.Fatalf("line wider than 80: %q", l)
			}
			if strings.ContainsAny(l, "█▀▄") {
				qr++
			}
		}
		if qr+2 > 23 { // the code prompt takes the last line of a 24-line window
			t.Fatalf("QR code and text below need %d lines", qr+2)
		}
	}
}

func TestNothingShownOtherwise(t *testing.T) {
	cases := map[string]func(*world) string{
		"wrong password":          func(*world) string { return "wrong" },
		"empty password":          func(w *world) string { w.password = ""; return "" },
		"root":                    func(w *world) string { w.user = "root"; w.answer = result("root"); return "right" },
		"another uid 0":           func(w *world) string { w.user = "toor"; w.answer = result("toor"); return "right" },
		"not a local account":     func(w *world) string { w.user = "aduser"; w.answer = result("aduser"); return "right" },
		"capital letters":         func(w *world) string { w.user = "Dina"; return "right" },
		"not the auth step":       func(w *world) string { w.typ = "account"; return "right" },
		"has a code already":      func(w *world) string { w.answer = nil; return "right" },
		"portal not reachable":    func(w *world) string { w.answer, w.err = nil, errors.New("down"); return "right" },
		"answer for someone else": func(w *world) string { w.answer = result("omar"); return "right" },
		"lock-out module in use": func(w *world) string {
			w.files["/etc/pam.d/password-auth"] = "auth required pam_faillock.so preauth\n"
			return "right"
		},
		"lock-out module in service": func(w *world) string {
			w.files["/etc/pam.d/sshd"] = "auth  required  pam_faillock.so preauth\n"
			return "right"
		},
	}
	for name, change := range cases {
		w := good()
		if out := w.run(t, change(w)); out != "" {
			t.Errorf("%s: printed %q", name, out)
		}
		if name == "wrong password" && w.asked != 0 {
			t.Error("the portal was asked although the password was wrong")
		}
		if strings.HasPrefix(name, "lock-out") && w.checked != 0 {
			t.Error("the password was checked although the machine locks accounts out")
		}
	}
	w := good()
	w.files["/etc/pam.d/password-auth"] = "# auth required pam_faillock.so preauth\naccount required pam_faillock.so\n"
	if w.run(t, "right") == "" {
		t.Error("a commented or non-auth lock-out line must not matter")
	}
}

func TestScreenRefusesOddAnswers(t *testing.T) {
	r := result("dina")
	r.QR[3] = "\x1b[2J" + r.QR[3][4:]
	if _, err := Screen(r); err == nil {
		t.Error("control characters accepted in the QR code")
	}
	r = result("dina")
	r.Secret = "ABCD\x1b[2JEFGHIJKLMNOP"
	if _, err := Screen(r); err == nil {
		t.Error("control characters accepted in the key")
	}
}
