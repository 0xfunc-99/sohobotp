package bundle

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func write(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(p, data, 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRoundTripAndStrip(t *testing.T) {
	program := bytes.Repeat([]byte("PROGRAM-"), 5000)
	want := Settings{Portal: "https://otp.example.test", Token: "tok_abc", Pin: "AB12-CD34", CAPEM: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"}
	data, err := Append(program, want)
	if err != nil {
		t.Fatal(err)
	}
	p := write(t, data)
	got, size, err := Read(p)
	if err != nil || got == nil {
		t.Fatalf("settings not read: %v", err)
	}
	want.Version = 1
	if !reflect.DeepEqual(*got, want) || size != int64(len(program)) {
		t.Fatalf("got %+v size %d", got, size)
	}
	var copy bytes.Buffer
	if err := CopyProgram(&copy, p); err != nil || !bytes.Equal(copy.Bytes(), program) {
		t.Fatalf("the installed copy must be the program without the settings (token): %v, %d bytes", err, copy.Len())
	}
	if bytes.Contains(copy.Bytes(), []byte("tok_abc")) {
		t.Fatal("token left in the installed copy")
	}
}

func TestPlainProgram(t *testing.T) {
	for _, data := range [][]byte{[]byte("short"), bytes.Repeat([]byte("x"), 4096)} {
		p := write(t, data)
		s, size, err := Read(p)
		if err != nil || s != nil || size != int64(len(data)) {
			t.Fatalf("plain program: %+v %d %v", s, size, err)
		}
	}
}

func TestDamagedRefused(t *testing.T) {
	program := bytes.Repeat([]byte("P"), 1000)
	good, _ := Append(program, Settings{Portal: "https://a", Token: "t", Pin: "p"})
	flip := append([]byte(nil), good...)
	flip[len(program)+5] ^= 1 // one bit of the settings
	short := append([]byte(nil), good...)
	short[len(short)-len(Magic)-1] = 0xff // length beyond the file
	noToken, _ := Append(program, Settings{Portal: "https://a", Pin: "p"})
	for name, data := range map[string][]byte{"changed settings": flip, "wrong length": short, "no token": noToken} {
		if s, _, err := Read(write(t, data)); s != nil || !errors.Is(err, ErrDamaged) {
			t.Fatalf("%s: must be refused, got %+v %v", name, s, err)
		}
	}
}

// The portal builds the settings block in PHP (Portal\AgentBundle::trailer); testdata holds
// its output for fixed values, checked on the PHP side by portal/tests/unit.php.
func TestPortalTrailer(t *testing.T) {
	trailer, err := os.ReadFile("testdata/portal-trailer.bin")
	if err != nil {
		t.Fatal(err)
	}
	program := bytes.Repeat([]byte{0x7f, 'E', 'L', 'F'}, 300)
	s, size, err := Read(write(t, append(append([]byte(nil), program...), trailer...)))
	if err != nil || s == nil {
		t.Fatalf("the portal's settings block is not read: %v", err)
	}
	if s.Portal != "https://otp.example.test:8443" || s.Token != "sohobenrol_0123456789abcdef" || len(s.Pin) != 64 ||
		!bytes.HasPrefix([]byte(s.CAPEM), []byte("-----BEGIN CERTIFICATE-----\n")) || size != int64(len(program)) {
		t.Fatalf("got %+v size %d", s, size)
	}
}

// TestPortalTrailerWithPackages: the portal's settings version 2 (Sign-in carried), read after
// the program and the installer bytes.
func TestPortalTrailerWithPackages(t *testing.T) {
	trailer, err := os.ReadFile("testdata/portal-trailer-v2.bin")
	if err != nil {
		t.Fatal(err)
	}
	program := bytes.Repeat([]byte("MZ"), 300)
	msi := bytes.Repeat([]byte("MSI"), 3000)
	p := write(t, append(append(append([]byte(nil), program...), msi...), trailer...))
	s, size, err := Read(p)
	if err != nil || s == nil || s.Version != 2 || len(s.Packages) != 1 || s.Packages[0].Kind != "signin" || size != int64(len(program)) {
		t.Fatalf("got %+v size %d err %v", s, size, err)
	}
	files, err := ExtractPackages(p, s, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(files[0]); !bytes.Equal(got, msi) {
		t.Fatal("installer bytes")
	}
}

// TestPackagesCarried: a Windows download carries Sign-in and the runtime between the program
// and the settings; the installed copy has neither, the extracted files check.
func TestPackagesCarried(t *testing.T) {
	program := bytes.Repeat([]byte("PROGRAM-"), 5000)
	msi, vc := bytes.Repeat([]byte("MSI"), 3000), bytes.Repeat([]byte("VC"), 2000)
	s := Settings{Portal: "https://otp.example.test", Token: "tok_abc", Pin: "AB12",
		Packages: []Package{{Kind: "signin", Arch: "amd64", Version: "1.0.4.0"}, {Kind: "vcredist", Arch: "amd64", Version: "14.44.35211.0"}}}
	data, err := AppendWithPackages(program, s, [][]byte{msi, vc})
	if err != nil {
		t.Fatal(err)
	}
	p := write(t, data)
	got, size, err := Read(p)
	if err != nil || got == nil || got.Version != 2 || len(got.Packages) != 2 || size != int64(len(program)) {
		t.Fatalf("got %+v size %d err %v", got, size, err)
	}
	var copy bytes.Buffer
	if err := CopyProgram(&copy, p); err != nil || !bytes.Equal(copy.Bytes(), program) {
		t.Fatal("the installed copy must be the program alone (no installers, no token)")
	}
	files, err := ExtractPackages(p, got, t.TempDir())
	if err != nil || len(files) != 2 {
		t.Fatalf("extract: %v %v", files, err)
	}
	if b, _ := os.ReadFile(files[0]); !bytes.Equal(b, msi) || filepath.Ext(files[0]) != ".msi" {
		t.Fatal("Sign-in installer not extracted as is")
	}
	if b, _ := os.ReadFile(files[1]); !bytes.Equal(b, vc) || filepath.Ext(files[1]) != ".exe" {
		t.Fatal("runtime installer not extracted as is")
	}
	// one byte of the MSI changed: the settings still check, the installer does not
	bad := append([]byte(nil), data...)
	bad[len(program)+10] ^= 1
	pb := write(t, bad)
	s2, _, err := Read(pb)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractPackages(pb, s2, t.TempDir()); err == nil {
		t.Fatal("a changed installer must be refused")
	}
	if !bytes.Contains([]byte(PackagesSupport), []byte("PACKAGES")) {
		t.Fatal("marker")
	}
}

// TestPackagesValidated: unknown kinds, bad versions and sizes are refused.
func TestPackagesValidated(t *testing.T) {
	program := bytes.Repeat([]byte("P"), 1000)
	for name, pkg := range map[string]Package{
		"unknown kind":        {Kind: "evil", Arch: "amd64", Version: "1.0"},
		"runtime for arm":     {Kind: "vcredist", Arch: "arm64", Version: "1.0"},
		"version not numbers": {Kind: "signin", Arch: "amd64", Version: `1.0" /qn`},
	} {
		data, err := AppendWithPackages(program, Settings{Portal: "https://a", Token: "t", Pin: "p", Packages: []Package{pkg}}, [][]byte{[]byte("installer")})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := Read(write(t, data)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
