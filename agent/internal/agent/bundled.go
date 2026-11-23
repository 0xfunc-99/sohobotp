package agent

import (
	"os"
	"path/filepath"
	"runtime"

	"multiotp-portal/agent/internal/bundle"
	"multiotp-portal/agent/internal/state"
)

// KeepBundledInstallers: the installers carried in an agent downloaded for Windows (SohobOTP
// Sign-in, Visual C++ runtime) go to the agent's own folder (SYSTEM and Administrators only)
// with their SHA-256 in the state. Sign-in is installed from there when the first
// configuration arrives, together with its settings, so it is never on the sign-in screen
// without them (the computer may wait for an administrator's approval first).
//
// Unlike installers named by the portal's policy, these need no release signature: the
// administrator who ran the download on this computer chose to install what came with it.
func KeepBundledInstallers(st *state.State, exe string, s *bundle.Settings) error {
	if s == nil || len(s.Packages) == 0 || runtime.GOOS != "windows" {
		return nil
	}
	if err := state.EnsureDir(); err != nil {
		return err
	}
	dir := filepath.Join(state.Dir(), "bundled")
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	files, err := bundle.ExtractPackages(exe, s, dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	st.Bundled = nil
	for i, p := range s.Packages {
		st.Bundled = append(st.Bundled, state.BundledPackage{Kind: p.Kind, Arch: p.Arch, Version: p.Version, SHA256: p.SHA256, Size: p.Size, File: files[i]})
	}
	return st.Save()
}

// bundledFor returns the carried installer of this kind (Sign-in: for arch), or nil.
func bundledFor(st *state.State, kind, arch string) *state.BundledPackage {
	for i := range st.Bundled {
		b := &st.Bundled[i]
		if b.Kind == kind && (kind != "signin" || b.Arch == arch) {
			return b
		}
	}
	return nil
}
