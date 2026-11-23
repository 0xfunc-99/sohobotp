//go:build !windows

package agent

import "multiotp-portal/agent/internal/bundle"

// KeepBundledInstallersEnrolled: installers only come with Windows downloads.
func KeepBundledInstallersEnrolled(string, *bundle.Settings) error { return nil }
