//go:build windows

package agent

import (
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"multiotp-portal/agent/internal/bundle"
	"multiotp-portal/agent/internal/state"
)

// KeepBundledInstallersEnrolled is KeepBundledInstallers for a computer that is already
// enrolled (a new download run on it): the service is stopped while the state changes (it
// would write its own copy back), the failed configuration is retried at once, and the
// service starts again, so Sign-in is installed within a minute.
func KeepBundledInstallersEnrolled(exe string, s *bundle.Settings) error {
	if m, err := mgr.Connect(); err == nil {
		defer m.Disconnect()
		if service, err := m.OpenService(serviceName); err == nil {
			defer service.Close()
			if st, err := service.Query(); err == nil && st.State != svc.Stopped {
				_, _ = service.Control(svc.Stop)
				for i := 0; i < 60; i++ {
					if st, err := service.Query(); err == nil && st.State == svc.Stopped {
						break
					}
					time.Sleep(500 * time.Millisecond)
				}
			}
			defer func() { _ = service.Start() }()
		}
	}
	st, err := state.Load()
	if err != nil {
		return err
	}
	st.RetryAt = 0
	return KeepBundledInstallers(st, exe, s)
}
