package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"multiotp-portal/agent/internal/bundle"

	"multiotp-portal/agent/internal/inventory"
	"multiotp-portal/agent/internal/release"
	"multiotp-portal/agent/internal/state"
)

// installedVersion asks the installed agent program for its version and checks that this
// program may replace it: only a newer one, and never on a machine with tamper protection
// (there the agent updates itself: computer policy, Agent version; or the MSI).
func installedVersion(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return "", fmt.Errorf("the installed agent (%s) does not answer: %w", path, err)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 2 || fields[0] != "sohobotp-agent" {
		return "", errors.New("the installed agent gave no version")
	}
	old := fields[1]
	// a newer version, or the same version built again (agents built without AGENT_VERSION
	// are all 0.3.0: a new download must still replace an older build of it)
	if !release.Newer(inventory.Version, old) && (old != inventory.Version || !programDiffers(path)) {
		return old, fmt.Errorf("the installed agent is version %s, this program is %s: nothing to upgrade", old, inventory.Version)
	}
	if st, err := state.Load(); err == nil && protectedNow(st, time.Now().Unix()) {
		return old, errors.New("this computer has tamper protection: its agent updates itself from the portal (computer policy, Agent version)")
	}
	return old, nil
}

// programDiffers: the installed program at path is not this program (without the settings and
// installers a download carries). Unreadable: false (nothing replaced).
func programDiffers(path string) bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	mine := sha256.New()
	if err := bundle.CopyProgram(mine, self); err != nil {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	theirs := sha256.New()
	if _, err := io.Copy(theirs, f); err != nil {
		return false
	}
	return string(mine.Sum(nil)) != string(theirs.Sum(nil))
}
