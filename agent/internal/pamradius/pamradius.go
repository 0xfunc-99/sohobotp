// Package pamradius carries pam_radius_auth.so (FreeRADIUS pam_radius 3.0.0, unmodified; source
// and build script in agent/third_party/pam_radius), so that a Linux machine without internet
// access, or without that package in its repositories, needs nothing but the agent.
package pamradius

// Version of the module, reported in the inventory.
const Version = "3.0.0"

// Path where the agent writes the module: outside the folders of packages. PAM takes a full
// path, and /usr/local/lib has the SELinux type of libraries (lib_t).
const Path = "/usr/local/lib/sohobotp/pam_radius_auth.so"

// Module is pam_radius_auth.so for this processor; empty when the agent carries none for it.
func Module() []byte { return module }
