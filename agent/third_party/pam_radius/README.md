# pam_radius 3.0.0

The RADIUS module for PAM by the FreeRADIUS project, unmodified, GNU GPL version 2 or later
(`LICENSE` inside the archive). It asks for the SohobOTP code at SSH, sudo, login and su.

- `pam_radius-3.0.0.tar.gz`: the complete source, from
  <https://github.com/FreeRADIUS/pam_radius/tree/release_3_0_0>.
- `build.sh`: builds `agent/internal/pamradius/pam_radius_auth_{amd64,arm64}.so` from it.

The Linux agent carries these two files as separate programs and writes the right one to
`/usr/local/lib/sohobotp/` on machines that do not have the distribution's own package, so that it
also installs without internet access.
