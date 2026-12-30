package pamradius

import _ "embed"

//go:embed pam_radius_auth_arm64.so
var module []byte
