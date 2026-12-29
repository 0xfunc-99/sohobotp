package agent

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/crypto/nacl/box"

	"multiotp-portal/agent/internal/client"
	"multiotp-portal/agent/internal/pamsetup"
	"multiotp-portal/agent/internal/state"
)

// AskEnrol asks the portal for the QR code of a local account (Linux sign-in, package
// pamsetup). nil: nothing to set up. A sign-in waits for it, so it gives up after 5 seconds.
func AskEnrol(user string) (*pamsetup.Result, error) {
	st, err := state.Load()
	if err != nil {
		return nil, err
	}
	keys, err := st.Keys()
	if err != nil {
		return nil, err
	}
	c, err := client.New(st.PortalURL, st.CAFile)
	if err != nil {
		return nil, err
	}
	c.SetTimeout(5 * time.Second)
	reply, err := c.Enrol(st.EndpointID, keys.Sign, user)
	if err != nil || reply.Status != "scan" {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(reply.Sealed)
	if err != nil {
		return nil, err
	}
	plain, ok := box.OpenAnonymous(nil, raw, keys.BoxPub, keys.BoxPriv)
	if !ok {
		return nil, errors.New("the portal's answer cannot be opened with this endpoint's key")
	}
	var result pamsetup.Result
	return &result, json.Unmarshal(plain, &result)
}
