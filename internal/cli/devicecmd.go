package cli

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"rsc.io/qr"

	"github.com/cwrau/gatekeeper-mcp/internal/devices"
)

const TypedCodePrefix = "gk1:"

type DeviceQR struct {
	V               int    `json:"v"`
	Origin          string `json:"origin"`
	Name            string `json:"name"`
	Token           string `json:"token"`
	ServerKeySHA256 string `json:"server_key_sha256"`
}

func deviceCmd(args []string, env Env) error {
	if len(args) == 0 {
		return usageErr("device: missing subcommand")
	}
	switch args[0] {
	case "add":
		return deviceAdd(args[1:], env)
	case "list":
		return deviceList(args[1:], env)
	case "revoke":
		return deviceRevoke(args[1:], env)
	case "rotate-pin-key":
		return deviceRotatePINKey(args[1:], env)
	}
	return usageErr("device: unknown subcommand %q", args[0])
}

func oneDeviceName(cmd string, pos []string) (string, error) {
	if len(pos) != 1 {
		return "", usageErr("%s: exactly one NAME is required", cmd)
	}
	if !devices.ValidName(pos[0]) {
		return "", usageErr("%s: invalid NAME %q (a-z, 0-9 and '-', starting with a letter or digit, at most 32 characters)", cmd, pos[0])
	}
	return pos[0], nil
}

func writeQR(w io.Writer, text string) error {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return err
	}
	const quiet = 4
	n := code.Size
	black := func(x, y int) bool {
		if x < 0 || y < 0 || x >= n || y >= n {
			return false
		}
		return code.Black(x, y)
	}
	var b strings.Builder
	for y := -quiet; y < n+quiet; y += 2 {
		for x := -quiet; x < n+quiet; x++ {
			top, bottom := black(x, y), black(x, y+1)
			switch {
			case top && bottom:
				b.WriteRune(' ')
			case top:
				b.WriteRune('▄')
			case bottom:
				b.WriteRune('▀')
			default:
				b.WriteRune('█')
			}
		}
		b.WriteByte('\n')
	}
	_, err = io.WriteString(w, b.String())
	return err
}

func deviceAdd(args []string, env Env) error {
	fs := newFlags("device add")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneDeviceName("device add", pos)
	if err != nil {
		return err
	}
	if err := requireTerminal(env, "create a device enrollment"); err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	e, err := c.DeviceAdd(name)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(DeviceQR{V: 1, Origin: e.Origin, Name: e.Name, Token: e.Token, ServerKeySHA256: e.ServerKeySHA256})
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Stderr, "Scan this once, within 10 minutes, with the gatekeeper app on the device %q:\n", name)
	if err := writeQR(env.Stderr, string(payload)); err != nil {
		return err
	}
	fmt.Fprintf(env.Stderr, "Or enter this code in the app instead of scanning:\n%s\n", TypedCodePrefix+base64.RawURLEncoding.EncodeToString(payload))
	return writeJSON(env.Stdout, e)
}

func deviceList(args []string, env Env) error {
	fs := newFlags("device list")
	dial := adminFlags(fs, env)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("device list takes no arguments")
	}
	c, err := dial()
	if err != nil {
		return err
	}
	l, err := c.Devices()
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, l)
}

func deviceRotatePINKey(args []string, env Env) error {
	fs := newFlags("device rotate-pin-key")
	dial := adminFlags(fs, env)
	yes := fs.Bool("yes", false, "rotate without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("device rotate-pin-key takes no arguments")
	}
	c, err := dial()
	if err != nil {
		return err
	}
	if !*yes {
		fmt.Fprintln(env.Stderr, "Rotate the key that phones seal the card PIN to (open PIN requests fail, phones pick up the new key with their next queue fetch)")
		if err := confirm(env, "rotate", "PIN key not rotated"); err != nil {
			return err
		}
	}
	v, err := c.DevicePINKeyRotate()
	if err != nil {
		return err
	}
	return writeJSON(env.Stdout, v)
}

func deviceRevoke(args []string, env Env) error {
	fs := newFlags("device revoke")
	dial := adminFlags(fs, env)
	yes := fs.Bool("yes", false, "revoke without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneDeviceName("device revoke", pos)
	if err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	all, err := c.Devices()
	if err != nil {
		return err
	}
	found := false
	for _, v := range all {
		if v.Name == name && !v.Revoked {
			found = true
			fmt.Fprintf(env.Stderr, "Revoke device %s (its open requests end):\n", name)
			if err := writeJSON(env.Stderr, v); err != nil {
				return err
			}
		}
	}
	if !found {
		return errors.New("no device " + name)
	}
	if !*yes {
		if err := confirm(env, "revoke", fmt.Sprintf("device %s not revoked", name)); err != nil {
			return err
		}
	}
	if err := c.DeviceRevoke(name); err != nil {
		return err
	}
	return writeJSON(env.Stdout, map[string]string{"name": name, "status": "revoked"})
}
