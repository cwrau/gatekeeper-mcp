package remoteproxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const (
	KeyFile      = "key"
	IdentityFile = "identity.json"
	SessionsFile = "sessions.json"
	stateDirName = "gatekeeper-remote"
)

var (
	ErrExists      = errors.New("remote identity already exists in the state dir")
	ErrNotEnrolled = errors.New("no remote identity: run `gatekeeper remote enroll` first")
)

type Identity struct {
	Host      string
	URL       string
	Key       ed25519.PrivateKey
	ServerKey ed25519.PublicKey
}

type identityFile struct {
	Host            string `json:"host"`
	URL             string `json:"url"`
	ServerKey       string `json:"server_key"`
	ServerKeySHA256 string `json:"server_key_sha256"`
}

func StateDir(flagValue string, getenv func(string) string) (string, error) {
	switch {
	case flagValue != "":
		if !filepath.IsAbs(flagValue) {
			return "", errors.New("-state-dir must be an absolute path")
		}
		return filepath.Clean(flagValue), nil
	case getenv("XDG_STATE_HOME") != "":
		if !filepath.IsAbs(getenv("XDG_STATE_HOME")) {
			return "", errors.New("$XDG_STATE_HOME must be an absolute path")
		}
		return filepath.Join(getenv("XDG_STATE_HOME"), stateDirName), nil
	case getenv("HOME") != "":
		return filepath.Join(getenv("HOME"), ".local", "state", stateDirName), nil
	}
	return "", errors.New("cannot determine the state dir: set -state-dir, $XDG_STATE_HOME or $HOME")
}

func ValidateURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return "", errors.New("invalid url")
	}
	switch {
	case u.User != nil, u.RawQuery != "", u.Fragment != "", u.ForceQuery:
		return "", errors.New("url must not contain credentials, a query or a fragment")
	case u.Scheme == "https":
	case u.Scheme == "http" && IsLoopbackHost(u.Hostname()):
	default:
		return "", errors.New("url must be https (http only for a loopback host)")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

func IsLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func ensureDir(dir string) error {
	fi, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create state dir: %w", err)
		}
		return os.Chmod(dir, 0o700)
	case err != nil:
		return fmt.Errorf("state dir: %w", err)
	case !fi.IsDir():
		return errors.New("state dir is not a directory")
	case fi.Mode().Perm()&0o077 != 0:
		return errors.New("state dir must not be accessible by group or others (chmod 700)")
	}
	return nil
}

func writeTemp(dir string, data []byte) (string, error) {
	tmp, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	fail := func(err error) (string, error) {
		tmp.Close()
		os.Remove(name)
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

func writeNew(dir, name string, data []byte) error {
	tmp, err := writeTemp(dir, data)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Link(tmp, filepath.Join(dir, name)); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrExists
		}
		return err
	}
	return nil
}

func writeReplace(dir, name string, data []byte) error {
	tmp, err := writeTemp(dir, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func saveIdentity(dir string, id Identity) error {
	meta, err := json.MarshalIndent(identityFile{
		Host: id.Host, URL: id.URL,
		ServerKey:       base64.StdEncoding.EncodeToString(id.ServerKey),
		ServerKeySHA256: hostauth.Fingerprint(id.ServerKey),
	}, "", "  ")
	if err != nil {
		return err
	}
	key := []byte(base64.StdEncoding.EncodeToString(id.Key) + "\n")
	if err := writeNew(dir, KeyFile, key); err != nil {
		return err
	}
	if err := writeNew(dir, IdentityFile, append(meta, '\n')); err != nil {
		os.Remove(filepath.Join(dir, KeyFile))
		return err
	}
	return nil
}

func removeIdentity(dir string) {
	os.Remove(filepath.Join(dir, KeyFile))
	os.Remove(filepath.Join(dir, IdentityFile))
}

func checkPrivate(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must be a regular file with mode 0600", filepath.Base(path))
	}
	return nil
}

func LoadIdentity(dir string) (Identity, error) {
	keyPath, metaPath := filepath.Join(dir, KeyFile), filepath.Join(dir, IdentityFile)
	if _, err := os.Lstat(keyPath); errors.Is(err, fs.ErrNotExist) {
		return Identity{}, ErrNotEnrolled
	}
	for _, p := range []string{keyPath, metaPath} {
		if err := checkPrivate(p); err != nil {
			return Identity{}, err
		}
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return Identity{}, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return Identity{}, errors.New("key file is corrupt")
	}
	metaRaw, err := os.ReadFile(metaPath)
	if err != nil {
		return Identity{}, err
	}
	var meta identityFile
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return Identity{}, errors.New("identity file is corrupt")
	}
	if !hostproto.ValidHostName(meta.Host) {
		return Identity{}, errors.New("identity file holds an invalid host name")
	}
	u, err := ValidateURL(meta.URL)
	if err != nil {
		return Identity{}, fmt.Errorf("identity file: %w", err)
	}
	serverKey, err := base64.StdEncoding.DecodeString(meta.ServerKey)
	if err != nil || len(serverKey) != ed25519.PublicKeySize {
		return Identity{}, errors.New("identity file holds no valid server key: enroll again")
	}
	if hostauth.Fingerprint(serverKey) != meta.ServerKeySHA256 {
		return Identity{}, errors.New("identity file: server key does not match its fingerprint")
	}
	return Identity{Host: meta.Host, URL: u, Key: ed25519.PrivateKey(key), ServerKey: ed25519.PublicKey(serverKey)}, nil
}

func generateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}
