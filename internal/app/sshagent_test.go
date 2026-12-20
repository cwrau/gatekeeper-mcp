package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh/agent"
)

const cardKeysYAML = "signing:\n  card_keys:\n    - 3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7\n"

func TestSSHAgentSocketPassesKeysThrough(t *testing.T) {
	dir := privateDir(t)
	up := filepath.Join(dir, "up.sock")
	ln, err := net.Listen("unix", up)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ring := agent.NewKeyring()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := ring.Add(agent.AddedKey{PrivateKey: priv, Comment: "card"}); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = agent.ServeAgent(ring, c) }()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", up)
	writeFile(t, filepath.Join(dir, "c.yaml"), configYAML(dir)+cardKeysYAML)
	_, stop := startApp(t, dir, nil)
	sock := filepath.Join(dir, "run", "ssh-agent.sock")
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket %v %v", fi, err)
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	keys, err := agent.NewClient(c).List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "card" {
		t.Fatalf("keys %v %v", keys, err)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket left behind: %v", err)
	}
}

func TestSSHAgentSocketIsOffWithoutCardKeysOrAgent(t *testing.T) {
	for name, tc := range map[string]struct{ block, agent string }{
		"no card keys": {"", "/nonexistent/agent.sock"},
		"no agent":     {cardKeysYAML, ""},
		"itself":       {cardKeysYAML, "self"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := privateDir(t)
			sock := filepath.Join(dir, "run", "ssh-agent.sock")
			if tc.agent == "self" {
				tc.agent = sock
			}
			t.Setenv("SSH_AUTH_SOCK", tc.agent)
			writeFile(t, filepath.Join(dir, "c.yaml"), configYAML(dir)+tc.block)
			startApp(t, dir, nil)
			if _, err := os.Lstat(sock); !os.IsNotExist(err) {
				t.Fatalf("socket exists: %v", err)
			}
		})
	}
}
