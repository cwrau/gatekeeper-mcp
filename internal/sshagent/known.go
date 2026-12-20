package sshagent

import (
	"bytes"
	"io"
	"os"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	maxKnownHosts = 8 << 20
	maxHostNames  = 3
	maxHostName   = 253
)

func knownNames(files []string, key ssh.PublicKey) string {
	var names []string
	want := key.Marshal()
	for _, f := range files {
		for _, n := range namesIn(f, want) {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	if len(names) > maxHostNames {
		names = names[:maxHostNames]
	}
	return strings.Join(names, ", ")
}

func namesIn(file string, want []byte) []string {
	fh, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer func() { _ = fh.Close() }()
	b, err := io.ReadAll(io.LimitReader(fh, maxKnownHosts))
	if err != nil {
		return nil
	}
	var names []string
	for line := range bytes.Lines(b) {
		marker, hosts, pk, _, _, err := ssh.ParseKnownHosts(line)
		if err != nil || marker != "" || !bytes.Equal(pk.Marshal(), want) {
			continue
		}
		for _, h := range hosts {
			if h == "" || strings.ContainsAny(h, "|*?!") {
				continue
			}
			if host, port, ok := strings.Cut(h, "]:"); ok && strings.HasPrefix(host, "[") {
				h = host[1:] + ":" + port
			}
			names = append(names, printable(h, maxHostName))
		}
	}
	return names
}
