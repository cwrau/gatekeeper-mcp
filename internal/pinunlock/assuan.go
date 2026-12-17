package pinunlock

import (
	"errors"
	"io"
)

const (
	maxLine      = 1000
	maxDataChunk = 990
	errCanceled  = "ERR 83886179 Operation cancelled <Pinentry>"
	errUnknown   = "ERR 83886355 Unknown IPC command <Pinentry>"
	errTooLong   = "ERR 83886343 Line too long <Pinentry>"
	errSyntax    = "ERR 83886356 IPC syntax error <Pinentry>"
)

var errBadEscape = errors.New("bad percent escape")

func escape(b []byte) []byte {
	const hex = "0123456789ABCDEF"
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == '%' || c == '\r' || c == '\n' {
			out = append(out, '%', hex[c>>4], hex[c&0xf])
			continue
		}
		out = append(out, c)
	}
	return out
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func unescape(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			out = append(out, s[i])
			continue
		}
		if i+2 >= len(s) {
			return nil, errBadEscape
		}
		hi, ok1 := unhex(s[i+1])
		lo, ok2 := unhex(s[i+2])
		if !ok1 || !ok2 {
			return nil, errBadEscape
		}
		out = append(out, hi<<4|lo)
		i += 2
	}
	return out, nil
}

func writeData(w io.Writer, data []byte) error {
	esc := escape(data)
	defer clear(esc)
	line := make([]byte, 0, maxLine)
	defer func() { clear(line[:cap(line)]) }()
	for len(esc) > 0 {
		n := min(len(esc), maxDataChunk)
		for n > 0 && n < len(esc) && n >= 2 && (esc[n-1] == '%' || esc[n-2] == '%') {
			n--
		}
		line = append(append(append(line[:0], 'D', ' '), esc[:n]...), '\n')
		if _, err := w.Write(line); err != nil {
			return err
		}
		esc = esc[n:]
	}
	return nil
}
