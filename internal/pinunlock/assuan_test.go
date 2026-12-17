package pinunlock

import (
	"bytes"
	"strings"
	"testing"
)

func TestEscapeRoundTrip(t *testing.T) {
	for _, in := range []string{"", "1234", "a%b", "line\nbreak\r", "%25", "ü€", strings.Repeat("%", maxPIN)} {
		esc := escape([]byte(in))
		if bytes.ContainsAny(esc, "\r\n") {
			t.Fatalf("escape(%q) = %q keeps a line break", in, esc)
		}
		got, err := unescape(string(esc))
		if err != nil || string(got) != in {
			t.Fatalf("unescape(escape(%q)) = %q, %v", in, got, err)
		}
	}
}

func TestUnescapeRejectsBadSequences(t *testing.T) {
	for _, in := range []string{"%", "%4", "%zz", "a%g0"} {
		if _, err := unescape(in); err == nil {
			t.Fatalf("unescape(%q) accepted", in)
		}
	}
}

func TestDataLinesStayWithinTheLineLimit(t *testing.T) {
	var out bytes.Buffer
	pin := bytes.Repeat([]byte{'%'}, maxPIN)
	if err := writeData(&out, pin); err != nil {
		t.Fatal(err)
	}
	var joined []byte
	for l := range strings.SplitSeq(strings.TrimSuffix(out.String(), "\n"), "\n") {
		if len(l)+1 > maxLine {
			t.Fatalf("line of %d bytes", len(l)+1)
		}
		rest, ok := strings.CutPrefix(l, "D ")
		if !ok {
			t.Fatalf("not a data line: %q", l)
		}
		b, err := unescape(rest)
		if err != nil {
			t.Fatal(err)
		}
		joined = append(joined, b...)
	}
	if !bytes.Equal(joined, pin) {
		t.Fatalf("data lines do not join to the PIN")
	}
}

func TestDataLinesNeverSplitAnEscape(t *testing.T) {
	var out bytes.Buffer
	pin := append(bytes.Repeat([]byte{'1'}, maxDataChunk-1), '%', '%')
	if err := writeData(&out, pin); err != nil {
		t.Fatal(err)
	}
	for l := range strings.SplitSeq(strings.TrimSuffix(out.String(), "\n"), "\n") {
		if _, err := unescape(strings.TrimPrefix(l, "D ")); err != nil {
			t.Fatalf("line %q: %v", l, err)
		}
	}
}
