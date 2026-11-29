package hostproto

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestValidators(t *testing.T) {
	hex32 := strings.Repeat("a", 32)
	tests := []struct {
		name string
		fn   func(string) bool
		in   string
		want bool
	}{
		{"repo ok", ValidRepoID, hex32, true},
		{"repo digits", ValidRepoID, strings.Repeat("0", 32), true},
		{"repo short", ValidRepoID, hex32[:31], false},
		{"repo long", ValidRepoID, hex32 + "a", false},
		{"repo upper", ValidRepoID, strings.Repeat("A", 32), false},
		{"repo nonhex", ValidRepoID, strings.Repeat("g", 32), false},
		{"repo newline", ValidRepoID, hex32 + "\n", false},
		{"repo empty", ValidRepoID, "", false},
		{"repo slash", ValidRepoID, hex32[:30] + "/a", false},
		{"upload ok", ValidUploadID, hex32, true},
		{"upload short", ValidUploadID, "abc", false},
		{"upload traversal", ValidUploadID, "../" + hex32[:29], false},
		{"upload newline", ValidUploadID, hex32 + "\n", false},
		{"host ok", ValidHostName, "example-host", true},
		{"host digit start", ValidHostName, "1host", true},
		{"host single", ValidHostName, "a", true},
		{"host max", ValidHostName, "a" + strings.Repeat("b", 31), true},
		{"host too long", ValidHostName, "a" + strings.Repeat("b", 32), false},
		{"host dash start", ValidHostName, "-host", false},
		{"host upper", ValidHostName, "Host", false},
		{"host underscore", ValidHostName, "a_b", false},
		{"host slash", ValidHostName, "a/b", false},
		{"host empty", ValidHostName, "", false},
		{"host newline", ValidHostName, "host\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.fn(tt.in); got != tt.want {
				t.Fatalf("%q: got %v want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	cases := []any{
		&EnrollRequest{Host: "example-host", Token: "tok", PubKey: "cHVi"},
		&SessionRequest{Label: "l", Profile: "p"},
		&SessionResponse{ID: "id"},
		&CallRequest{Session: "s", Tool: "git_commit", Args: json.RawMessage(`{"a":1}`)},
		&CallResponse{CallID: "c"},
		&CallStatus{State: StateDone, Output: &CallOutput{Stdout: "o", Stderr: "e", CommitObject: []byte{0, 1, 2, 255}, CommitSHA: "abc"}},
		&CallStatus{State: StateFailed, Error: "boom"},
		&HaveResponse{Tips: []string{"a", "b"}},
		&UploadCreateResponse{UploadID: "u"},
		&UploadCommit{Chunks: 3, SHA256: "ff"},
		&CommitArgs{RepoID: "r", RepoURL: "u", UploadID: "i", Base: "b", Tree: "t", Message: "m", Branch: "br", Config: map[string]string{"k": "v"}},
	}
	for _, c := range cases {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		got := reflect.New(reflect.TypeOf(c).Elem()).Interface()
		if err := json.Unmarshal(b, got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(c, got) {
			t.Fatalf("%T: got %+v want %+v (json %s)", c, got, c, b)
		}
	}
}

func TestWireNames(t *testing.T) {
	b, _ := json.Marshal(CallStatus{State: StateRunning})
	if string(b) != `{"state":"running"}` {
		t.Fatal(string(b))
	}
	b, _ = json.Marshal(CommitArgs{})
	for _, k := range []string{"repo_id", "repo_url", "upload_id", "base", "tree", "message", "branch"} {
		if !strings.Contains(string(b), `"`+k+`"`) {
			t.Fatalf("missing %s in %s", k, b)
		}
	}
}

func TestPaths(t *testing.T) {
	if PathServerKey != "/remote/v1/server-key" {
		t.Fatal(PathServerKey)
	}
	if PathEnroll != "/remote/v1/enroll" {
		t.Fatal(PathEnroll)
	}
	if got := CallPath("c1"); got != "/remote/v1/calls/c1" {
		t.Fatal(got)
	}
	if got := SessionPath("s"); got != "/remote/v1/sessions/s" {
		t.Fatal(got)
	}
	if got := HavePath("r", ""); got != "/remote/v1/repos/r/have" {
		t.Fatal(got)
	}
	if got := UploadsPath("r", ""); got != "/remote/v1/repos/r/uploads" {
		t.Fatal(got)
	}
	if got := HavePath("r", "https://example.test/a b?x=1&y"); got != "/remote/v1/repos/r/have?repo_url=https%3A%2F%2Fexample.test%2Fa+b%3Fx%3D1%26y" {
		t.Fatal(got)
	}
	if got := UploadsPath("r", "https://example.test/o/r"); got != "/remote/v1/repos/r/uploads?repo_url=https%3A%2F%2Fexample.test%2Fo%2Fr" {
		t.Fatal(got)
	}
	if got := ChunkPath("u", 2); got != "/remote/v1/uploads/u/chunks/2" {
		t.Fatal(got)
	}
	if got := UploadCommitPath("u"); got != "/remote/v1/uploads/u/commit" {
		t.Fatal(got)
	}
	if ChunkSize != 64<<20 {
		t.Fatal(ChunkSize)
	}
}
