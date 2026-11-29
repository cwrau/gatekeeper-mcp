package hostproto

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"time"
)

const (
	Base = "/remote/v1"

	PathEnroll    = Base + "/enroll"
	PathServerKey = Base + "/server-key"
	PathSessions  = Base + "/sessions"
	PathCalls     = Base + "/calls"

	PatternSession      = Base + "/sessions/{id}"
	PatternCall         = Base + "/calls/{id}"
	PatternHave         = Base + "/repos/{repo_id}/have"
	PatternUploads      = Base + "/repos/{repo_id}/uploads"
	PatternChunk        = Base + "/uploads/{upload_id}/chunks/{n}"
	PatternUploadCommit = Base + "/uploads/{upload_id}/commit"

	ChunkSize = 64 << 20

	StateRunning          = "running"
	StateAwaitingApproval = "awaiting_approval"
	StateDone             = "done"
	StateFailed           = "failed"
)

var (
	repoIDRe   = regexp.MustCompile(`^[a-f0-9]{32}$`)
	uploadIDRe = regexp.MustCompile(`^[a-f0-9]{32}$`)
	hostNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

func ValidRepoID(s string) bool    { return repoIDRe.MatchString(s) }
func ValidUploadID(s string) bool  { return uploadIDRe.MatchString(s) }
func ValidHostName(s string) bool  { return hostNameRe.MatchString(s) }
func SessionPath(id string) string { return PathSessions + "/" + id }
func CallPath(id string) string    { return PathCalls + "/" + id }
func HavePath(repoID, repoURL string) string {
	return Base + "/repos/" + repoID + "/have" + repoURLQuery(repoURL)
}
func UploadsPath(repoID, repoURL string) string {
	return Base + "/repos/" + repoID + "/uploads" + repoURLQuery(repoURL)
}
func repoURLQuery(repoURL string) string {
	if repoURL == "" {
		return ""
	}
	return "?repo_url=" + url.QueryEscape(repoURL)
}
func ChunkPath(uploadID string, n int) string {
	return Base + "/uploads/" + uploadID + "/chunks/" + strconv.Itoa(n)
}
func UploadCommitPath(uploadID string) string {
	return Base + "/uploads/" + uploadID + "/commit"
}

type EnrollRequest struct {
	Host   string `json:"host"`
	Token  string `json:"token"`
	PubKey string `json:"pub_key"`
}

type SessionRequest struct {
	Label            string   `json:"label"`
	Profile          string   `json:"profile"`
	ExpiresInSeconds int64    `json:"expires_in_seconds,omitempty"`
	Upstreams        []string `json:"upstreams,omitempty"`
}

type SessionResponse struct {
	ID        string     `json:"id"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Upstreams []string   `json:"upstreams,omitempty"`
}

type CallRequest struct {
	Session string          `json:"session"`
	Tool    string          `json:"tool"`
	Args    json.RawMessage `json:"args"`
}

type CallResponse struct {
	CallID          string `json:"call_id"`
	DeadlineSeconds int    `json:"deadline_seconds,omitempty"`
}

type CallOutput struct {
	Stdout       string `json:"stdout,omitempty"`
	Stderr       string `json:"stderr,omitempty"`
	CommitObject []byte `json:"commit_object,omitempty"`
	CommitSHA    string `json:"commit_sha,omitempty"`

	Result json.RawMessage `json:"result,omitempty"`

	NewTip   string           `json:"new_tip,omitempty"`
	Resigned []ResignedCommit `json:"resigned,omitempty"`
	Download *DownloadInfo    `json:"download,omitempty"`
	Branches []string         `json:"branches,omitempty"`
}

type CallStatus struct {
	State  string      `json:"state"`
	Output *CallOutput `json:"output,omitempty"`
	Error  string      `json:"error,omitempty"`
}

type HaveResponse struct {
	Tips []string `json:"tips"`
}

type UploadCreateResponse struct {
	UploadID string `json:"upload_id"`
}

type UploadCommit struct {
	Chunks int    `json:"chunks"`
	SHA256 string `json:"sha256"`
}

type CommitArgs struct {
	RepoID   string            `json:"repo_id"`
	RepoURL  string            `json:"repo_url"`
	UploadID string            `json:"upload_id"`
	Base     string            `json:"base"`
	Tree     string            `json:"tree"`
	Message  string            `json:"message"`
	Branch   string            `json:"branch"`
	Config   map[string]string `json:"config,omitempty"`
}

const (
	PatternUpstreams     = Base + "/sessions/{id}/upstreams"
	PatternUpstreamTools = Base + "/sessions/{id}/upstreams/{name}/tools"

	ToolGitCommit = "git_commit"
	ToolPRCreate  = "pr_create"
	ToolPRComment = "pr_comment"
	ToolPRMerge   = "pr_merge"
	MCPToolPrefix = "mcp:"

	UnknownUpstreamText = "unknown upstream"
)

func UpstreamsPath(sessionID string) string {
	return SessionPath(sessionID) + "/upstreams"
}

func UpstreamToolsPath(sessionID, name string) string {
	return UpstreamsPath(sessionID) + "/" + url.PathEscape(name) + "/tools"
}

type UpstreamInfo struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type UpstreamsResponse struct {
	Upstreams []UpstreamInfo `json:"upstreams"`
}

type ToolInfo struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"input_schema"`
	OutputSchema json.RawMessage `json:"output_schema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
}

type ToolsResponse struct {
	Tools []ToolInfo `json:"tools"`
}

type PRCreateArgs struct {
	RepoURL  string `json:"repo_url"`
	RepoPath string `json:"repo_path,omitempty"`
	Remote   string `json:"remote,omitempty"`
	Title    string `json:"title"`
	Body     string `json:"body"`
	Base     string `json:"base"`
	Head     string `json:"head"`
	Draft    bool   `json:"draft,omitempty"`
}

type PRCommentArgs struct {
	RepoURL  string `json:"repo_url"`
	RepoPath string `json:"repo_path,omitempty"`
	Remote   string `json:"remote,omitempty"`
	Number   int    `json:"number"`
	Body     string `json:"body"`
}

type PRMergeArgs struct {
	RepoURL  string `json:"repo_url"`
	RepoPath string `json:"repo_path,omitempty"`
	Remote   string `json:"remote,omitempty"`
	Number   int    `json:"number"`
	Method   string `json:"method"`
}

const (
	ToolGitPush  = "git_push"
	ToolGitFetch = "git_fetch"

	PatternDownloadChunk = Base + "/downloads/{download_id}/chunks/{n}"
	PatternDownload      = Base + "/downloads/{download_id}"

	MaxBranches = 1000
)

func DownloadPath(downloadID string) string { return Base + "/downloads/" + downloadID }

var downloadIDRe = regexp.MustCompile(`^[a-f0-9]{32}$`)

func ValidDownloadID(s string) bool { return downloadIDRe.MatchString(s) }

func DownloadChunkPath(downloadID string, n int) string {
	return Base + "/downloads/" + downloadID + "/chunks/" + strconv.Itoa(n)
}

type PushArgs struct {
	RepoID   string            `json:"repo_id"`
	RepoURL  string            `json:"repo_url"`
	UploadID string            `json:"upload_id"`
	RepoPath string            `json:"repo_path,omitempty"`
	Remote   string            `json:"remote"`
	Branch   string            `json:"branch"`
	Tip      string            `json:"tip"`
	Force    bool              `json:"force,omitempty"`
	Config   map[string]string `json:"config,omitempty"`
}

type FetchArgs struct {
	RepoID   string   `json:"repo_id"`
	RepoURL  string   `json:"repo_url"`
	RepoPath string   `json:"repo_path,omitempty"`
	Remote   string   `json:"remote"`
	Have     []string `json:"have,omitempty"`
}

type ResignedCommit struct {
	Old    string `json:"old"`
	New    string `json:"new"`
	Object []byte `json:"object"`
}

type DownloadInfo struct {
	ID     string `json:"id"`
	Size   int64  `json:"size"`
	Chunks int    `json:"chunks"`
	SHA256 string `json:"sha256"`
}
