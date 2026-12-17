package session

import (
	"database/sql"
	"errors"
	"time"
)

const schemaV8 = `
CREATE TABLE IF NOT EXISTS oauth_tokens (
  resource TEXT PRIMARY KEY,
  issuer TEXT NOT NULL,
  client_id TEXT NOT NULL,
  access_token TEXT NOT NULL,
  refresh_token TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT '',
  requested_scope TEXT NOT NULL DEFAULT '',
  expires_at INTEGER,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_clients (
  issuer TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  client_id TEXT NOT NULL,
  client_secret TEXT NOT NULL DEFAULT '',
  auth_method TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  PRIMARY KEY (issuer, redirect_uri)
);
CREATE TABLE IF NOT EXISTS upstream_tools (
  url TEXT PRIMARY KEY,
  tools BLOB NOT NULL,
  updated_at INTEGER NOT NULL
);
`

func migrateV8(tx *sql.Tx) error {
	if _, err := tx.Exec(schemaV8); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE meta SET value = '8' WHERE key = 'schema_version'`)
	return err
}

type OAuthToken struct {
	Resource       string
	Issuer         string
	ClientID       string
	AccessToken    string
	RefreshToken   string
	Scope          string
	RequestedScope string
	ExpiresAt      time.Time
	UpdatedAt      time.Time
}

type OAuthClient struct {
	Issuer       string
	RedirectURI  string
	ClientID     string
	ClientSecret string
	AuthMethod   string
	CreatedAt    time.Time
}

func nullTime(t time.Time) sql.NullInt64 {
	if t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixNano(), Valid: true}
}

func (s *Store) PutOAuthToken(t OAuthToken) error {
	if t.Resource == "" || t.Issuer == "" || t.ClientID == "" || t.AccessToken == "" {
		return errors.New("incomplete OAuth token")
	}
	_, err := s.db.Exec(`INSERT INTO oauth_tokens (resource, issuer, client_id, access_token, refresh_token, scope, requested_scope, expires_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(resource) DO UPDATE SET issuer = excluded.issuer, client_id = excluded.client_id, access_token = excluded.access_token,
  refresh_token = excluded.refresh_token, scope = excluded.scope, requested_scope = excluded.requested_scope,
  expires_at = excluded.expires_at, updated_at = excluded.updated_at`,
		t.Resource, t.Issuer, t.ClientID, t.AccessToken, t.RefreshToken, t.Scope, t.RequestedScope, nullTime(t.ExpiresAt), s.now().UnixNano())
	return err
}

const oauthTokenCols = `resource, issuer, client_id, access_token, refresh_token, scope, requested_scope, expires_at, updated_at`

type scanner interface{ Scan(...any) error }

func scanOAuthToken(r scanner) (OAuthToken, error) {
	var (
		t       OAuthToken
		exp     sql.NullInt64
		updated int64
	)
	if err := r.Scan(&t.Resource, &t.Issuer, &t.ClientID, &t.AccessToken, &t.RefreshToken, &t.Scope, &t.RequestedScope, &exp, &updated); err != nil {
		return OAuthToken{}, err
	}
	if exp.Valid {
		t.ExpiresAt = time.Unix(0, exp.Int64)
	}
	t.UpdatedAt = time.Unix(0, updated)
	return t, nil
}

func (s *Store) OAuthToken(resource string) (OAuthToken, bool, error) {
	t, err := scanOAuthToken(s.db.QueryRow(`SELECT `+oauthTokenCols+` FROM oauth_tokens WHERE resource = ?`, resource))
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthToken{}, false, nil
	}
	if err != nil {
		return OAuthToken{}, false, err
	}
	return t, true, nil
}

func (s *Store) OAuthTokens() ([]OAuthToken, error) {
	rows, err := s.db.Query(`SELECT ` + oauthTokenCols + ` FROM oauth_tokens ORDER BY resource`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OAuthToken
	for rows.Next() {
		t, err := scanOAuthToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) DeleteOAuthToken(resource string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM oauth_tokens WHERE resource = ?`, resource)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Store) PutOAuthClient(c OAuthClient) error {
	if c.Issuer == "" || c.RedirectURI == "" || c.ClientID == "" {
		return errors.New("incomplete OAuth client")
	}
	_, err := s.db.Exec(`INSERT INTO oauth_clients (issuer, redirect_uri, client_id, client_secret, auth_method, created_at) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(issuer, redirect_uri) DO UPDATE SET client_id = excluded.client_id, client_secret = excluded.client_secret,
  auth_method = excluded.auth_method, created_at = excluded.created_at`,
		c.Issuer, c.RedirectURI, c.ClientID, c.ClientSecret, c.AuthMethod, s.now().UnixNano())
	return err
}

func (s *Store) OAuthClient(issuer, redirectURI string) (OAuthClient, bool, error) {
	var (
		c       OAuthClient
		created int64
	)
	err := s.db.QueryRow(`SELECT issuer, redirect_uri, client_id, client_secret, auth_method, created_at FROM oauth_clients WHERE issuer = ? AND redirect_uri = ?`, issuer, redirectURI).
		Scan(&c.Issuer, &c.RedirectURI, &c.ClientID, &c.ClientSecret, &c.AuthMethod, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthClient{}, false, nil
	}
	if err != nil {
		return OAuthClient{}, false, err
	}
	c.CreatedAt = time.Unix(0, created)
	return c, true, nil
}

func (s *Store) DeleteOAuthClient(issuer, redirectURI string) error {
	_, err := s.db.Exec(`DELETE FROM oauth_clients WHERE issuer = ? AND redirect_uri = ?`, issuer, redirectURI)
	return err
}

func (s *Store) PutUpstreamTools(url string, tools []byte) error {
	_, err := s.db.Exec(`INSERT INTO upstream_tools (url, tools, updated_at) VALUES (?, ?, ?)
ON CONFLICT(url) DO UPDATE SET tools = excluded.tools, updated_at = excluded.updated_at`, url, tools, s.now().UnixNano())
	return err
}

func (s *Store) UpstreamTools(url string) ([]byte, bool, error) {
	var b []byte
	err := s.db.QueryRow(`SELECT tools FROM upstream_tools WHERE url = ?`, url).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}
