package session

import (
	"testing"
	"time"
)

func TestOAuthTokenLifecycle(t *testing.T) {
	s, p := newStore(t)
	if _, ok, err := s.OAuthToken("https://mcp.example.com/mcp"); ok || err != nil {
		t.Fatalf("empty store: %v %v", ok, err)
	}
	exp := time.Unix(1900000000, 0)
	tok := OAuthToken{
		Resource: "https://mcp.example.com/mcp", Issuer: "https://as.example.com", ClientID: "cid",
		AccessToken: "at1", RefreshToken: "rt1", Scope: "read", RequestedScope: "read write", ExpiresAt: exp,
	}
	if err := s.PutOAuthToken(tok); err != nil {
		t.Fatal(err)
	}
	tok.AccessToken, tok.RefreshToken = "at2", "rt2"
	if err := s.PutOAuthToken(tok); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	got, ok, err := s2.OAuthToken("https://mcp.example.com/mcp")
	if err != nil || !ok {
		t.Fatalf("load: %v %v", ok, err)
	}
	if got.AccessToken != "at2" || got.RefreshToken != "rt2" || got.Scope != "read" || got.RequestedScope != "read write" ||
		got.Issuer != "https://as.example.com" || got.ClientID != "cid" || !got.ExpiresAt.Equal(exp) || got.UpdatedAt.IsZero() {
		t.Fatalf("token %+v", got)
	}
	all, err := s2.OAuthTokens()
	if err != nil || len(all) != 1 {
		t.Fatalf("list %v %v", all, err)
	}
	if gone, err := s2.DeleteOAuthToken("https://mcp.example.com/mcp"); !gone || err != nil {
		t.Fatalf("delete %v %v", gone, err)
	}
	if gone, err := s2.DeleteOAuthToken("https://mcp.example.com/mcp"); gone || err != nil {
		t.Fatalf("second delete %v %v", gone, err)
	}
}

func TestOAuthTokenNoExpiry(t *testing.T) {
	s, _ := newStore(t)
	if err := s.PutOAuthToken(OAuthToken{Resource: "https://r", Issuer: "https://i", ClientID: "c", AccessToken: "a"}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.OAuthToken("https://r")
	if err != nil || !ok || !got.ExpiresAt.IsZero() {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
}

func TestOAuthTokenRejectsEmpty(t *testing.T) {
	s, _ := newStore(t)
	if err := s.PutOAuthToken(OAuthToken{Resource: "https://r"}); err == nil {
		t.Fatal("token without access token stored")
	}
}

func TestOAuthClientRegistration(t *testing.T) {
	s, _ := newStore(t)
	if _, ok, err := s.OAuthClient("https://as", "https://gk/oauth/callback"); ok || err != nil {
		t.Fatalf("empty: %v %v", ok, err)
	}
	c := OAuthClient{Issuer: "https://as", RedirectURI: "https://gk/oauth/callback", ClientID: "dyn", ClientSecret: "sec", AuthMethod: "client_secret_post"}
	if err := s.PutOAuthClient(c); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.OAuthClient("https://as", "https://gk/oauth/callback")
	if err != nil || !ok || got.ClientID != "dyn" || got.ClientSecret != "sec" || got.AuthMethod != "client_secret_post" {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	if err := s.DeleteOAuthClient("https://as", "https://gk/oauth/callback"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.OAuthClient("https://as", "https://gk/oauth/callback"); ok {
		t.Fatal("client kept after delete")
	}
}

func TestUpstreamToolCache(t *testing.T) {
	s, _ := newStore(t)
	if _, ok, err := s.UpstreamTools("https://mcp"); ok || err != nil {
		t.Fatalf("empty: %v %v", ok, err)
	}
	if err := s.PutUpstreamTools("https://mcp", []byte(`[{"name":"a"}]`)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutUpstreamTools("https://mcp", []byte(`[{"name":"b"}]`)); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.UpstreamTools("https://mcp")
	if err != nil || !ok || string(got) != `[{"name":"b"}]` {
		t.Fatalf("%s %v %v", got, ok, err)
	}
}
