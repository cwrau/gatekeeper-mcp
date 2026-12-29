package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestAoEToolsEndpoint(t *testing.T) {
	var fail error
	srv := httptest.NewServer((&API{AoETools: func(_ context.Context, name, kind, url string) ([]AoETool, error) {
		if name != "docs" || kind != "http" || url != "https://docs.example.com/mcp" {
			t.Errorf("got %q %q %q", name, kind, url)
		}
		return []AoETool{{Name: "read_it", ReadOnly: true}, {Name: "write_it"}}, fail
	}}).Handler())
	t.Cleanup(srv.Close)
	c := &Client{Base: srv.URL, HTTP: srv.Client()}

	got, err := c.AoETools("docs", "http", "https://docs.example.com/mcp")
	if err != nil || !slices.Equal(got, []AoETool{{Name: "read_it", ReadOnly: true}, {Name: "write_it"}}) {
		t.Fatalf("%+v %v", got, err)
	}
	for _, c2 := range []struct {
		err  error
		want string
	}{{ErrBadServer, "not an http or sse server"}, {errors.New("dial https://s3cret.example.com failed"), "could not be listed"}} {
		fail = c2.err
		_, err := c.AoETools("docs", "http", "https://docs.example.com/mcp")
		if err == nil || !strings.Contains(err.Error(), c2.want) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%v: %v", c2.err, err)
		}
	}

	off := httptest.NewServer((&API{}).Handler())
	t.Cleanup(off.Close)
	res, err := off.Client().Post(off.URL+"/aoe/tools", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", res.StatusCode)
	}
}
