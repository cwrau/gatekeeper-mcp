package policy

import (
	"strings"
	"testing"
)

func TestUpstreamURLsAreRead(t *testing.T) {
	c, err := loadWith(t, "upstream_urls:\n  home-assistant: https://ha.example.com/api/webhook/s3cretpath\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.UpstreamURLs["home-assistant"]; got != "https://ha.example.com/api/webhook/s3cretpath" {
		t.Fatalf("url %q", got)
	}
}

func TestBadUpstreamURLsAreRefusedWithoutNamingThem(t *testing.T) {
	for name, extra := range map[string]string{
		"http":           "upstream_urls:\n  ha: http://ha.example.com/s3cretpath\n",
		"no host":        "upstream_urls:\n  ha: https:///s3cretpath\n",
		"user":           "upstream_urls:\n  ha: https://s3cretpath@ha.example.com/mcp\n",
		"fragment":       "upstream_urls:\n  ha: https://ha.example.com/mcp#s3cretpath\n",
		"unparsable":     "upstream_urls:\n  ha: \"https://ha.example.com/s3cretpath%zz\"\n",
		"bad name":       "upstream_urls:\n  Ha/x: https://ha.example.com/s3cretpath\n",
		"placeholder":    "upstream_urls:\n  ha: https://ha.gatekeeper.invalid/s3cretpath\n",
		"url twice":      "upstream_urls:\n  a: https://ha.example.com/s3cretpath\n  b: https://ha.example.com:443/s3cretpath/\n",
		"name conflicts": "upstream_names:\n  https://ha.example.com/s3cretpath: other\nupstream_urls:\n  ha: https://ha.example.com/s3cretpath\n",
	} {
		_, err := loadWith(t, extra)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "s3cretpath") {
			t.Errorf("%s: the error names the URL: %v", name, err)
		}
	}
}
