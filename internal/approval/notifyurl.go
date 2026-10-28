package approval

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"
)

// defaultNotifyURLTemplate is the notification URL when approval.notify_url_template is unset.
const defaultNotifyURLTemplate = "{base}/a/{secret}"

// notifyURLKey names the config key in validation errors.
const notifyURLKey = "approval.notify_url_template"

// expandTemplate replaces {base}, {id} and {secret} in tpl with vals in a single pass, so a
// value that itself looks like a placeholder is never expanded again.
func expandTemplate(tpl string, vals map[string]string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(tpl); i++ {
		switch c := tpl[i]; c {
		case '{':
			end := strings.IndexByte(tpl[i:], '}')
			if end < 0 {
				return "", fmt.Errorf("%s has an unterminated placeholder at offset %d", notifyURLKey, i)
			}
			name := tpl[i+1 : i+end]
			v, ok := vals[name]
			if !ok {
				return "", fmt.Errorf("%s has an unknown placeholder {%s} (known: {base}, {id}, {secret})", notifyURLKey, name)
			}
			b.WriteString(v)
			i += end
		case '}':
			return "", fmt.Errorf("%s has an unmatched } at offset %d", notifyURLKey, i)
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}

// ValidateNotifyURLTemplate checks the config value of approval.notify_url_template against
// the (already validated) approval.base_url. An empty template is valid (the default page URL).
func ValidateNotifyURLTemplate(tpl, baseURL string) error {
	if tpl == "" {
		return nil
	}
	for _, r := range tpl {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("%s must not contain whitespace or control characters, got %q", notifyURLKey, tpl)
		}
	}
	const idMark, secretMark = "IDMARK0", "SECRETMARK0"
	got, err := expandTemplate(tpl, map[string]string{"base": strings.TrimRight(baseURL, "/"), "id": idMark, "secret": secretMark})
	if err != nil {
		return err
	}
	shapeErr := fmt.Errorf("%s must be an absolute http(s) URL, with {id} and {secret} only after the host, got %q", notifyURLKey, tpl)
	u, err := url.Parse(got)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return shapeErr
	}
	// The capability must not leak into DNS names or credentials, and a placeholder must not pick the scheme/host.
	for _, part := range []string{u.Scheme, u.Host, u.User.String()} {
		if strings.Contains(part, idMark) || strings.Contains(part, secretMark) {
			return shapeErr
		}
	}
	return nil
}

// ExpandNotifyURL builds the notification URL. Placeholder values are path-escaped; baseURL
// loses its trailing slash. tpl must have passed ValidateNotifyURLTemplate; an invalid one
// falls back to the default page URL rather than producing a broken link.
func ExpandNotifyURL(tpl, baseURL, id, secret string) string {
	base := strings.TrimRight(baseURL, "/")
	vals := map[string]string{"base": base, "id": url.PathEscape(id), "secret": url.PathEscape(secret)}
	if tpl == "" {
		tpl = defaultNotifyURLTemplate
	}
	out, err := expandTemplate(tpl, vals)
	if err != nil {
		out, _ = expandTemplate(defaultNotifyURLTemplate, vals)
	}
	return out
}

// SetNotifyURLTemplate validates and sets approval.notify_url_template for later
// notifications; an empty one restores the default page URL. An invalid template is
// refused and the previous one stays, so a notification can never fall back to a
// URL carrying the page secret by accident.
func (m *Manager) SetNotifyURLTemplate(tpl string) error {
	if err := ValidateNotifyURLTemplate(tpl, m.baseURL); err != nil {
		return err
	}
	m.mu.Lock()
	m.notifyURLTpl = tpl
	m.mu.Unlock()
	return nil
}
