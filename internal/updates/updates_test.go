package updates

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrzta/opsdesk/internal/config"
)

func TestOwnSource(t *testing.T) {
	seen := map[string]string{}
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path] = r.Header.Get("Authorization")
		switch strings.TrimPrefix(r.URL.Path, "/api/v1/repos/o/r/") {
		case "releases":
			// One release has the apps for Windows, Android and Ubuntu.
			_, _ = w.Write([]byte(`[{"tag_name":"desktop-v2.0.0","assets":[{"name":"App-2.0.0-amd64.snap","browser_download_url":"https://x.example/s/App-2.0.0-amd64.snap"},
				{"name":"App-2.0.0.apk","browser_download_url":"https://x.example/a/App-2.0.0.apk"},{"name":"SHA256SUMS"},{"name":"App-2.0.0-x64.msi",
				"browser_download_url":"https://x.example/d/App-2.0.0-x64.msi"},{"name":"App-2.0.0-x64.msi.sig"}]},
				{"tag_name":"desktop-v3.0.0","assets":[{"name":"App-3.0.0-x64.msi"}]},{"tag_name":"v1.10.0"},
				{"tag_name":"v9.0.0","prerelease":true},{"tag_name":"v1.9.0","body":"a<br>b"}]`))
		case "tags":
			_, _ = w.Write([]byte(`[{"name":"v1.2.0"},{"name":"app-v5.0.0"},{"name":"v1.10.0"}]`))
		case "contents/CHANGELOG.md":
			_, _ = w.Write([]byte(`{"content":"IyMgMS4xMC4wIC0gbm93CnRleHQKIyMgMS45LjAKb2xkCg=="}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer feed.Close()
	dir := t.TempDir()
	s := New(config.Config{State: dir, Version: "1.9.0"})
	if err := s.Change(func(x *Settings) { x.Server, x.Repo, x.Own, x.Token = feed.URL, "o/r", true, "secret" }); err != nil {
		t.Fatal(err)
	}
	got := s.Check(t.Context())
	newer := objects(got["newer"])
	if got["error"] != "" || len(newer) != 1 || newer[0]["version"] != "1.10.0" || newer[0]["body"] != "text" || got["update_available"] != true {
		t.Errorf("%v", got)
	}
	if app := object(got["tray"]); app["version"] != "2.0.0" || app["url"] != "https://x.example/d/" {
		t.Errorf("the app without a signature counts: %v", app)
	}
	if seen["/api/v1/repos/o/r/releases"] != "token secret" {
		t.Error("the token was not sent:", seen)
	}
	gone, hangUp := context.WithCancel(t.Context())
	hangUp()
	if app, said := s.RefreshApp(gone, 0); said != "" || object(app)["version"] != "2.0.0" {
		t.Error("who hangs up ends it for everybody:", app, said)
	}
	feed.Close()
	if app, said := s.RefreshApp(t.Context(), 0); said != noFeed || object(app)["version"] != "2.0.0" {
		t.Error(app, said)
	}
	if failed := s.Check(t.Context()); text(failed["error"]) == "" || object(failed["latest"])["version"] != "1.10.0" {
		t.Errorf("a failure forgets the last answer: %v", failed)
	}
}
