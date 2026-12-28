// Package updates finds newer releases of OpsDesk and of its Windows app. A newer image is only reported: it is
// installed with `docker compose pull`. Versions come from the image's own label on GitHub or Docker Hub, or from
// a Gitea or GitHub repository that the owner entered.
package updates

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/jsonstate"
	"github.com/mrzta/opsdesk/internal/logs"
	"github.com/mrzta/opsdesk/internal/secretbox"
)

const (
	github  = "https://github.com"
	command = "docker compose pull && docker compose up -d"
	purpose = "updates.token"
	daily   = 86400
	noFeed  = "Your server could not read the newest version. Try again later."
)

// Service holds the update source and the last answer, both in one file.
type Service struct {
	Config config.Config
	Now    func() time.Time
	Image  string // the image whose newest version counts
	Feed   string // where the Windows app's releases are, https://server/owner/name

	mu       sync.Mutex // of the file
	asking   sync.Mutex // one question at a time
	feedWait int64      // after a failure, no new question before this time
}

// New reads the two addresses that are set when the image is built.
func New(cfg config.Config) *Service {
	image := os.Getenv("OPSDESK_VPN_IMAGE")
	if image == "" {
		image = "ghcr.io/mrzta/opsdesk"
	}
	return &Service{Config: cfg, Now: time.Now, Image: image, Feed: os.Getenv("OPSDESK_VPN_APP_FEED")}
}

// Settings is the saved file. Server and repository only count when the owner entered them.
type Settings struct {
	Server      string         `json:"server_url"`
	Repo        string         `json:"repo"`
	Own         bool           `json:"own_source"`
	Token       string         `json:"token"`
	PreReleases bool           `json:"include_prereleases"`
	Last        map[string]any `json:"last_check"`
	Notified    string         `json:"notified_version"`
}

// Load reads the settings, with the token in plain text.
func (s *Service) Load() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (s *Service) load() Settings {
	var x Settings
	if _, err := jsonstate.ReadJSON(s.Config.UpdateSettingsFile, &x); err != nil {
		log.Printf("update settings: %v", err)
		x = Settings{}
	}
	x.Server = strings.TrimRight(x.Server, "/")
	if !x.Own {
		x.Server, x.Repo = "", ""
	}
	x.Token = secretbox.UnsealOrBlank(x.Token, purpose, s.Config.State)
	return x
}

// Change saves the settings after change, with the token encrypted.
func (s *Service) Change(change func(x *Settings)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.load()
	change(&x)
	var err error
	if x.Token, err = secretbox.Seal(x.Token, purpose, s.Config.State); err != nil {
		return err
	}
	return jsonstate.WriteJSON(s.Config.UpdateSettingsFile, x)
}

// Seal encrypts a token that is still in plain text (from before 3.1.63, or restored).
func (s *Service) Seal() (bool, error) {
	var x struct{ Token string }
	if _, err := jsonstate.ReadJSON(s.Config.UpdateSettingsFile, &x); err != nil || x.Token == "" || secretbox.IsSealed(x.Token) {
		return false, nil //nolint:nilerr // load reports a damaged file
	}
	return true, s.Change(func(*Settings) {})
}

// Versions.

var (
	versionRe  = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$`)
	feedRe     = regexp.MustCompile(`^(https://[A-Za-z0-9.:-]+)/([\w.-]+/[\w.-]+)$`)
	imageRe    = regexp.MustCompile(`^[a-z0-9_-]{1,60}/[a-z0-9._-]{1,120}$`)
	breakRe    = regexp.MustCompile(`(?i)<br\s*/?>`)
	fenceRe    = regexp.MustCompile("(?s)```.*?```")
	verifyRe   = regexp.MustCompile(`(?m)^Verify a package downloaded.*$`)
	blankRe    = regexp.MustCompile(`\n{3,}`)
	headingRe  = regexp.MustCompile(`^#{1,3}\s`)
	unknownKey = [3]int{-1, -1, -1}
)

func key(v string) [3]int {
	m := versionRe.FindStringSubmatch(strings.TrimLeft(v, "v"))
	if m == nil {
		return unknownKey
	}
	var out [3]int
	for i := range out {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	return out
}

func compare(a, b string) int {
	x, y := key(a), key(b)
	return slices.Compare(x[:], y[:])
}

func text(v any) string {
	s, _ := v.(string)
	return s
}

func number(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	}
	return 0
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func objects(v any) []map[string]any {
	if have, ok := v.([]map[string]any); ok {
		return have
	}
	list, _ := v.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, x := range list {
		if m := object(x); m != nil {
			out = append(out, m)
		}
	}
	return out
}

func first(values ...any) string {
	for _, v := range values {
		if s := text(v); s != "" {
			return s
		}
	}
	return ""
}

// view is a release as the page shows it; its notes have real line breaks and no old checksum blocks.
func view(rel map[string]any) map[string]any {
	tag := text(rel["tag_name"])
	body := verifyRe.ReplaceAllString(fenceRe.ReplaceAllString(breakRe.ReplaceAllString(text(rel["body"]), "\n"), ""), "")
	assets, _ := rel["assets"].([]any)
	if assets == nil {
		assets = []any{}
	}
	return map[string]any{
		"version": strings.TrimLeft(tag, "v"), "tag": tag, "name": first(rel["name"], tag),
		"body":         strings.TrimSpace(blankRe.ReplaceAllString(body, "\n\n")),
		"published_at": first(rel["published_at"], rel["created_at"]),
		"prerelease":   rel["prerelease"] == true, "draft": rel["draft"] == true, "assets": assets,
	}
}

// appTag is a release of the Windows app, which lives in the same repository.
func appTag(tag string) bool {
	return strings.HasPrefix(tag, "desktop-v") || strings.HasPrefix(tag, "app-v")
}

// Asking.

func get(ctx context.Context, at string, header http.Header, out any) error {
	ctx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, at, nil)
	if err != nil {
		return err
	}
	req.Header = header
	req.Header.Set("User-Agent", "OpsDesk")
	client := http.Client{CheckRedirect: func(next *http.Request, before []*http.Request) error {
		if next.URL.Host != before[0].URL.Host {
			next.Header.Del("Authorization") // a token is only for the host it was entered for
		}
		if len(before) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP Error %d: %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

func ask(ctx context.Context, x Settings, at string, out any) error {
	header := http.Header{"Accept": {"application/json"}}
	if to, err := url.Parse(at); err == nil && x.Token != "" {
		if own, err := url.Parse(x.Server); err == nil && own.Host == to.Host {
			header.Set("Authorization", "token "+x.Token)
		}
	}
	return get(ctx, at, header, out)
}

// GitHub and Gitea answer with the same fields.
func releasesURL(x Settings, limit int) string {
	if x.Server == github {
		return fmt.Sprintf("https://api.github.com/repos/%s/releases?per_page=%d", x.Repo, limit)
	}
	return fmt.Sprintf("%s/api/v1/repos/%s/releases?limit=%d", x.Server, x.Repo, limit)
}

// imageVersion is the version label of an image's `latest`: no account and no download.
func imageVersion(ctx context.Context, image string) (string, error) {
	door, base := "https://auth.docker.io/token?service=registry.docker.io&", "https://registry-1.docker.io"
	if rest, ok := strings.CutPrefix(image, "ghcr.io/"); ok {
		image, door, base = rest, "https://ghcr.io/token?", "https://ghcr.io"
	}
	image, _, _ = strings.Cut(image, ":")
	if !imageRe.MatchString(image) {
		return "", fmt.Errorf("not an image on GitHub or Docker Hub: %q", logs.Cut(image, 80))
	}
	var pass struct{ Token string }
	if err := get(ctx, door+"scope=repository:"+image+":pull", http.Header{}, &pass); err != nil {
		return "", err
	}
	header := func() http.Header {
		return http.Header{"Authorization": {"Bearer " + pass.Token}, "Accept": {"application/vnd.oci.image.index.v1+json, " +
			"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, " +
			"application/vnd.docker.distribution.manifest.v2+json"}}
	}
	base += "/v2/" + image + "/"
	type entry struct {
		Digest   string
		Platform struct{ Architecture string }
	}
	var manifest struct {
		Manifests []entry
		Config    struct{ Digest string }
	}
	if err := get(ctx, base+"manifests/latest", header(), &manifest); err != nil {
		return "", err
	}
	if all := manifest.Manifests; len(all) > 0 {
		at := max(0, slices.IndexFunc(all, func(m entry) bool {
			return m.Platform.Architecture != "" && m.Platform.Architecture != "unknown"
		}))
		if i := slices.IndexFunc(all, func(m entry) bool { return m.Platform.Architecture == "amd64" }); i >= 0 {
			at = i
		}
		if err := get(ctx, base+"manifests/"+all[at].Digest, header(), &manifest); err != nil {
			return "", err
		}
	}
	var made struct {
		Config struct{ Labels map[string]string }
	}
	if err := get(ctx, base+"blobs/"+manifest.Config.Digest, header(), &made); err != nil {
		return "", err
	}
	version := made.Config.Labels["org.opencontainers.image.version"]
	if key(version) == unknownKey {
		return "", errors.New("the newest image does not say its version")
	}
	return version, nil
}

// Releases are all releases of the source, those of the Windows app too.
func (s *Service) Releases(ctx context.Context, x Settings) ([]map[string]any, error) {
	if x.Server == "" || x.Repo == "" {
		newest := s.Config.Version // the demo asks nobody
		if s.Config.Backend != "fake" {
			var err error
			if newest, err = imageVersion(ctx, s.Image); err != nil {
				return nil, err
			}
		}
		return []map[string]any{view(map[string]any{"tag_name": "v" + newest})}, nil
	}
	var found, tags []map[string]any
	if err := ask(ctx, x, releasesURL(x, 100), &found); err != nil {
		return nil, err
	}
	out, known := []map[string]any{}, map[string]bool{}
	for _, r := range found {
		v := view(r)
		out, known[text(v["tag"])] = append(out, v), true
	}
	if x.Server == github {
		return out, nil
	}
	// OpsDesk's own versions may be plain tags; only the Windows app always has release pages.
	if err := ask(ctx, x, fmt.Sprintf("%s/api/v1/repos/%s/tags?limit=50", x.Server, x.Repo), &tags); err != nil {
		return nil, err
	}
	for _, t := range tags {
		if name := text(t["name"]); name != "" && !known[name] && !appTag(name) {
			out = append(out, view(map[string]any{"tag_name": name, "published_at": object(t["commit"])["created"]}))
		}
	}
	return out, nil
}

// newestApp is the newest signed Windows app among releases, or nil.
func newestApp(x Settings, releases []map[string]any) any {
	best, at := "", ""
	for _, rel := range releases {
		tag := text(rel["tag"])
		version, ok := strings.CutPrefix(tag, "desktop-v")
		if !ok || !versionRe.MatchString(version) || rel["draft"] == true || rel["prerelease"] == true || best != "" && compare(version, best) <= 0 {
			continue
		}
		// The installer is named after the brand it was built for: <Brand>-<version>-x64.msi.
		msi, from := "", map[string]string{}
		installer := regexp.MustCompile(`^[A-Za-z0-9._-]+-` + regexp.QuoteMeta(version) + `-x64\.msi$`)
		for _, a := range objects(rel["assets"]) {
			name := text(a["name"])
			from[name] = text(a["browser_download_url"])
			if installer.MatchString(name) && (msi == "" || name < msi) {
				msi = name
			}
		}
		_, sums := from["SHA256SUMS"]
		_, signed := from[msi+".sig"]
		if msi == "" || !sums || !signed {
			continue
		}
		where := x.Server + "/" + x.Repo + "/releases/download/" + tag + "/"
		if from[msi] != "" {
			where = from[msi][:strings.LastIndex(from[msi], "/")+1]
		}
		best, at = version, where
	}
	if best == "" {
		return nil
	}
	return map[string]any{"version": best, "url": at}
}

// RefreshApp asks for the newest Windows app when the last answer is older than age seconds. It returns what is
// known (nil: nothing) and what went wrong.
func (s *Service) RefreshApp(ctx context.Context, age int64) (any, string) {
	s.asking.Lock()
	defer s.asking.Unlock()
	x, now := s.Load(), s.Now().Unix()
	tray := x.Last["tray"]
	if x.Server == "" || x.Repo == "" {
		m := feedRe.FindStringSubmatch(s.Feed)
		if m == nil {
			return tray, "This OpsDesk does not know where the app's releases are."
		}
		x.Server, x.Repo, x.Token = m[1], m[2], ""
	}
	if s.Config.Backend == "fake" || now-number(x.Last["tray_ts"]) < age {
		return tray, ""
	}
	if now < s.feedWait { // GitHub answers 60 questions an hour, for everything at this address
		return tray, noFeed
	}
	var found []map[string]any
	if err := ask(ctx, x, releasesURL(x, 30), &found); err != nil {
		log.Printf("update: the newest Windows app from %s: %v", x.Server, err)
		s.feedWait = now + 600
		return tray, noFeed
	}
	for i, r := range found {
		found[i] = view(r)
	}
	tray = newestApp(x, found)
	if err := s.Change(func(x *Settings) {
		x.Last = maps.Clone(x.Last)
		if x.Last == nil {
			x.Last = map[string]any{}
		}
		x.Last["tray"], x.Last["tray_ts"] = tray, now
	}); err != nil {
		log.Printf("update settings: %v", err)
	}
	return tray, ""
}

// Current is a saved check against the version that runs now: "update available" must not outlive the update.
func (s *Service) Current(last map[string]any) map[string]any {
	out := maps.Clone(last)
	if out == nil {
		out = map[string]any{}
	}
	here := s.Config.Version
	newer := []map[string]any{}
	for _, r := range objects(out["newer"]) {
		if compare(text(r["version"]), here) > 0 {
			newer = append(newer, r)
		}
	}
	latest := object(out["latest"])
	out["installed_version"], out["newer"] = here, newer
	out["update_available"] = latest != nil && compare(text(latest["version"]), here) > 0
	return out
}

// Check asks the source now and saves the answer. When that fails the previous one stays, with the error.
func (s *Service) Check(ctx context.Context) map[string]any {
	s.asking.Lock()
	defer s.asking.Unlock()
	x, now, here := s.Load(), s.Now().Unix(), s.Config.Version
	result := maps.Clone(x.Last)
	if result == nil {
		result = map[string]any{}
	}
	all, err := s.Releases(ctx, x)
	if err != nil {
		source := x.Server
		if source == "" {
			source, _, _ = strings.Cut(s.Image, "/")
		}
		log.Printf("update check against %s: %v", source, err)
		result["ts"], result["checked_at"] = now, now
		result["error"] = fmt.Sprintf("Could not read the newest version from %s: %v", source, err)
	} else {
		usable := slices.DeleteFunc(slices.Clone(all), func(r map[string]any) bool {
			return r["draft"] == true || key(text(r["version"])) == unknownKey || r["prerelease"] == true && !x.PreReleases
		})
		slices.SortStableFunc(usable, func(a, b map[string]any) int { return compare(text(a["version"]), text(b["version"])) })
		var latest any
		newest := ""
		if n := len(usable); n > 0 {
			latest, newest = usable[n-1], text(usable[n-1]["version"])
		}
		newer := []map[string]any{}
		for _, r := range usable {
			if compare(text(r["version"]), here) > 0 {
				newer = append(newer, r)
			}
		}
		if len(newer) > 0 && newest != text(object(result["latest"])["version"]) {
			logs.Notice("update found: OpsDesk VPN %s (running %s)", newest, here)
		}
		s.addNotes(ctx, x, newer)
		had := result
		result = map[string]any{
			"ts": now, "checked_at": now, "error": "", "installed_version": here, "latest": latest, "newer": newer,
			"update_available": len(newer) > 0, "command": command,
		}
		if x.Server != "" {
			result["tray"], result["tray_ts"] = newestApp(x, all), now
		} else { // the image says nothing of the app: RefreshApp does
			for _, k := range []string{"tray", "tray_ts"} {
				if v, ok := had[k]; ok {
					result[k] = v
				}
			}
		}
	}
	if err := s.Change(func(x *Settings) { x.Last = result }); err != nil {
		log.Printf("update settings: %v", err)
	}
	return result
}

// addNotes fills in missing notes from the release's CHANGELOG.md; without them the version is still shown.
func (s *Service) addNotes(ctx context.Context, x Settings, newer []map[string]any) {
	if x.Server == "" || x.Server == github {
		return
	}
	for _, rel := range newer[max(0, len(newer)-10):] { // each is a request of its own
		if text(rel["body"]) != "" {
			continue
		}
		var file struct{ Content string }
		if ask(ctx, x, fmt.Sprintf("%s/api/v1/repos/%s/contents/CHANGELOG.md?ref=%s", x.Server, x.Repo, url.QueryEscape(text(rel["tag"]))), &file) != nil {
			continue
		}
		if whole, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(file.Content, "\n", "")); err == nil {
			rel["body"] = section(string(whole), text(rel["version"]))
		}
	}
}

// section is what a changelog says under the heading of version.
func section(changelog, version string) string {
	heading := regexp.MustCompile(`^#{1,3}\s*\[?v?` + regexp.QuoteMeta(version) + `\]?([^0-9A-Za-z.]|$)`)
	var out []string
	inside := false
	for line := range strings.Lines(changelog) {
		if inside && headingRe.MatchString(line) {
			break
		}
		if inside {
			out = append(out, line)
		}
		inside = inside || heading.MatchString(strings.TrimRight(line, "\r\n"))
	}
	return strings.TrimSpace(strings.Join(out, ""))
}

// Daily checks once a day, and again after an update or a failure.
func (s *Service) Daily(ctx context.Context) {
	last := s.Load().Last
	if at := number(last["ts"]); at > 0 && s.Now().Unix()-at < daily && text(last["error"]) == "" && text(last["installed_version"]) == s.Config.Version {
		return
	}
	s.Check(ctx)
}
