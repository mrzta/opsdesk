package core

import (
	"context"
	"log"
	"net/url"
	"regexp"
	"strings"

	"github.com/mrzta/opsdesk/internal/updates"
)

// RegisterUpdates registers the check for newer versions of OpsDesk.
func RegisterUpdates(r *Registry) {
	define(r, "updates.overview", ModeRead, "Read update source settings and the last release check.", "",
		"settings:dict[str, Any], check:dict[str, Any], installed:str", updatesOverview)
	define(r, "updates.save_settings", ModeWrite, "Validate and save the update source (server URL, repository, token) after trying it.",
		"invalid_server_url invalid_repo source_unreachable", "server:str, repo:str", updatesSave)
	define(r, "updates.check", ModeWrite, "Check the update source for a newer release now.", "", "check:dict[str, Any]", updatesCheck)
}

func updatesOverview(_ context.Context, op OpContext, _ none) (any, error) {
	x := op.Updates.Load()
	return map[string]any{
		"settings": map[string]any{
			"server_url": x.Server, "repo": x.Repo, "own_source": x.Own, "token": "", "has_token": x.Token != "",
			"include_prereleases": x.PreReleases, "last_check": x.Last, "notified_version": x.Notified,
		},
		"check": op.Updates.Current(x.Last), "installed": op.Config.Version,
	}, nil
}

type updatesSaveInput struct {
	Server      string `json:"server_url" def:""`
	Repo        string `json:"repo" def:""`
	PreReleases bool   `json:"include_prereleases" def:"false"`
	Token       string `json:"token" def:""`
	ClearToken  bool   `json:"token_clear" def:"false"`
	SaveAnyway  bool   `json:"save_anyway" def:"false"`
}

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

func updatesSave(ctx context.Context, op OpContext, in updatesSaveInput) (any, error) {
	server, repo, token := strings.TrimRight(strings.TrimSpace(in.Server), "/"), strings.TrimSpace(in.Repo), strings.TrimSpace(in.Token)
	if at, err := url.Parse(server); server != "" && (err != nil || at.Scheme != "http" && at.Scheme != "https" || at.Host == "") {
		return nil, fail("invalid_server_url", "Server URL must be an http(s) URL.", 400)
	}
	if repo != "" && !repoRe.MatchString(repo) {
		return nil, fail("invalid_repo", "Repository must look like owner/name.", 400)
	}
	change := func(x *updates.Settings) {
		x.Server, x.Repo, x.Own, x.PreReleases = server, repo, server != "" && repo != "", in.PreReleases
		if in.ClearToken {
			x.Token = ""
		} else if token != "" {
			x.Token = token
		}
	}
	saved := op.Updates.Load()
	change(&saved)
	if saved.Own && !in.SaveAnyway {
		if _, err := op.Updates.Releases(ctx, saved); err != nil {
			log.Printf("INFO update: reading releases from %s: %v", server, err)
			return nil, fail("source_unreachable", "Not saved: could not read releases from "+server+" ("+err.Error()+").", 400)
		}
	}
	if err := op.Updates.Change(change); err != nil {
		return nil, err
	}
	has := "none"
	if saved.Token != "" {
		has = "set"
	}
	op.logAction("updates_settings", "ok", field{Key: "server", Value: shown(server, "-")}, field{Key: "repo", Value: shown(repo, "-")},
		field{Key: "token", Value: has})
	return map[string]any{"server": server, "repo": repo}, nil
}

func updatesCheck(ctx context.Context, op OpContext, _ none) (any, error) {
	found := op.Updates.Check(ctx)
	result, newest := "ok", "-"
	if e := str(found["error"]); e != "" {
		result = "error: " + e
	}
	if latest, ok := found["latest"].(map[string]any); ok {
		newest = str(latest["version"])
	}
	op.logAction("updates_check", result, field{Key: "latest", Value: newest})
	return map[string]any{"check": found}, nil
}
