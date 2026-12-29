package core

import (
	"context"
)

// RegisterUpdates registers the check for newer versions of OpsDesk.
func RegisterUpdates(r *Registry) {
	define(r, "updates.check", ModeWrite, "Check the update source for a newer release now.", "", "check:dict[str, Any]", updatesCheck)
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
	op.Log("updates_check", result, field{Key: "latest", Value: newest})
	return map[string]any{"check": found}, nil
}
