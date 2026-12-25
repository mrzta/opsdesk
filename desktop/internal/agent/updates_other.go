//go:build !windows

package agent

// NewUpdateSource is a stand-in: the update reader runs on Windows only.
func NewUpdateSource(...*Log) UpdateSource { return nil }
