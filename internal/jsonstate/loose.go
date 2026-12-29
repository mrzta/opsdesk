package jsonstate

// Values of JSON whose shape is not fixed. One of another kind reads as nothing.

func Text(v any) string { s, _ := v.(string); return s }

func Map(v any) map[string]any { m, _ := v.(map[string]any); return m }

func Int(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	}
	return 0
}

func Maps(v any) []map[string]any {
	if made, ok := v.([]map[string]any); ok { // by this program rather than read from JSON
		return made
	}
	list, _ := v.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}
