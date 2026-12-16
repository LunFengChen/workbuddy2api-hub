package main

import (
	"testing"
	"time"

	"workbuddy2api-hub/wb-gateway/internal/dispatch"
)

func TestDeepRowPreservesPromptCacheHit(t *testing.T) {
	lease := &dispatch.Lease{Key: dispatch.Key{ID: "launcher"}, Account: dispatch.Account{UID: "acct", Realm: "intl"}}
	usage := map[string]any{
		"prompt_tokens":             float64(4045),
		"completion_tokens":         float64(8),
		"total_tokens":              float64(4053),
		"cached_tokens":             float64(3840),
		"prompt_tokens_details":     map[string]any{"cached_tokens": float64(3840)},
		"completion_tokens_details": map[string]any{"cached_tokens": float64(0), "reasoning_tokens": float64(8)},
	}
	row := deepRow("req_test", lease, "deepseek-v4.1-flash", "", "chat", "completed", 200, usage, time.Now(), 0, true, false)
	if row["cached_tokens"] != float64(3840) || row["reasoning_tokens"] != float64(8) {
		t.Fatal(row)
	}
}
