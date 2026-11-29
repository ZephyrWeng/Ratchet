package gateway

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// ProbeVersions asks each binary what it is. It runs once at startup rather
// than per request: the answer only changes when someone upgrades a scanner,
// and in that case the service is restarted anyway.
func ProbeVersions(bins map[string]string) map[string]string {
	out := map[string]string{}
	for name, bin := range bins {
		out[name] = probeOne(bin)
	}
	return out
}

func probeOne(bin string) string {
	if bin == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, bin, "--version").Output()
	if err != nil {
		return ""
	}
	for _, field := range strings.Fields(string(out)) {
		if len(field) > 0 && field[0] >= '0' && field[0] <= '9' && strings.Count(field, ".") >= 1 {
			return strings.Trim(field, ",\n")
		}
	}
	return ""
}
