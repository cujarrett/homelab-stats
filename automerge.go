package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// githubExporter counts merges, because it already holds a GitHub token.
type githubExporter struct {
	base   string
	client *http.Client
}

type automergeStats struct {
	Since     string     `json:"since"`
	Automatic int        `json:"automatic"`
	ByHand    int        `json:"byHand"`
	Updated   string     `json:"updated"`
	Days      []mergeDay `json:"days"`
	// One row per PR: when it merged, seconds it was open, and 1 when it merged on its own.
	Merges [][3]int64 `json:"merges"`
}

type mergeDay struct {
	Date      string `json:"date"`
	Automatic int    `json:"automatic"`
	ByHand    int    `json:"byHand"`
}

// automerge decodes into a fixed shape, so only these fields can reach the public site.
func (g githubExporter) automerge(ctx context.Context) (any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.base+"/merges", nil)
	if err != nil {
		return nil, err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github-exporter returned %s", resp.Status)
	}

	var out automergeStats
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode merges: %w", err)
	}
	return out, nil
}
