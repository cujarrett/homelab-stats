package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeProm answers each query with the first canned result whose key the query
// contains. Range queries repeat the value at every step.
type promResult struct {
	labels map[string]string
	value  string
}

func fakeProm(t *testing.T, answers []struct {
	match   string
	results []promResult
}) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		var results []promResult
		for _, a := range answers {
			if strings.Contains(q, a.match) {
				results = a.results
				break
			}
		}
		var items []map[string]any
		for _, res := range results {
			item := map[string]any{"metric": res.labels}
			if strings.HasSuffix(r.URL.Path, "query_range") {
				start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
				end, _ := strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)
				step, _ := strconv.ParseInt(r.URL.Query().Get("step"), 10, 64)
				var values [][]any
				for ts := start; ts <= end; ts += step {
					values = append(values, []any{float64(ts), res.value})
				}
				item["values"] = values
			} else {
				item["value"] = []any{float64(time.Now().Unix()), res.value}
			}
			items = append(items, item)
		}
		json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": items}}) //nolint:errcheck
	}))
}

func one(v string) []promResult { return []promResult{{labels: map[string]string{}, value: v}} }

func testServer(main, avail, exporterURL string) *server {
	c := &http.Client{Timeout: 5 * time.Second}
	return &server{
		main:         prometheus{base: main, client: c},
		availability: prometheus{base: avail, client: c},
		loki:         prometheus{base: main, client: c},
		github:       githubExporter{base: exporterURL, client: c},
		cloudflare:   cloudflare{tokenFile: "/nonexistent/token", client: c},
		cache:        newCache(),
		now:          func() time.Time { return time.Unix(1792300000, 0) },
	}
}

func TestClusterRejectsUnknownRange(t *testing.T) {
	s := testServer("http://unused", "http://unused", "http://unused")
	rec := httptest.NewRecorder()
	s.clusterHandler(rec, httptest.NewRequest(http.MethodGet, "/stats/cluster?range=1h", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestRecentOutageHour(t *testing.T) {
	// The test clock reads 1792300000. The outage was 5 hours before, at 13 minutes and 20 seconds past the hour.
	avail := fakeProm(t, []struct {
		match   string
		results []promResult
	}{
		{`avg_over_time`, one("99.99")},
		{`min(node_boot_time_seconds) < 300`, one("1792214200")}, // 23h50m before, in a clock hour that began over 24 hours before
		{`probe_success{probe_group="internet"}) == 0`, one("1792282000")},
	})
	defer avail.Close()

	got, err := testServer("http://unused", avail.URL, "http://unused").availabilityStats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got.InternetHour == nil || *got.InternetHour != 1792281600 {
		t.Errorf("internet hour = %v, want the start of the clock hour", got.InternetHour)
	}
	if got.PowerHour != nil {
		t.Errorf("power hour = %v, want null once a day has passed", *got.PowerHour)
	}
}

func TestCluster(t *testing.T) {
	pod := func(namespace, replicaSet string) promResult {
		return promResult{labels: map[string]string{"node": "prod-new-vm-1", "namespace": namespace, "created_by_name": replicaSet}, value: "1"}
	}
	node := func(name, v string) promResult {
		return promResult{labels: map[string]string{"nodename": name}, value: v}
	}
	main := fakeProm(t, []struct {
		match   string
		results []promResult
	}{
		{`kube_node_status_condition`, one("4")},
		{`count(kube_node_info)`, one("4")},
		{`count(node_cpu_seconds_total`, one("16")},
		{`(fleet_hub_)?kube_pod_status_phase`, one("145")},
		{`health_status="Healthy"`, one("44")},
		{`count(argocd_app_info)`, one("45")},
		{`sum(node_memory_MemTotal_bytes)`, one("42000000000")},
		{`node_network_receive`, one("1300000")},
		{`node_network_transmit`, one("1400000")},
		{`node_disk_read`, one("NaN")},
		{`node_disk_written`, one("1500000")},
		{`count by (nodename)(node_cpu_seconds_total`, []promResult{node("node-1", "4")}},
		{`node_cpu_seconds_total{mode="idle"}`, []promResult{node("node-1", "12.345"), node("fleet-hub-control-plane-1", "22"), node("prod-vm-1", "5")}},
		{`node_memory_MemAvailable_bytes`, []promResult{node("node-1", "60"), node("fleet-hub-control-plane-1", "58")}},
		{`max by (nodename)(node_memory_MemTotal_bytes`, []promResult{node("node-1", "8000000000"), node("fleet-hub-control-plane-1", "16000000000"), node("prod-new-vm-1", "8000000000")}},
		{`node_hwmon_temp_celsius`, []promResult{node("node-1", "41.456"), node("fleet-hub-control-plane-1", "44")}},
		{`count by (node)(kube_pod_info`, []promResult{{labels: map[string]string{"node": "fleet-hub-control-plane-1"}, value: "8"}}},
		{`count by (node, namespace, created_by_name)`, []promResult{
			pod("my-vinyl", "my-vinyl-api-7b7547c65"), pod("jerks", "jerks-6b78c47946"), pod("jerks", "jerks-5f9c"),
			pod("guest-haunted-toaster", "jerks-6b78c47946"), pod("launchpad", "secret-thing-6b78c47946"), pod("jerks", "nodash"),
		}},
		{`node_uname_info{job="proxmox-hosts"}`, []promResult{node("node-1", "1")}},
	})
	defer main.Close()
	avail := fakeProm(t, []struct {
		match   string
		results []promResult
	}{
		{`avg_over_time`, one("99.99189814")},
		{`min(node_boot_time_seconds) < 300`, one("1789872300")},
		{`probe_success{probe_group="internet"}) == 0`, nil},
		{`timestamp(probe_success{probe_group="internet"})`, one("1784606400")},
	})
	defer avail.Close()

	s := testServer(main.URL, avail.URL, "http://unused")
	rec := httptest.NewRecorder()
	s.clusterHandler(rec, httptest.NewRequest(http.MethodGet, "/stats/cluster?range=1d", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Last-Modified") == "" {
		t.Error("Last-Modified is missing")
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=60" {
		t.Errorf("Cache-Control = %q", got)
	}
	var got clusterStats
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}

	if got.Availability30d == nil || *got.Availability30d != 99.9918 {
		t.Errorf("availability = %v, want truncated 99.9918", got.Availability30d)
	}
	// 1789872300 is 2026-09-19 22:45 in Chicago, already the 20th in UTC.
	if got.LastPowerOutage == nil || *got.LastPowerOutage != "2026-09-19" {
		t.Errorf("last power outage = %v, want the Chicago date 2026-09-19", got.LastPowerOutage)
	}
	if got.PowerOutageHour != nil {
		t.Errorf("power outage hour = %v, want null for an outage older than a day", *got.PowerOutageHour)
	}
	if got.LastInternetOutage != nil {
		t.Errorf("last internet outage = %v, want null with no outage on record", *got.LastInternetOutage)
	}
	// 1784606400 is 2026-07-20 23:00 in Chicago.
	if got.InternetWatchedSince == nil || *got.InternetWatchedSince != "2026-07-20" {
		t.Errorf("internet watched since = %v, want the archive's first day 2026-07-20", got.InternetWatchedSince)
	}
	if got.PowerWatchedSince != nil {
		t.Errorf("power watched since = %v, want null when an outage is on record", *got.PowerWatchedSince)
	}
	if got.Nodes != (nodeTotals{Ready: 4, Total: 4, Cores: 16, MemoryBytes: 42e9}) || got.Pods != 145 || got.Apps != (appTotals{Synced: 44, Total: 45}) {
		t.Errorf("totals = %+v pods %d apps %+v", got.Nodes, got.Pods, got.Apps)
	}
	if len(got.Timestamps) != 48 || len(got.PodSeries) != 48 {
		t.Fatalf("1d grid has %d timestamps and %d pod points, want 48", len(got.Timestamps), len(got.PodSeries))
	}
	if got.Disk.Read[0] != nil {
		t.Errorf("NaN disk read should be null, got %v", *got.Disk.Read[0])
	}
	if *got.Network.In[0] != 1300000 {
		t.Errorf("network in = %v", *got.Network.In[0])
	}
	if len(got.PerNode) != 3 || got.PerNode[0].Name != "fleet-hub-control-plane-1" || got.PerNode[0].Role != "control-plane" || got.PerNode[0].Pods != 8 || got.PerNode[1].Role != "host" || got.PerNode[1].Cores != 4 {
		t.Fatalf("per node = %+v", got.PerNode)
	}
	// A VM newer than the last grid point has a memory reading now and no history yet.
	if vm := got.PerNode[2]; len(vm.CPU) != 48 || len(vm.Memory) != 48 || len(vm.Temperature) != 48 {
		t.Errorf("%s has %d cpu, %d memory and %d temperature points, want 48 gaps each", vm.Name, len(vm.CPU), len(vm.Memory), len(vm.Temperature))
	}
	// Only listed apps are named, once each, so a guest's app or an unlisted one stays private.
	if fmt.Sprint(got.PerNode[2].Apps) != "[Jerks My Vinyl API]" || got.PerNode[0].Apps == nil {
		t.Errorf("apps = %q on %s, want only the public ones", got.PerNode[2].Apps, got.PerNode[2].Name)
	}
	if len(got.PerNode[1].Temperature) != 48 || *got.PerNode[1].Temperature[0] != 41.46 {
		t.Errorf("node-1 temperature series = %v, want 48 points starting at 41.46", got.PerNode[1].Temperature)
	}
	if *got.PerNode[1].CPU[0] != 12.35 || *got.PerNode[1].TemperatureC != 41.46 {
		t.Errorf("node-1 cpu %v temp %v, want values rounded to 2 places", *got.PerNode[1].CPU[0], *got.PerNode[1].TemperatureC)
	}
}

func TestAttacks(t *testing.T) {
	loki := fakeProm(t, []struct {
		match   string
		results []promResult
	}{
		{"sum by (city, region, lat, lon)", []promResult{
			{labels: map[string]string{"city": "Dallas", "region": "TX", "lat": "32.78306", "lon": "-96.80667"}, value: "2"},
			{labels: map[string]string{"city": "Dallas", "region": "TX", "lat": "32.81", "lon": "-96.84"}, value: "1"},
			{labels: map[string]string{"city": "", "region": "", "lat": "", "lon": ""}, value: "1"},
			{labels: map[string]string{"city": "visit evil.example/now", "region": "TX", "lat": "32.8", "lon": "-96.8"}, value: "1"},
		}},
		{"count(sum by (visitor)", one("14")},
		{"sum by (kind)", []promResult{
			{labels: map[string]string{"kind": "git"}, value: "7"},
			{labels: map[string]string{"kind": "env"}, value: "50"},
		}},
		{"sum by (wall)", []promResult{
			{labels: map[string]string{"wall": "gateway"}, value: "9"},
			{labels: map[string]string{"wall": "web"}, value: "48"},
		}},
		{"homelab_stats_attacks_30d", one("35888")},
	})
	defer loki.Close()

	s := testServer(loki.URL, loki.URL, "")
	rec := httptest.NewRecorder()
	s.attacksHandler(rec, httptest.NewRequest(http.MethodGet, "/stats/attacks", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	var got attackStats
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Timestamps) != 60 || len(got.Series) != 60 {
		t.Fatalf("buckets = %d timestamps, %d series, want 60 for 30 days", len(got.Timestamps), len(got.Series))
	}
	// Five probes in each of 60 buckets. One has no location, and one has a city that is no place name.
	if got.Probes != 300 || got.Series[0] != 5 || got.Sources != 14 {
		t.Errorf("probes = %d, series[0] = %d, sources = %d", got.Probes, got.Series[0], got.Sources)
	}
	if len(got.Kinds) != 2 || got.Kinds[0] != (attackKind{Kind: "env", Count: 50}) || got.Kinds[1].Kind != "git" {
		t.Errorf("kinds = %+v, want env then git", got.Kinds)
	}
	if len(got.Walls) != 2 || got.Walls[0] != (attackWall{Wall: "web", Count: 48}) || got.Walls[1].Wall != "gateway" {
		t.Errorf("walls = %+v, want web then gateway", got.Walls)
	}
	if len(got.Rolling) != 30 || got.Rolling[29].Total != 35888 || got.Rolling[0].At >= got.Rolling[29].At {
		t.Errorf("rolling = %+v, want 30 days oldest first", got.Rolling)
	}
	if len(got.Places) != 1 {
		t.Fatalf("places = %+v, want the two Dallas series merged, and the blank and forged ones left out", got.Places)
	}
	p := got.Places[0]
	if p.City != "Dallas" || p.Lat != 32.8 || p.Lon != -96.8 {
		t.Errorf("place = %+v, want Dallas rounded to one decimal", p)
	}
	if len(p.Hits) != 60 || p.Hits[0] != [2]int{0, 3} || p.Hits[59] != [2]int{59, 3} {
		t.Errorf("hits = %v", p.Hits)
	}
}

func TestPlatform(t *testing.T) {
	xr := func(ns, kind, backend, v string) promResult {
		return promResult{labels: map[string]string{"exported_namespace": ns, "kind": kind, "backend": backend}, value: v}
	}
	pod := func(ns, name, v string) promResult {
		return promResult{labels: map[string]string{"exported_namespace": ns, "exported_pod": name}, value: v}
	}
	kind := func(k, v string) promResult { return promResult{labels: map[string]string{"kind": k}, value: v} }
	main := fakeProm(t, []struct {
		match   string
		results []promResult
	}{
		{`count by (kind)(platform_xr_ready)`, []promResult{kind("Api", "14"), kind("GraphApi", "4"), kind("Spa", "6"), kind("Sql", "0")}},
		{`platform_xr_time_to_ready_seconds_instance`, []promResult{
			xr("guest-a", "Spa", "private-cloud", "1"), xr("guest-a", "NoSql", "public-cloud", "14"),
			xr("guest-b", "Spa", "private-cloud", "2"),
			xr("guest-c", "Cache", "private-cloud", "0"),
			xr("guest-e", "WorkflowSpace", "private-cloud", "1"), xr("guest-e", "Api", "private-cloud", "4"),
			xr("guest-f", "WorkflowSpace", "private-cloud", "1"), xr("guest-f", "Api", "private-cloud", "3"),
			// A reused name with an older web app in it is not a WorkflowSpace build.
			xr("guest-g", "WorkflowSpace", "private-cloud", "1"), xr("guest-g", "Spa", "private-cloud", "2"),
			// The widest of all, but mixed with a WorkflowSpace build, so it is never the replay.
			xr("guest-h", "Spa", "private-cloud", "1"), xr("guest-h", "NoSql", "public-cloud", "9"),
			xr("guest-h", "WorkflowSpace", "private-cloud", "1"), xr("guest-h", "Cache", "private-cloud", "3"),
			xr("guest-h", "Sql", "private-cloud", "20"),
		}},
		{`platform_managed_time_to_ready_seconds_instance`, []promResult{
			{labels: map[string]string{"exported_namespace": "guest-a", "kind": "IAMRole"}, value: "5"},
			{labels: map[string]string{"exported_namespace": "guest-a", "kind": "IAMRole"}, value: "6"},
			{labels: map[string]string{"exported_namespace": "guest-e", "kind": "EntraApplication"}, value: "5"},
			{labels: map[string]string{"exported_namespace": "guest-e", "kind": "EntraRoleAssignment"}, value: "18"},
		}},
		{`platform_pod_time_to_ready_seconds_instance`, []promResult{
			// guest-a has the most steps but is the slowest, so only the widest-build rule picks it.
			pod("guest-a", "guest-a-api-7fdc8b59b6-nhrg2", "55"), pod("guest-a", "guest-a-spa-58db8bfcb4-wspfc", "16"),
			pod("guest-b", "guest-b-api-5b5c97fcd7-rhbs2", "30"),
			pod("guest-c", "guest-c-api-684cf67b45-6b49x", "50"),
			// Pod timings only, and the median of all four, so the replay must skip it.
			pod("guest-d", "guest-d-api-5d478c6578-lpdbh", "40"),
			pod("guest-e", "guest-e-api-6b8fc89578-t5mjj", "34"),
			pod("guest-f", "guest-f-api-7bf58ccb7d-fsx48", "40"),
			pod("guest-h", "guest-h-api-5d478c6578-abcde", "50"),
		}},
		{`launchpad_guest_ready_seconds`, []promResult{
			{labels: map[string]string{"workspace": "guest-a", "demo": "api"}, value: "58"},
			{labels: map[string]string{"workspace": "guest-b", "demo": "api"}, value: "60"},
			{labels: map[string]string{"workspace": "guest-c", "demo": "api"}, value: "70"},
			{labels: map[string]string{"workspace": "guest-e", "demo": "workflow"}, value: "44"},
		}},
	})
	defer main.Close()

	s := testServer(main.URL, "http://unused", "http://unused")
	v, err := s.platform(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := v.(platformStats)

	if got.Running.Total != 20 || got.Running.ByType[0] != (typeCount{Type: "Api", Count: 10}) {
		t.Errorf("running = %+v, want 20 with Api 10 after the GraphApi dedupe", got.Running)
	}
	w := got.Workspaces
	if w == nil || w.Count != 8 || w.AverageSeconds != 37.6 {
		t.Fatalf("workspaces = %+v, want 8 averaging (55+30+50+40+34+40+2+50)/8", w)
	}
	// The widest build ends at 55s from its own resources. The median click to ready is 60s,
	// so every step moves 5s later.
	if w.Build.TotalSeconds != 60 {
		t.Errorf("build total = %v, want the median click to ready of 60", w.Build.TotalSeconds)
	}
	want := []step{
		{"Web app", "Spa", "pi", 6}, {"Access roles", "IAMRole", "aws", 11}, {"NoSQL table", "NoSql", "aws", 19},
		{"Web app running", "Spa", "app", 21}, {"API running", "Api", "app", 60},
	}
	if fmt.Sprint(w.Build.Steps) != fmt.Sprint(want) {
		t.Errorf("steps = %v, want %v", w.Build.Steps, want)
	}
	wantFlow := []step{{"Durable workflow", "WorkflowSpace", "pi", 11}, {"API", "Api", "pi", 14}, {"Entra app", "EntraApp", "entra", 28}, {"API running", "Api", "app", 44}}
	if w.WorkflowBuild == nil || fmt.Sprint(w.WorkflowBuild.Steps) != fmt.Sprint(wantFlow) {
		t.Errorf("workflow build = %+v, want guest-e's %v", w.WorkflowBuild, wantFlow)
	}
	body, _ := json.Marshal(got)
	if strings.Contains(string(body), "guest-") {
		t.Errorf("response leaks a guest namespace name: %s", body)
	}
}

func TestPlatformWithNoWorkspaces(t *testing.T) {
	main := fakeProm(t, nil)
	defer main.Close()
	v, err := testServer(main.URL, "http://unused", "http://unused").platform(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := v.(platformStats); got.Workspaces != nil {
		t.Errorf("workspaces = %+v, want null when nobody built one", got.Workspaces)
	}
}

func TestAutomerge(t *testing.T) {
	stats := `{"since":"2026-09-06","automatic":311,"byHand":33,"updated":"2026-10-18T17:16:51Z","days":[{"date":"2026-08-07","automatic":0,"byHand":9},{"date":"2026-09-06","automatic":10,"byHand":12}],"merges":[[1786157011,25682,0],[1788700000,42,1]]}`
	exporter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/merges" {
			t.Errorf("path = %s, want /merges", r.URL.Path)
		}
		io.WriteString(w, stats) //nolint:errcheck
	}))
	defer exporter.Close()

	v, err := testServer("http://unused", "http://unused", exporter.URL).github.automerge(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := v.(automergeStats)
	if got.Automatic != 311 || got.ByHand != 33 || got.Since != "2026-09-06" || len(got.Days) != 2 || got.Days[1] != (mergeDay{"2026-09-06", 10, 12}) || len(got.Merges) != 2 || got.Merges[1] != [3]int64{1788700000, 42, 1} {
		t.Errorf("automerge = %+v", got)
	}
}

func TestCacheServesStaleOnError(t *testing.T) {
	c := newCache()
	now := time.Unix(0, 0)
	c.now = func() time.Time { return now }
	ok := func(context.Context) (any, error) { return "fresh", nil }
	fail := func(context.Context) (any, error) { return nil, errors.New("prometheus down") }

	if v, _ := c.get(context.Background(), "k", time.Minute, ok); v != "fresh" {
		t.Fatalf("first get = %v", v)
	}
	now = now.Add(2 * time.Minute)
	if v, err := c.get(context.Background(), "k", time.Minute, fail); err != nil || v != "fresh" {
		t.Errorf("stale get = %v, %v, want the last good value", v, err)
	}
	if _, err := c.get(context.Background(), "other", time.Minute, fail); err == nil {
		t.Error("a key with nothing cached should return the error")
	}
}

func TestCacheRefreshesInBackground(t *testing.T) {
	c := newCache()
	var mu sync.Mutex
	now := time.Unix(0, 0)
	c.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	v1 := func(context.Context) (any, error) { return "old", nil }
	v2 := func(context.Context) (any, error) { return "new", nil }

	if _, err := c.get(context.Background(), "k", time.Minute, v1); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	if v, _ := c.get(context.Background(), "k", time.Minute, v2); v != "old" {
		t.Fatalf("expired get = %v, want the old value without waiting", v)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if v, _ := c.get(context.Background(), "k", time.Minute, v2); v == "new" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the background refresh never replaced the old value")
}

func TestVisitorIsNeverCached(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/stats/visitor", nil)
	r.Header.Set("Cf-Ipcity", "São Paulo")
	w := httptest.NewRecorder()
	visitorHandler(w, r)

	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["city"] != "São Paulo" {
		t.Errorf("city = %q", got["city"])
	}
	if cc := w.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
}

func TestMetricsEndpoint(t *testing.T) {
	countStale("cluster-1d")
	rec := httptest.NewRecorder()
	metricsHandler(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `homelab_stats_stale_served_total{key="cluster-1d"}`) {
		t.Fatalf("missing stale counter: %s", rec.Body.String())
	}
}

func TestAttacksCountsCloudflareBlocks(t *testing.T) {
	loki := fakeProm(t, []struct {
		match   string
		results []promResult
	}{
		{"sum by (wall)", []promResult{{labels: map[string]string{"wall": "web"}, value: "48"}}},
	})
	defer loki.Close()

	var auth, query string
	cf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if r.URL.Path == "/zones" {
			w.Write([]byte(`{"result":[{"id":"a"},{"id":"b"}]}`)) //nolint:errcheck
			return
		}
		var body struct {
			Query string `json:"query"`
		}
		json.NewDecoder(r.Body).Decode(&body) //nolint:errcheck
		query = body.Query
		// One zone stopped 70 at Ashburn and 20 at a data centre with no place, the other 30 at Ashburn an hour later.
		w.Write([]byte(`{"data":{"viewer":{"zones":[` + //nolint:errcheck
			`{"httpRequestsAdaptiveGroups":[{"count":70,"dimensions":{"datetimeHour":"2026-10-17T08:00:00Z","coloCode":"IAD"}},{"count":20,"dimensions":{"datetimeHour":"2026-10-17T08:00:00Z","coloCode":"NRT"}}]},` +
			`{"httpRequestsAdaptiveGroups":[{"count":30,"dimensions":{"datetimeHour":"2026-10-17T09:00:00Z","coloCode":"IAD"}}]}]}}}`))
	}))
	defer cf.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := testServer(loki.URL, loki.URL, "")
	s.cloudflare = cloudflare{base: cf.URL, tokenFile: tokenFile, client: cf.Client()}

	got, err := s.attacks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Walls) != 2 || got.Walls[0] != (attackWall{Wall: "waf", Count: 120}) {
		t.Errorf("walls = %+v, want the WAF's 120 from both zones first", got.Walls)
	}
	// The fake Loki sends no places, so every probe here is from the edge.
	if got.Probes != 120 {
		t.Errorf("probes = %d, want the edge blocks in the total", got.Probes)
	}
	var ashburn *attackPlace
	for i := range got.Places {
		if got.Places[i].City == "Ashburn" && got.Places[i].Edge {
			ashburn = &got.Places[i]
		}
	}
	if ashburn == nil || len(ashburn.Hits) != 1 || ashburn.Hits[0][1] != 100 {
		t.Errorf("places = %+v, want both Ashburn hours in one 12-hour bucket, and nothing for the unknown data centre", got.Places)
	}
	rec := httptest.NewRecorder()
	metricsHandler(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "homelab_stats_attacks_30d 120\n") {
		t.Errorf("metrics = %s, want the full total with Cloudflare's share as a gauge", rec.Body.String())
	}
	if auth != "Bearer secret" {
		t.Errorf("authorization = %q, want the token with its newline trimmed", auth)
	}
	if !strings.Contains(query, `clientCountryName: "US"`) {
		t.Errorf("query = %s, want US only to match the map", query)
	}
}
