package main

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
)

type clusterRange struct {
	span   time.Duration
	step   time.Duration
	window time.Duration
}

// About 50 points per range, so each sparkline has the same amount of detail.
// 30d is as far back as the main Prometheus keeps.
var clusterRanges = map[string]clusterRange{
	"1d":  {span: 24 * time.Hour, step: 30 * time.Minute, window: 30 * time.Minute},
	"7d":  {span: 7 * 24 * time.Hour, step: 3 * time.Hour, window: 3 * time.Hour},
	"30d": {span: 30 * 24 * time.Hour, step: 12 * time.Hour, window: 12 * time.Hour},
}

type clusterStats struct {
	Range              string   `json:"range"`
	Availability30d    *float64 `json:"availability30d"`
	LastPowerOutage    *string  `json:"lastPowerOutage"`
	LastInternetOutage *string  `json:"lastInternetOutage"`
	// Unix time of the clock hour the outage fell in. Set only for the first 24 hours.
	PowerOutageHour    *int64 `json:"powerOutageHour"`
	InternetOutageHour *int64 `json:"internetOutageHour"`
	// Set only when no outage is on record: the first day the archive watched for one.
	PowerWatchedSince    *string    `json:"powerWatchedSince"`
	InternetWatchedSince *string    `json:"internetWatchedSince"`
	Nodes                nodeTotals `json:"nodes"`
	Pods                 int        `json:"pods"`
	Apps                 appTotals  `json:"apps"`
	Timestamps           []int64    `json:"timestamps"`
	PodSeries            []*float64 `json:"podSeries"`
	PerNode              []nodeStat `json:"perNode"`
	Network              network    `json:"network"`
	Disk                 disk       `json:"disk"`
}

type nodeTotals struct {
	Ready       int     `json:"ready"`
	Total       int     `json:"total"`
	Cores       int     `json:"cores"`
	MemoryBytes float64 `json:"memoryBytes"`
}

type appTotals struct {
	Synced int `json:"synced"`
	Total  int `json:"total"`
}

type nodeStat struct {
	Name         string     `json:"name"`
	Role         string     `json:"role"`
	Pods         int        `json:"pods"`
	Apps         []string   `json:"apps"`
	Cores        int        `json:"cores"`
	MemoryBytes  float64    `json:"memoryBytes"`
	TemperatureC *float64   `json:"temperatureC"`
	Temperature  []*float64 `json:"temperature"`
	CPU          []*float64 `json:"cpu"`
	Memory       []*float64 `json:"memory"`
}

type network struct {
	In  []*float64 `json:"in"`
	Out []*float64 `json:"out"`
}

type disk struct {
	Read  []*float64 `json:"read"`
	Write []*float64 `json:"write"`
}

type availabilityStats struct {
	Percent30d           *float64
	LastPower            *string
	LastInternet         *string
	PowerHour            *int64
	InternetHour         *int64
	PowerWatchedSince    *string
	InternetWatchedSince *string
}

// Tried in order, and the first window with an outage answers.
// 90d: most outages are recent, and this scan is quick.
// 1825d: everything the archive keeps.
var outageWindows = []string{"90d", "1825d"}

// Matches the cluster-availability dashboard: up when at least 3 of 4 nodes answer
// and the internet probe succeeds. The offset term forgives a single missed scrape.
const availabilityUp = `clamp_max((count(up{job="node-exporter"} == 1) >= bool 3) + (count(up{job="node-exporter"} offset 30s == 1) >= bool 3), 1) * (max(probe_success{probe_group="internet"}) == bool 1)`

// Joins node-exporter series to the node's hostname, so names never come from IPs.
const byNode = `* on(instance) group_left(nodename) node_uname_info`

// Pods on every cluster. Metrics from fleet-hub carry a fleet_hub_ prefix.
const runningPods = `count({__name__=~"(fleet_hub_)?kube_pod_status_phase",phase="Running"} == 1)`

// The only apps whose machine is public, by namespace and Deployment.
// Anything missing here, such as a guest's app, never leaves the cluster.
var publicApps = map[string]string{
	"graph-prod/storefront":                      "Graph storefront",
	"jerks/jerks":                                "Jerks",
	"js-pollock/js-pollock":                      "JS Pollock",
	"launchpad/launchpad":                        "Launchpad",
	"launchpad/launchpad-api":                    "Launchpad API",
	"mattjarrett-dev/mattjarrett-dev":            "mattjarrett.dev",
	"my-vinyl/my-vinyl":                          "My Vinyl",
	"my-vinyl/my-vinyl-api":                      "My Vinyl API",
	"my-vinyl/my-vinyl-api-cache-redis":          "My Vinyl cache",
	"platform-connections-demo/authorized-api":   "Connections API",
	"platform-connections-demo/connections-demo": "Connections demo",
	"platform-graph-demo/graph-demo":             "Graph demo",
}

func (s *server) cluster(ctx context.Context, key string, rng clusterRange) (clusterStats, error) {
	out := clusterStats{Range: key}

	// Outage history takes a second to compute and changes rarely, so it caches
	// on its own. The rest of the section still renders if that archive is down.
	avail, err := s.cache.get(ctx, "availability", 10*time.Minute, func(ctx context.Context) (any, error) {
		return s.availabilityStats(ctx)
	})
	if a, ok := avail.(availabilityStats); ok && err == nil {
		out.Availability30d, out.LastPowerOutage, out.LastInternetOutage = a.Percent30d, a.LastPower, a.LastInternet
		out.PowerOutageHour, out.InternetOutageHour = a.PowerHour, a.InternetHour
		out.PowerWatchedSince, out.InternetWatchedSince = a.PowerWatchedSince, a.InternetWatchedSince
	}

	m := s.main
	instant := []struct {
		expr string
		dst  *int
	}{
		{`sum(kube_node_status_condition{condition="Ready",status="true"})`, &out.Nodes.Ready},
		{`count(kube_node_info)`, &out.Nodes.Total},
		{`count(node_cpu_seconds_total{mode="idle"})`, &out.Nodes.Cores},
		{runningPods, &out.Pods},
		{`count(argocd_app_info)`, &out.Apps.Total},
		{`count(argocd_app_info{health_status="Healthy",sync_status="Synced"})`, &out.Apps.Synced},
	}
	for _, q := range instant {
		v, _, err := m.scalar(ctx, q.expr)
		if err != nil {
			return out, err
		}
		*q.dst = int(v)
	}
	out.Nodes.MemoryBytes, _, err = m.scalar(ctx, `sum(node_memory_MemTotal_bytes)`)
	if err != nil {
		return out, err
	}

	end := s.now().Truncate(rng.step)
	start := end.Add(-rng.span + rng.step)
	for ts := start; !ts.After(end); ts = ts.Add(rng.step) {
		out.Timestamps = append(out.Timestamps, ts.Unix())
	}
	w := fmt.Sprintf("%ds", int(rng.window.Seconds()))
	rangeOne := func(expr string) ([]*float64, error) {
		res, err := m.queryRange(ctx, expr, start, end, rng.step)
		if err != nil || len(res) == 0 {
			return make([]*float64, len(out.Timestamps)), err
		}
		return onGrid(res[0], out.Timestamps), nil
	}
	if out.PodSeries, err = rangeOne(runningPods); err != nil {
		return out, err
	}
	if out.Network.In, err = rangeOne(`sum(rate(node_network_receive_bytes_total{device="eth0"}[` + w + `]))`); err != nil {
		return out, err
	}
	if out.Network.Out, err = rangeOne(`sum(rate(node_network_transmit_bytes_total{device="eth0"}[` + w + `]))`); err != nil {
		return out, err
	}
	if out.Disk.Read, err = rangeOne(`sum(rate(node_disk_read_bytes_total{device=~"nvme.n."}[` + w + `]))`); err != nil {
		return out, err
	}
	if out.Disk.Write, err = rangeOne(`sum(rate(node_disk_written_bytes_total{device=~"nvme.n."}[` + w + `]))`); err != nil {
		return out, err
	}

	out.PerNode, err = s.perNode(ctx, start, end, rng, w, out.Timestamps)
	return out, err
}

func (s *server) perNode(ctx context.Context, start, end time.Time, rng clusterRange, w string, grid []int64) ([]nodeStat, error) {
	m := s.main
	nodes := map[string]*nodeStat{}
	node := func(name string) *nodeStat {
		if nodes[name] == nil {
			// Every chart starts as gaps, so a machine too new to have history still sends full arrays.
			nodes[name] = &nodeStat{
				Name:        name,
				Apps:        []string{},
				Temperature: make([]*float64, len(grid)),
				CPU:         make([]*float64, len(grid)),
				Memory:      make([]*float64, len(grid)),
			}
		}
		return nodes[name]
	}

	// A counter swapped between two hosts reads as a huge jump, so rate can leave 0 to 100.
	cpu, err := m.queryRange(ctx, `clamp(100 * (1 - avg by (nodename)(rate(node_cpu_seconds_total{mode="idle"}[`+w+`]) `+byNode+`)), 0, 100)`, start, end, rng.step)
	if err != nil {
		return nil, err
	}
	for _, sr := range cpu {
		node(sr.labels["nodename"]).CPU = onGrid(sr, grid)
	}
	mem, err := m.queryRange(ctx, `100 * (1 - max by (nodename)(node_memory_MemAvailable_bytes `+byNode+`) / max by (nodename)(node_memory_MemTotal_bytes `+byNode+`))`, start, end, rng.step)
	if err != nil {
		return nil, err
	}
	for _, sr := range mem {
		node(sr.labels["nodename"]).Memory = onGrid(sr, grid)
	}
	total, err := m.query(ctx, `max by (nodename)(node_memory_MemTotal_bytes `+byNode+`)`)
	if err != nil {
		return nil, err
	}
	for _, sm := range total {
		node(sm.labels["nodename"]).MemoryBytes = sm.value
	}
	cores, err := m.query(ctx, `count by (nodename)(node_cpu_seconds_total{mode="idle"} `+byNode+`)`)
	if err != nil {
		return nil, err
	}
	for _, sm := range cores {
		node(sm.labels["nodename"]).Cores = int(sm.value)
	}
	temps, err := m.query(ctx, `max by (nodename)(node_hwmon_temp_celsius `+byNode+`)`)
	if err != nil {
		return nil, err
	}
	for _, sm := range temps {
		t := round2(sm.value)
		node(sm.labels["nodename"]).TemperatureC = &t
	}
	// The history behind the number, so a chart cursor can read it at any point in the range.
	tempHistory, err := m.queryRange(ctx, `max by (nodename)(node_hwmon_temp_celsius `+byNode+`)`, start, end, rng.step)
	if err != nil {
		return nil, err
	}
	for _, sr := range tempHistory {
		node(sr.labels["nodename"]).Temperature = onGrid(sr, grid)
	}
	hosts, err := m.query(ctx, `node_uname_info{job="proxmox-hosts"}`)
	if err != nil {
		return nil, err
	}
	// Everything that is not a Proxmox host is a cluster VM, named <cluster>-<role>-<n>.
	for name, n := range nodes {
		n.Role = "worker"
		if strings.Contains(name, "-control-plane-") {
			n.Role = "control-plane"
		}
	}
	for _, sm := range hosts {
		if n := nodes[sm.labels["nodename"]]; n != nil {
			n.Role = "host"
		}
	}

	pods, err := m.query(ctx, `count by (node)(kube_pod_info and on(namespace, pod) (kube_pod_status_phase{phase="Running"} == 1)) or count by (node)(fleet_hub_kube_pod_info and on(namespace, pod) (fleet_hub_kube_pod_status_phase{phase="Running"} == 1))`)
	if err != nil {
		return nil, err
	}
	for _, sm := range pods {
		if n := nodes[sm.labels["node"]]; n != nil {
			n.Pods = int(sm.value)
		}
	}
	apps, err := m.query(ctx, `count by (node, namespace, created_by_name)(kube_pod_info{created_by_kind="ReplicaSet"} and on(namespace, pod) (kube_pod_status_phase{phase="Running"} == 1))`)
	if err != nil {
		return nil, err
	}
	for _, sm := range apps {
		// A ReplicaSet is named <deployment>-<hash>.
		replicaSet := sm.labels["created_by_name"]
		deployment := replicaSet[:max(0, strings.LastIndex(replicaSet, "-"))]
		name, public := publicApps[sm.labels["namespace"]+"/"+deployment]
		// A rollout has two ReplicaSets for a moment, and the app is still listed once.
		if n := nodes[sm.labels["node"]]; n != nil && public && !slices.Contains(n.Apps, name) {
			n.Apps = append(n.Apps, name)
		}
	}

	out := make([]nodeStat, 0, len(nodes))
	for _, n := range nodes {
		// A retired machine has history in the range and no memory reading now.
		if n.Name == "" || n.MemoryBytes == 0 {
			continue
		}
		sort.Strings(n.Apps)
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *server) availabilityStats(ctx context.Context) (availabilityStats, error) {
	var out availabilityStats
	a := s.availability
	pct, ok, err := a.scalar(ctx, `avg_over_time((`+availabilityUp+`)[30d:30s]) * 100`)
	if err != nil {
		return out, err
	}
	if ok {
		// Truncated, never rounded, so a bad month cannot round up to a better one.
		r := math.Floor(pct*10000) / 10000
		out.Percent30d = &r
	}
	day := func(ts float64) *string {
		d := time.Unix(int64(ts), 0).In(chicago).Format("2006-01-02")
		return &d
	}
	// Rounded down to the clock hour, and dropped after a day.
	// The exact minute the house lost power is nobody else's business.
	recentHour := func(ts float64) *int64 {
		hour := time.Unix(int64(ts), 0).Truncate(time.Hour)
		if s.now().Sub(hour) >= 24*time.Hour {
			return nil
		}
		h := hour.Unix()
		return &h
	}
	// expr takes the window to search. signal is the series the outage is read from.
	last := func(expr, signal string) (lastDay *string, hour *int64, watchedSince *string, err error) {
		for _, window := range outageWindows {
			ts, ok, err := a.scalar(ctx, fmt.Sprintf(expr, window))
			if err != nil {
				return nil, nil, nil, err
			}
			if ok {
				return day(ts), recentHour(ts), nil, nil
			}
		}
		ts, ok, err := a.scalar(ctx, `min(min_over_time(timestamp(`+signal+`)[1825d:1h]))`)
		if err != nil || !ok {
			return nil, nil, nil, err
		}
		return nil, nil, day(ts), nil
	}
	// All four nodes booting within five minutes is a power cut, the same rule as the ClusterPowerLoss alert.
	// The count of four stops a node-exporter rollout from matching while only one node reports.
	out.LastPower, out.PowerHour, out.PowerWatchedSince, err = last(
		`max_over_time((max(node_boot_time_seconds) and on() (max(node_boot_time_seconds) - min(node_boot_time_seconds) < 300) and on() (count(max by (instance) (node_boot_time_seconds)) >= 4))[%s:5m])`,
		`node_boot_time_seconds`)
	if err != nil {
		return out, err
	}
	out.LastInternet, out.InternetHour, out.InternetWatchedSince, err = last(
		`max_over_time((timestamp(max(probe_success{probe_group="internet"}) == 0))[%s:30s])`,
		`probe_success{probe_group="internet"}`)
	return out, err
}

var chicago = mustLoadLocation("America/Chicago")

func mustLoadLocation(name string) *time.Location {
	loc, err := time.LoadLocation(name)
	if err != nil {
		panic(err)
	}
	return loc
}
