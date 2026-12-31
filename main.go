package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"time"
	_ "time/tzdata" // the runtime image has no zoneinfo, and outage dates are Chicago days
)

// version is set at build time via -ldflags="-X main.version=x.y.z".
// Falls back to "dev" when running locally with go run.
var version = "dev"

func main() {
	port := envOr("PORT", "8080")
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	httpClient := &http.Client{Timeout: 15 * time.Second}
	s := &server{
		main:         prometheus{base: envOr("PROMETHEUS_URL", "http://monitoring-kube-prometheus-prometheus.monitoring.svc.cluster.local:9090"), client: httpClient},
		availability: prometheus{base: envOr("AVAILABILITY_PROMETHEUS_URL", "http://prometheus-cluster-availability.monitoring.svc.cluster.local:9090"), client: httpClient},
		loki:         prometheus{base: envOr("LOKI_URL", "http://loki.monitoring.svc.cluster.local:3100") + "/loki", client: httpClient},
		github:       githubExporter{base: envOr("GITHUB_EXPORTER_URL", "http://github-exporter.github-exporter.svc.cluster.local"), client: httpClient},
		cloudflare: cloudflare{
			base:      envOr("CLOUDFLARE_API_URL", "https://api.cloudflare.com/client/v4"),
			tokenFile: envOr("CLOUDFLARE_TOKEN_FILE", "/secrets/cloudflare-token/CLOUDFLARE_TOKEN"),
			client:    httpClient,
		},
		cache: newCache(),
		now:   time.Now,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthHandler)
	mux.HandleFunc("GET /metrics", metricsHandler)
	mux.HandleFunc("GET /stats/cluster", s.clusterHandler)
	mux.HandleFunc("GET /stats/platform", s.platformHandler)
	mux.HandleFunc("GET /stats/automerge", s.automergeHandler)
	mux.HandleFunc("GET /stats/attacks", s.attacksHandler)
	mux.HandleFunc("GET /stats/visitor", visitorHandler)
	mux.HandleFunc("/", notFoundHandler)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           countRequests(mux, mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// The first 30-day attacks build takes about 9 seconds.
	// Building it before listening keeps the old pod serving through a rollout.
	warm, cancelWarm := context.WithTimeout(ctx, refreshTimeout)
	if _, _, err := s.attacksCached(warm); err != nil {
		logger.Warn("attack stats not warmed", "err", err)
	}
	cancelWarm()

	// Rebuilds the attacks on schedule, so the 30-day gauge stays current with no visitors.
	go func() {
		tick := time.NewTicker(5 * time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				s.attacksCached(ctx) //nolint:errcheck
			}
		}
	}()

	go func() {
		logger.Info("server listening", "port", port, "version", version)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("server error", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down")
	if err := srv.Shutdown(context.Background()); err != nil {
		logger.Error("shutdown error", "err", err)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

type server struct {
	main         prometheus
	availability prometheus
	// Loki answers metric queries in the Prometheus response shape, under /loki.
	loki       prometheus
	github     githubExporter
	cloudflare cloudflare
	cache      *cache
	now        func() time.Time
}

// Cache-Control: public and identical for every caller, so Cloudflare may hold it for a minute.
// Last-Modified: when the numbers were read from their source, so the site shows their real age.
func writeStats(w http.ResponseWriter, v any, at time.Time) {
	body, err := json.Marshal(v)
	if err != nil {
		writeJSONError(w, "stats are unavailable right now", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Header().Set("Last-Modified", at.UTC().Format(http.TimeFormat))
	w.Write(body) //nolint:errcheck
}

func (s *server) clusterHandler(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("range")
	if key == "" {
		key = "1d"
	}
	rng, ok := clusterRanges[key]
	if !ok {
		writeJSONError(w, "range must be one of 1d, 7d, 30d", http.StatusBadRequest)
		return
	}
	v, at, err := s.cache.getAt(r.Context(), "cluster-"+key, time.Minute, func(ctx context.Context) (any, error) {
		return s.cluster(ctx, key, rng)
	})
	if err != nil {
		slog.Error("cluster stats", "range", key, "err", err)
		writeJSONError(w, "stats are unavailable right now", http.StatusBadGateway)
		return
	}
	writeStats(w, v, at)
}

func (s *server) platformHandler(w http.ResponseWriter, r *http.Request) {
	v, at, err := s.cache.getAt(r.Context(), "platform", 5*time.Minute, s.platform)
	if err != nil {
		slog.Error("platform stats", "err", err)
		writeJSONError(w, "stats are unavailable right now", http.StatusBadGateway)
		return
	}
	writeStats(w, v, at)
}

func (s *server) automergeHandler(w http.ResponseWriter, r *http.Request) {
	// github-exporter recounts every 10 minutes.
	v, at, err := s.cache.getAt(r.Context(), "automerge", 10*time.Minute, s.github.automerge)
	if err != nil {
		slog.Error("automerge stats", "err", err)
		writeJSONError(w, "stats are unavailable right now", http.StatusBadGateway)
		return
	}
	writeStats(w, v, at)
}

func (s *server) attacksCached(ctx context.Context) (any, time.Time, error) {
	return s.cache.getAt(ctx, "attacks", 5*time.Minute, func(ctx context.Context) (any, error) {
		return s.attacks(ctx)
	})
}

func (s *server) attacksHandler(w http.ResponseWriter, r *http.Request) {
	v, at, err := s.attacksCached(r.Context())
	if err != nil {
		slog.Error("attack stats", "err", err)
		writeJSONError(w, "stats are unavailable right now", http.StatusBadGateway)
		return
	}
	writeStats(w, v, at)
}

// visitorHandler tells a visitor the city Cloudflare wrote on their own request.
// The answer differs per person, so nothing may cache it.
func visitorHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	json.NewEncoder(w).Encode(map[string]string{"city": r.Header.Get("Cf-Ipcity")}) //nolint:errcheck
}

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"status":"ok","version":%q}`, version) //nolint:errcheck
}

func notFoundHandler(w http.ResponseWriter, r *http.Request) {
	slog.Info("404", "method", r.Method, "path", r.URL.Path)
	w.WriteHeader(http.StatusNotFound)
}

func writeJSONError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	b, _ := json.Marshal(map[string]string{"error": msg})
	w.Write(b) //nolint:errcheck
}
