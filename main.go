// Threat Exchange Service — REST API for storing and retrieving threat indicators.
package main

import (
    "io"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Threat struct {
	MD5          string    `json:"md5"`
	Name         string    `json:"name"`
	Description  string    `json:"description,omitempty"`
	ThreatType   string    `json:"threatType,omitempty"`
	Severity     string    `json:"severity,omitempty"`
	Source       string    `json:"source,omitempty"`
	FirstSeen    *time.Time `json:"firstSeen,omitempty"`
	LastSeen     *time.Time `json:"lastSeen,omitempty"`
	Tags         []string  `json:"tags,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

type ThreatRequest struct {
	MD5         string   `json:"md5,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	ThreatType  string   `json:"threatType,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	Source      string   `json:"source,omitempty"`
	FirstSeen   *string  `json:"firstSeen,omitempty"`
	LastSeen    *string  `json:"lastSeen,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

type ErrorResponse struct {
	Message string `json:"message"`
	Details string `json:"details,omitempty"`
}

type Server struct {
	db       *sql.DB
	apiKey   string
	limiter  *rateLimiter
}

var md5Pattern = regexp.MustCompile(`^[a-fA-F0-9]{32}$`)
var tagPattern = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,40}$`)
var severities = map[string]bool{"unknown": true, "low": true, "medium": true, "high": true, "critical": true}

func main() {
	dbPath := env("DB_PATH", "./threats.db")
	addr := env("ADDR", ":8080")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil { log.Fatal(err) }
	defer db.Close()
	if err := initDB(db); err != nil { log.Fatal(err) }

	s := &Server{db: db, apiKey: os.Getenv("API_KEY"), limiter: newRateLimiter(60, time.Minute)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /info/{md5}", s.getThreat)
	mux.HandleFunc("PUT /info/{md5}", s.updateThreat)
	mux.HandleFunc("POST /info", s.createThreat)

	handler := s.securityHeaders(s.rateLimit(s.auth(mux)))
	server := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5*time.Second, ReadTimeout: 10*time.Second, WriteTimeout: 10*time.Second, IdleTimeout: 60*time.Second}
	log.Printf("Threat Exchange Service listening on %s", addr)
	log.Fatal(server.ListenAndServe())
}

func env(key, fallback string) string { if v := os.Getenv(key); v != "" { return v }; return fallback }

func initDB(db *sql.DB) error {
	_, err := db.Exec(`
	CREATE TABLE IF NOT EXISTS threats (
		md5 TEXT PRIMARY KEY NOT NULL,
		name TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		threat_type TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT 'unknown',
		source TEXT NOT NULL DEFAULT '',
		first_seen TEXT,
		last_seen TEXT,
		tags TEXT NOT NULL DEFAULT '[]',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);`)
	return err
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if err := s.db.PingContext(r.Context()); err != nil { writeError(w, 500, "Database unavailable", err.Error()); return }
	writeJSON(w, 200, map[string]string{"status":"ok"})
}

func (s *Server) getThreat(w http.ResponseWriter, r *http.Request) {
	md5 := strings.ToLower(r.PathValue("md5"))
	if !validMD5(md5) { writeError(w, 400, "Invalid MD5", "MD5 must contain exactly 32 hexadecimal characters"); return }
	t, err := findThreat(r.Context(), s.db, md5)
	if errors.Is(err, sql.ErrNoRows) { writeError(w, 404, "Threat not found", "No threat with MD5 "+md5+" found"); return }
	if err != nil { writeError(w, 500, "Internal server error", "Could not read threat"); return }
	writeJSON(w, 200, t)
}

func (s *Server) createThreat(w http.ResponseWriter, r *http.Request) {
	var req ThreatRequest
	if err := decodeJSON(w, r, &req); err != nil { writeError(w, 400, "Invalid request body", err.Error()); return }
	t, err := validateRequest(req, true)
	if err != nil { writeError(w, 400, "Validation failed", err.Error()); return }
	now := time.Now().UTC()
	t.CreatedAt, t.UpdatedAt = now, now
	if err := insertThreat(r.Context(), s.db, t); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique constraint") || strings.Contains(strings.ToLower(err.Error()), "constraint failed") {
			writeError(w, 409, "Threat already exists", "A threat with this MD5 already exists"); return
		}
		writeError(w, 500, "Internal server error", "Could not save threat"); return
	}
	w.Header().Set("Location", "/info/"+t.MD5)
	writeJSON(w, 201, t)
}

func (s *Server) updateThreat(w http.ResponseWriter, r *http.Request) {
	md5 := strings.ToLower(r.PathValue("md5"))
	if !validMD5(md5) { writeError(w, 400, "Invalid MD5", "MD5 must contain exactly 32 hexadecimal characters"); return }
	var req ThreatRequest
	if err := decodeJSON(w, r, &req); err != nil { writeError(w, 400, "Invalid request body", err.Error()); return }
	t, err := validateRequest(req, false)
	if err != nil { writeError(w, 400, "Validation failed", err.Error()); return }
	existing, err := findThreat(r.Context(), s.db, md5)
	if errors.Is(err, sql.ErrNoRows) { writeError(w, 404, "Threat not found", "No threat with MD5 "+md5+" found"); return }
	if err != nil { writeError(w, 500, "Internal server error", "Could not read threat"); return }
	t.MD5, t.CreatedAt, t.UpdatedAt = md5, existing.CreatedAt, time.Now().UTC()
	if err := updateThreatDB(r.Context(), s.db, t); err != nil { writeError(w, 500, "Internal server error", "Could not update threat"); return }
	writeJSON(w, 200, t)
}

func validateRequest(req ThreatRequest, creating bool) (Threat, error) {
	var t Threat
	if creating {
		if !validMD5(req.MD5) { return t, errors.New("md5 must contain exactly 32 hexadecimal characters") }
		t.MD5 = strings.ToLower(req.MD5)
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 200 { return t, errors.New("name is required and must be at most 200 characters") }
	if len(req.Description) > 4000 { return t, errors.New("description must be at most 4000 characters") }
	if len(req.ThreatType) > 80 { return t, errors.New("threatType must be at most 80 characters") }
	if len(req.Source) > 200 { return t, errors.New("source must be at most 200 characters") }
	req.Severity = strings.ToLower(strings.TrimSpace(req.Severity))
	if req.Severity == "" { req.Severity = "unknown" }
	if !severities[req.Severity] { return t, errors.New("severity must be one of: unknown, low, medium, high, critical") }
	if len(req.Tags) > 30 { return t, errors.New("no more than 30 tags are allowed") }
	for _, tag := range req.Tags { if !tagPattern.MatchString(tag) { return t, errors.New("each tag must be 1-40 characters: letters, digits, dot, underscore, colon or hyphen") } }
	first, err := parseOptionalTime(req.FirstSeen, "firstSeen"); if err != nil { return t, err }
	last, err := parseOptionalTime(req.LastSeen, "lastSeen"); if err != nil { return t, err }
	if first != nil && last != nil && last.Before(*first) { return t, errors.New("lastSeen must not be earlier than firstSeen") }
	t.Name, t.Description, t.ThreatType, t.Severity, t.Source = req.Name, strings.TrimSpace(req.Description), strings.TrimSpace(req.ThreatType), req.Severity, strings.TrimSpace(req.Source)
	t.FirstSeen, t.LastSeen, t.Tags = first, last, req.Tags
	if t.Tags == nil { t.Tags = []string{} }
	return t, nil
}

func parseOptionalTime(raw *string, field string) (*time.Time, error) {
	if raw == nil || strings.TrimSpace(*raw) == "" { return nil, nil }
	v, err := time.Parse(time.RFC3339, *raw)
	if err != nil { return nil, fmt.Errorf("%s must be an RFC3339 timestamp", field) }
	u := v.UTC(); return &u, nil
}
func validMD5(v string) bool { return md5Pattern.MatchString(v) }

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil { return err }
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil { return errors.New("request body must contain only one JSON object") }
		return err
	}
	return nil
}

func insertThreat(ctx context.Context, db *sql.DB, t Threat) error {
	tags, _ := json.Marshal(t.Tags)
	_, err := db.ExecContext(ctx, `INSERT INTO threats(md5,name,description,threat_type,severity,source,first_seen,last_seen,tags,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		t.MD5,t.Name,t.Description,t.ThreatType,t.Severity,t.Source,formatTime(t.FirstSeen),formatTime(t.LastSeen),string(tags),t.CreatedAt.Format(time.RFC3339Nano),t.UpdatedAt.Format(time.RFC3339Nano))
	return err
}
func updateThreatDB(ctx context.Context, db *sql.DB, t Threat) error {
	tags, _ := json.Marshal(t.Tags)
	_, err := db.ExecContext(ctx, `UPDATE threats SET name=?,description=?,threat_type=?,severity=?,source=?,first_seen=?,last_seen=?,tags=?,updated_at=? WHERE md5=?`,
		t.Name,t.Description,t.ThreatType,t.Severity,t.Source,formatTime(t.FirstSeen),formatTime(t.LastSeen),string(tags),t.UpdatedAt.Format(time.RFC3339Nano),t.MD5)
	return err
}

func findThreat(ctx context.Context, db *sql.DB, md5 string) (Threat, error) {
	var t Threat

	var first, last sql.NullString
	var tags, created, updated string

	err := db.QueryRowContext(ctx, `
		SELECT md5, name, description, threat_type, severity,
		       source, first_seen, last_seen, tags, created_at, updated_at
		FROM threats
		WHERE md5 = ?
	`, md5).Scan(
		&t.MD5,
		&t.Name,
		&t.Description,
		&t.ThreatType,
		&t.Severity,
		&t.Source,
		&first,
		&last,
		&tags,
		&created,
		&updated,
	)

	if err != nil {
		return t, err
	}

	if first.Valid {
		t.FirstSeen = parseDBTime(first.String)
	}

	if last.Valid {
		t.LastSeen = parseDBTime(last.String)
	}

	if err := json.Unmarshal([]byte(tags), &t.Tags); err != nil {
		return t, err
	}

	if t.Tags == nil {
		t.Tags = []string{}
	}

	t.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return t, err
	}

	t.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated)
	if err != nil {
		return t, err
	}

	return t, nil
}

func formatTime(t *time.Time) any { if t == nil { return nil }; return t.UTC().Format(time.RFC3339Nano) }
func parseDBTime(v string) *time.Time { if v == "" { return nil }; t, err := time.Parse(time.RFC3339Nano, v); if err != nil { return nil }; return &t }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status); _ = json.NewEncoder(w).Encode(v)
}
func writeError(w http.ResponseWriter, status int, message, details string) { writeJSON(w, status, ErrorResponse{Message:message, Details:details}) }

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.apiKey != "" && r.URL.Path != "/healthz" {
			if r.Header.Get("X-API-Key") != s.apiKey { writeError(w, 401, "Unauthorized", "A valid X-API-Key header is required"); return }
		}
		next.ServeHTTP(w,r)
	})
}
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options","nosniff")
		w.Header().Set("X-Frame-Options","DENY")
		w.Header().Set("Cache-Control","no-store")
		next.ServeHTTP(w,r)
	})
}
func (s *Server) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr); if err != nil { host = r.RemoteAddr }
		if !s.limiter.Allow(host) { w.Header().Set("Retry-After","60"); writeError(w,429,"Too many requests","Rate limit exceeded"); return }
		next.ServeHTTP(w,r)
	})
}

type visitor struct { count int; window time.Time }
type rateLimiter struct { mu sync.Mutex; visitors map[string]visitor; limit int; window time.Duration }
func newRateLimiter(limit int, window time.Duration) *rateLimiter { return &rateLimiter{visitors:make(map[string]visitor),limit:limit,window:window} }
func (l *rateLimiter) Allow(key string) bool {
	l.mu.Lock(); defer l.mu.Unlock()
	now := time.Now()
	v, ok := l.visitors[key]
	if !ok || now.Sub(v.window) >= l.window { l.visitors[key] = visitor{count:1,window:now}; return true }
	if v.count >= l.limit { return false }
	v.count++; l.visitors[key] = v
	if len(l.visitors) > 10000 { for k, item := range l.visitors { if now.Sub(item.window) >= l.window { delete(l.visitors,k) } } }
	return true
}
