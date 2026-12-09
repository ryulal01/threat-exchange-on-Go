package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

const testMD5 = "d41d8cd98f00b204e9800998ecf8427e"
const otherTestMD5 = "098f6bcd4621d373cade4e832627b4f6"

// newTestApp creates an isolated SQLite database and an HTTP handler.
// Each test receives its own database file in t.TempDir().
func newTestApp(t *testing.T, apiKey string, rateLimit int) (*sql.DB, http.Handler) {
	t.Helper()

	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	// SQLite connections can otherwise be reused in ways that obscure test failures.
	db.SetMaxOpenConns(1)
	if err := initDB(db); err != nil {
		db.Close()
		t.Fatalf("initialize test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if rateLimit < 1 {
		rateLimit = 100
	}
	s := &Server{db: db, apiKey: apiKey, limiter: newRateLimiter(rateLimit, time.Minute)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /info/{md5}", s.getThreat)
	mux.HandleFunc("PUT /info/{md5}", s.updateThreat)
	mux.HandleFunc("POST /info", s.createThreat)

	// Match the middleware order used by main().
	return db, s.securityHeaders(s.rateLimit(s.auth(mux)))
}

func performRequest(h http.Handler, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func decodeThreat(t *testing.T, body io.Reader) Threat {
	t.Helper()
	var got Threat
	if err := json.NewDecoder(body).Decode(&got); err != nil {
		t.Fatalf("decode threat response: %v", err)
	}
	return got
}

func assertStatus(t *testing.T, got, want int, body string) {
	t.Helper()
	if got != want {
		t.Fatalf("HTTP status = %d, want %d; response: %s", got, want, body)
	}
}

// -------------------- Unit tests --------------------

func TestValidMD5(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  bool
	}{
		{"valid lowercase", testMD5, true},
		{"valid uppercase", strings.ToUpper(testMD5), true},
		{"too short", "12345", false},
		{"too long", testMD5 + "0", false},
		{"non-hex character", "g" + testMD5[1:], false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := validMD5(tc.value); got != tc.want {
				t.Errorf("validMD5(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

func TestValidateRequest(t *testing.T) {
	t.Run("valid request and normalization", func(t *testing.T) {
		req := ThreatRequest{
			MD5: testMD5, Name: "  Example threat  ", Severity: " HIGH ",
			Description: " test description ", Tags: []string{"trojan", "windows"},
		}
		got, err := validateRequest(req, true)
		if err != nil {
			t.Fatalf("validateRequest returned error: %v", err)
		}
		if got.MD5 != testMD5 || got.Name != "Example threat" || got.Severity != "high" {
			t.Errorf("unexpected normalized threat: %+v", got)
		}
		if got.Description != "test description" {
			t.Errorf("description = %q, want trimmed value", got.Description)
		}
	})

	cases := []struct {
		name     string
		req      ThreatRequest
		creating bool
	}{
		{"missing MD5 on create", ThreatRequest{Name: "Example"}, true},
		{"missing name", ThreatRequest{MD5: testMD5}, true},
		{"invalid severity", ThreatRequest{MD5: testMD5, Name: "Example", Severity: "urgent"}, true},
		{"invalid tag", ThreatRequest{MD5: testMD5, Name: "Example", Tags: []string{"tag with spaces"}}, true},
		{"lastSeen before firstSeen", ThreatRequest{MD5: testMD5, Name: "Example", FirstSeen: stringPtr("2025-01-02T00:00:00Z"), LastSeen: stringPtr("2025-01-01T00:00:00Z")}, true},
		{"invalid firstSeen format", ThreatRequest{MD5: testMD5, Name: "Example", FirstSeen: stringPtr("yesterday")}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := validateRequest(tc.req, tc.creating); err == nil {
				t.Fatal("expected validation error, got nil")
			}
		})
	}

	t.Run("MD5 not required on update", func(t *testing.T) {
		got, err := validateRequest(ThreatRequest{Name: "Updated"}, false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Name != "Updated" {
			t.Errorf("name = %q, want Updated", got.Name)
		}
	})
}

func TestParseOptionalTime(t *testing.T) {
	valid := "2025-03-04T12:30:00+02:00"
	got, err := parseOptionalTime(&valid, "firstSeen")
	if err != nil {
		t.Fatalf("valid timestamp rejected: %v", err)
	}
	if got == nil || got.Location() != time.UTC || got.Format(time.RFC3339) != "2025-03-04T10:30:00Z" {
		t.Fatalf("timestamp not normalized to UTC: %#v", got)
	}

	blank := "  "
	got, err = parseOptionalTime(&blank, "firstSeen")
	if err != nil || got != nil {
		t.Fatalf("blank timestamp: got %v, err %v; want nil, nil", got, err)
	}

	invalid := "not-a-date"
	if _, err := parseOptionalTime(&invalid, "lastSeen"); err == nil {
		t.Fatal("expected error for invalid timestamp")
	}
}

func TestRateLimiter(t *testing.T) {
	limiter := newRateLimiter(2, time.Minute)
	if !limiter.Allow("client-a") || !limiter.Allow("client-a") {
		t.Fatal("first two requests should be allowed")
	}
	if limiter.Allow("client-a") {
		t.Fatal("third request should be rejected after limit of two")
	}
	if !limiter.Allow("client-b") {
		t.Fatal("a different client should have its own limit")
	}
}

func stringPtr(s string) *string { return &s }

// -------------------- Integration tests --------------------
// These tests exercise the HTTP endpoints and SQLite persistence together.

func TestIntegrationCreateGetUpdate(t *testing.T) {
	_, handler := newTestApp(t, "", 100)

	createBody := fmt.Sprintf(`{
		"md5": %q,
		"name": "Trojan.Win32.Generic",
		"description": "Test threat description",
		"threatType": "trojan",
		"severity": "high",
		"source": "unit-test",
		"firstSeen": "2025-01-01T10:00:00Z",
		"lastSeen": "2025-01-02T10:00:00Z",
		"tags": ["trojan", "windows"]
	}`, testMD5)

	created := performRequest(handler, http.MethodPost, "/info", createBody, nil)
	assertStatus(t, created.Code, http.StatusCreated, created.Body.String())
	if got := created.Header().Get("Location"); got != "/info/"+testMD5 {
		t.Errorf("Location header = %q, want %q", got, "/info/"+testMD5)
	}
	createdThreat := decodeThreat(t, created.Body)
	if createdThreat.MD5 != testMD5 || createdThreat.Name != "Trojan.Win32.Generic" || createdThreat.Severity != "high" {
		t.Fatalf("unexpected created threat: %+v", createdThreat)
	}
	if len(createdThreat.Tags) != 2 {
		t.Errorf("created tags = %v, want two tags", createdThreat.Tags)
	}

	got := performRequest(handler, http.MethodGet, "/info/"+testMD5, "", nil)
	assertStatus(t, got.Code, http.StatusOK, got.Body.String())
	stored := decodeThreat(t, got.Body)
	if stored.Description != "Test threat description" || stored.ThreatType != "trojan" || stored.Source != "unit-test" {
		t.Errorf("stored fields do not match create request: %+v", stored)
	}
	if stored.FirstSeen == nil || stored.LastSeen == nil {
		t.Errorf("expected firstSeen and lastSeen to be returned: %+v", stored)
	}

	updated := performRequest(handler, http.MethodPut, "/info/"+testMD5,
		`{"name":"Updated threat","description":"Updated description","severity":"critical","tags":["critical"]}`, nil)
	assertStatus(t, updated.Code, http.StatusOK, updated.Body.String())
	updatedThreat := decodeThreat(t, updated.Body)
	if updatedThreat.Name != "Updated threat" || updatedThreat.Severity != "critical" {
		t.Errorf("update response has unexpected values: %+v", updatedThreat)
	}
	if !updatedThreat.CreatedAt.Equal(createdThreat.CreatedAt) {
		t.Errorf("CreatedAt changed during update: before=%v after=%v", createdThreat.CreatedAt, updatedThreat.CreatedAt)
	}

	gotAgain := performRequest(handler, http.MethodGet, "/info/"+testMD5, "", nil)
	assertStatus(t, gotAgain.Code, http.StatusOK, gotAgain.Body.String())
	persistedUpdate := decodeThreat(t, gotAgain.Body)
	if persistedUpdate.Severity != "critical" || persistedUpdate.Name != "Updated threat" {
		t.Errorf("updated values were not persisted: %+v", persistedUpdate)
	}
}

func TestIntegrationDuplicateInvalidAndNotFound(t *testing.T) {
	_, handler := newTestApp(t, "", 100)
	body := fmt.Sprintf(`{"md5":%q,"name":"Example"}`, testMD5)

	first := performRequest(handler, http.MethodPost, "/info", body, nil)
	assertStatus(t, first.Code, http.StatusCreated, first.Body.String())
	duplicate := performRequest(handler, http.MethodPost, "/info", body, nil)
	assertStatus(t, duplicate.Code, http.StatusConflict, duplicate.Body.String())

	badMD5 := performRequest(handler, http.MethodGet, "/info/12345", "", nil)
	assertStatus(t, badMD5.Code, http.StatusBadRequest, badMD5.Body.String())

	missing := performRequest(handler, http.MethodGet, "/info/"+otherTestMD5, "", nil)
	assertStatus(t, missing.Code, http.StatusNotFound, missing.Body.String())

	missingUpdate := performRequest(handler, http.MethodPut, "/info/"+otherTestMD5, `{"name":"Updated"}`, nil)
	assertStatus(t, missingUpdate.Code, http.StatusNotFound, missingUpdate.Body.String())
}

func TestIntegrationRejectsMalformedJSONAndUnknownFields(t *testing.T) {
	_, handler := newTestApp(t, "", 100)
	cases := []struct {
		name string
		body string
	}{
		{"malformed JSON", `{"md5":`},
		{"unknown field", fmt.Sprintf(`{"md5":%q,"name":"Example","unexpected":true}`, testMD5)},
		{"two JSON objects", fmt.Sprintf(`{"md5":%q,"name":"Example"}{"name":"Second"}`, testMD5)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := performRequest(handler, http.MethodPost, "/info", tc.body, nil)
			assertStatus(t, w.Code, http.StatusBadRequest, w.Body.String())
		})
	}
}

func TestIntegrationHealthAndSecurityHeaders(t *testing.T) {
	_, handler := newTestApp(t, "", 100)
	w := performRequest(handler, http.MethodGet, "/healthz", "", nil)
	assertStatus(t, w.Code, http.StatusOK, w.Body.String())
	if !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Errorf("unexpected health response: %s", w.Body.String())
	}
	for header, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Cache-Control":          "no-store",
	} {
		if got := w.Header().Get(header); got != want {
			t.Errorf("header %s = %q, want %q", header, got, want)
		}
	}
}

func TestIntegrationAPIKeyAuthentication(t *testing.T) {
	_, handler := newTestApp(t, "test-secret", 100)

	unauthorized := performRequest(handler, http.MethodGet, "/info/"+testMD5, "", nil)
	assertStatus(t, unauthorized.Code, http.StatusUnauthorized, unauthorized.Body.String())

	wrongKey := performRequest(handler, http.MethodGet, "/info/"+testMD5, "", map[string]string{"X-API-Key": "wrong"})
	assertStatus(t, wrongKey.Code, http.StatusUnauthorized, wrongKey.Body.String())

	health := performRequest(handler, http.MethodGet, "/healthz", "", nil)
	assertStatus(t, health.Code, http.StatusOK, health.Body.String())

	correctKey := performRequest(handler, http.MethodGet, "/info/"+testMD5, "", map[string]string{"X-API-Key": "test-secret"})
	assertStatus(t, correctKey.Code, http.StatusNotFound, correctKey.Body.String())
}

func TestIntegrationRateLimit(t *testing.T) {
	_, handler := newTestApp(t, "", 2)
	for i := 0; i < 2; i++ {
		w := performRequest(handler, http.MethodGet, "/healthz", "", nil)
		if w.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d unexpectedly rate-limited", i+1)
		}
	}
	w := performRequest(handler, http.MethodGet, "/healthz", "", nil)
	assertStatus(t, w.Code, http.StatusTooManyRequests, w.Body.String())
	if w.Header().Get("Retry-After") == "" {
		t.Error("rate-limited response should include Retry-After header")
	}
}

func TestIntegrationDataSurvivesServerRestart(t *testing.T) {
	// Keep the same database file but build a fresh Server/handler, simulating restart.
	dbPath := filepath.Join(t.TempDir(), "persistent.db")
	db1, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	db1.SetMaxOpenConns(1)
	if err := initDB(db1); err != nil {
		db1.Close()
		t.Fatal(err)
	}

	server1 := &Server{db: db1, limiter: newRateLimiter(100, time.Minute)}
	mux1 := http.NewServeMux()
	mux1.HandleFunc("GET /info/{md5}", server1.getThreat)
	mux1.HandleFunc("POST /info", server1.createThreat)
	body := fmt.Sprintf(`{"md5":%q,"name":"Persistent threat"}`, testMD5)
	created := performRequest(mux1, http.MethodPost, "/info", body, nil)
	assertStatus(t, created.Code, http.StatusCreated, created.Body.String())
	if err := db1.Close(); err != nil {
		t.Fatal(err)
	}

	db2, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if err := initDB(db2); err != nil {
		t.Fatal(err)
	}
	server2 := &Server{db: db2, limiter: newRateLimiter(100, time.Minute)}
	mux2 := http.NewServeMux()
	mux2.HandleFunc("GET /info/{md5}", server2.getThreat)
	got := performRequest(mux2, http.MethodGet, "/info/"+testMD5, "", nil)
	assertStatus(t, got.Code, http.StatusOK, got.Body.String())
	threat := decodeThreat(t, bytes.NewReader(got.Body.Bytes()))
	if threat.Name != "Persistent threat" {
		t.Errorf("persisted name = %q, want %q", threat.Name, "Persistent threat")
	}
}
