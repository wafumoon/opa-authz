package authz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func testToken(t *testing.T, roles []string) string {
	t.Helper()
	claims := jwt.MapClaims{
		"preferred_username": "tester",
		"realm_access":       map[string]any{"roles": roles},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	s, err := tok.SignedString([]byte("test-secret"))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return s
}

func newTestAuthorizer(t *testing.T) *Authorizer {
	t.Helper()
	a, err := NewAuthorizer(context.Background(), "../policy/authz.rego")
	if err != nil {
		t.Fatalf("new authorizer: %v", err)
	}
	return a
}

func TestMiddleware(t *testing.T) {
	a := newTestAuthorizer(t)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	h := Middleware(a)(next)

	cases := []struct {
		name   string
		method string
		auth   string
		want   int
	}{
		{"reader GET allowed", http.MethodGet, "Bearer " + testToken(t, []string{"reader"}), http.StatusOK},
		{"reader POST denied", http.MethodPost, "Bearer " + testToken(t, []string{"reader"}), http.StatusForbidden},
		{"admin POST allowed", http.MethodPost, "Bearer " + testToken(t, []string{"admin"}), http.StatusOK},
		{"no roles denied", http.MethodGet, "Bearer " + testToken(t, nil), http.StatusForbidden},
		{"no token", http.MethodGet, "", http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/resource", nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			rec := httptest.NewRecorder()

			h.ServeHTTP(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
