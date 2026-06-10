package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"opa-authz/authz"
)

func main() {
	ctx := context.Background()

	policyPath := getenv("POLICY_PATH", "policy/authz.rego")
	addr := getenv("ADDR", ":8080")

	authorizer, err := authz.NewAuthorizer(ctx, policyPath)
	if err != nil {
		log.Fatalf("init authorizer: %v", err)
	}

	go authorizer.WatchPolicy(ctx, 2*time.Second)

	mux := http.NewServeMux()
	mux.HandleFunc("/resource", resource)

	handler := authz.Middleware(authorizer)(mux)

	log.Printf("listening on %s, policy=%s", addr, policyPath)
	if err := http.ListenAndServe(addr, handler); err != nil {
		log.Fatal(err)
	}
}

func resource(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "access granted",
		"method":  r.Method,
		"path":    r.URL.Path,
	})
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
