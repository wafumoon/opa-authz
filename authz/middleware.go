package authz

import (
	"encoding/json"
	"net/http"
)

func Middleware(a *Authorizer) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := bearerToken(r)
			if token == "" {
				writeError(w, http.StatusUnauthorized, "missing bearer token")
				return
			}

			roles, err := rolesFromToken(token)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "invalid token")
				return
			}

			in := Input{
				Method: r.Method,
				Path:   r.URL.Path,
				Roles:  roles,
			}

			allow, err := a.Allow(r.Context(), in)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "authorization error")
				return
			}
			if !allow {
				writeError(w, http.StatusForbidden, "access denied: insufficient role")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

type errorBody struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(errorBody{Error: msg})
}
