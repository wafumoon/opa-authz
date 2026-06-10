package authz

import (
	"errors"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(h[len(prefix):])
}

func rolesFromToken(token string) ([]string, error) {
	parsed, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		return nil, err
	}

	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("unexpected claims type")
	}

	realm, ok := claims["realm_access"].(map[string]any)
	if !ok {
		return nil, nil
	}
	rawRoles, ok := realm["roles"].([]any)
	if !ok {
		return nil, nil
	}

	roles := make([]string, 0, len(rawRoles))
	for _, v := range rawRoles {
		if s, ok := v.(string); ok {
			roles = append(roles, s)
		}
	}
	return roles, nil
}
