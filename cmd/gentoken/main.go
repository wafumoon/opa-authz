package main

import (
	"fmt"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func main() {
	roles := os.Args[1:]
	if len(roles) == 0 {
		roles = []string{"reader"}
	}

	claims := jwt.MapClaims{
		"preferred_username": "test-user",
		"realm_access":       map[string]any{"roles": roles},
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	s, err := tok.SignedString([]byte("dev-secret"))
	if err != nil {
		panic(err)
	}
	fmt.Println(s)
}
