package authz

import (
	"context"
	"fmt"
	"sync"

	"github.com/open-policy-agent/opa/rego"
)

type Input struct {
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Roles  []string `json:"roles"`
}

type Authorizer struct {
	policyPath string

	mu       sync.RWMutex
	prepared rego.PreparedEvalQuery
}

func NewAuthorizer(ctx context.Context, policyPath string) (*Authorizer, error) {
	a := &Authorizer{policyPath: policyPath}
	if err := a.compile(ctx); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *Authorizer) compile(ctx context.Context) error {
	r := rego.New(
		rego.Query("data.authz.allow"),
		rego.Load([]string{a.policyPath}, nil),
	)

	pq, err := r.PrepareForEval(ctx)
	if err != nil {
		return fmt.Errorf("prepare query: %w", err)
	}

	a.mu.Lock()
	a.prepared = pq
	a.mu.Unlock()
	return nil
}

func (a *Authorizer) Reload(ctx context.Context) error {
	return a.compile(ctx)
}

func (a *Authorizer) Allow(ctx context.Context, in Input) (bool, error) {
	a.mu.RLock()
	pq := a.prepared
	a.mu.RUnlock()

	rs, err := pq.Eval(ctx, rego.EvalInput(in))
	if err != nil {
		return false, err
	}
	return rs.Allowed(), nil
}
