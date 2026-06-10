package authz

import (
	"context"
	"log"
	"os"
	"time"
)

func (a *Authorizer) WatchPolicy(ctx context.Context, interval time.Duration) {
	var last time.Time
	if fi, err := os.Stat(a.policyPath); err == nil {
		last = fi.ModTime()
	}

	t := time.NewTicker(interval)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fi, err := os.Stat(a.policyPath)
			if err != nil {
				log.Printf("watch policy: stat %s: %v", a.policyPath, err)
				continue
			}
			if !fi.ModTime().After(last) {
				continue
			}

			if err := a.Reload(ctx); err != nil {
				log.Printf("watch policy: reload failed, keep old policy: %v", err)
				continue
			}
			last = fi.ModTime()
			log.Printf("policy reloaded from %s", a.policyPath)
		}
	}
}
