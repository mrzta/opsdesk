package container

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"time"
)

// job is work for the root helper that comes back all the time. What every minute brings (traffic, devices that
// expire) is the web interface's own.
type job struct {
	name              string
	first, each, most time.Duration // after the start; after the last one ended; how long it should take
	run               func() error
}

func (c *container) jobs() []job {
	command := func(argv ...string) func() error {
		return func() error { _, err := c.do(nil, argv...); return err }
	}
	renew := command("cert-renew")
	return []job{
		{"links-check", 30 * time.Second, 30 * time.Second, 25 * time.Second, command("links-check")},
		{"dns-stats", time.Minute, time.Minute, 30 * time.Second, command("dns-stats-collect")},
		{"dns-lists", time.Hour, 24 * time.Hour, 15 * time.Minute, command("dns-lists-update", "scheduled")},
		{"cert-renew", 10 * time.Minute, 12 * time.Hour, 30 * time.Minute, func() error {
			if !c.hasKey() {
				return nil
			}
			return renew()
		}},
	}
}

// hasKey: an internal domain has a Cloudflare key, without which there is no certificate to renew.
func (c *container) hasKey() bool {
	keys, _ := filepath.Glob(filepath.Join(c.Etc, "cloudflare.d", "*.token"))
	return len(keys) > 0 || exists(filepath.Join(c.Etc, "cloudflare.token")) && exists(filepath.Join(c.Etc, "cert.conf"))
}

// every runs the job until ctx ends; one that is running then is finished. A change is never cut off halfway, so one
// that takes too long is only reported.
func (j job) every(ctx context.Context) {
	failed := 0
	next := time.NewTimer(j.first)
	for {
		select {
		case <-ctx.Done():
			return
		case <-next.C:
		}
		ended := make(chan error, 1)
		go func() { ended <- j.run() }()
		stop, late := ctx.Done(), time.After(j.most)
	running:
		for {
			select {
			case err := <-ended:
				if line := report(j.name, err, &failed); line != "" {
					log.Print(line)
				}
				break running
			case <-late:
				log.Printf("job %s takes over %s", j.name, j.most)
			case <-stop:
				fmt.Printf("stopping: waiting for a background job to finish (%s)\n", j.name)
				stop = nil
			}
		}
		next.Reset(j.each)
	}
}

// report is the line for the log, or "". A job that fails again and again must show, without a line every minute: the
// 1st, 3rd and 10th failure in a row, then every 100th, and when it works again.
func report(name string, err error, failed *int) string {
	n := *failed
	if err == nil {
		*failed = 0
		if n > 0 {
			return fmt.Sprintf("job %s works again after %d failed runs in a row", name, n)
		}
		return ""
	}
	n++
	*failed = n
	if n == 1 || n == 3 || n == 10 || n%100 == 0 {
		return fmt.Sprintf("job %s failed, %d time(s) in a row: %v", name, n, err)
	}
	return ""
}
