package cache

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sync/singleflight"
)

func TestShare(t *testing.T) {
	errUpstream := errors.New("HTTP 408 Request Timeout")

	// The first caller starts a fetch that takes one minute and the second one joins it.
	for _, tc := range []struct {
		name          string
		first, second time.Duration // time that each caller has
		cancelFirst   bool
		result        error
		wantErr       error // of the second caller
		wantAfter     time.Duration
		wantFetches   int32
	}{
		{name: "both have time", first: time.Hour, second: time.Hour, wantAfter: time.Minute, wantFetches: 1},
		{name: "first runs out of time", first: 10 * time.Second, second: time.Hour, wantAfter: 70 * time.Second, wantFetches: 2},
		{name: "first is cancelled", first: time.Hour, second: time.Hour, cancelFirst: true, wantAfter: 65 * time.Second, wantFetches: 2},
		{name: "second runs out of time", first: time.Hour, second: 10 * time.Second, wantErr: context.DeadlineExceeded, wantAfter: 10 * time.Second, wantFetches: 1},
		{name: "second runs out of time after trying again", first: 10 * time.Second, second: 30 * time.Second, wantErr: context.DeadlineExceeded, wantAfter: 30 * time.Second, wantFetches: 2},
		{name: "upstream error", first: time.Hour, second: time.Hour, result: errUpstream, wantErr: errUpstream, wantAfter: time.Minute, wantFetches: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var sf singleflight.Group
				var fetches atomic.Int32
				share := func(ctx context.Context) error {
					_, err := Share(ctx, &sf, "key", func() (int, error) {
						fetches.Add(1)
						select {
						case <-ctx.Done():
							return 0, ctx.Err()
						case <-time.After(time.Minute):
							return 1, tc.result
						}
					})
					return err
				}

				start := time.Now()
				first, cancelFirst := context.WithTimeout(t.Context(), tc.first)
				defer cancelFirst()
				if tc.cancelFirst {
					time.AfterFunc(5*time.Second, cancelFirst)
				}
				go share(first)
				synctest.Wait()

				second, cancelSecond := context.WithTimeout(t.Context(), tc.second)
				defer cancelSecond()
				err := share(second)
				after := time.Since(start)
				time.Sleep(2 * time.Minute)

				if !errors.Is(err, tc.wantErr) || after != tc.wantAfter || fetches.Load() != tc.wantFetches {
					t.Fatalf("got %v after %s with %d fetches, want %v after %s with %d", err, after, fetches.Load(), tc.wantErr, tc.wantAfter, tc.wantFetches)
				}
			})
		})
	}
}
