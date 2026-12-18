package cimd

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
)

// ctxCache behaves like the SQL store: a read with a cancelled context fails.
type ctxCache struct{ memCache }

func (c *ctxCache) CachedCIMD(ctx context.Context, id string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.memCache.CachedCIMD(ctx, id)
}

// Review 3, R11: a request that has gone away is still served from the cache, and costs
// no outbound fetch.
func TestDroppedRequestsUseTheCache(t *testing.T) {
	var fetches atomic.Int32
	f := New(cimdConfig(t), &ctxCache{memCache{m: map[string][]byte{}}}, rt(func(*http.Request) *http.Response {
		fetches.Add(1)
		return resp(200, "application/json", good)
	}))
	if _, err := f.Get(context.Background(), "https://claude.ai/meta"); err != nil {
		t.Fatal(err)
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for range 20 {
		f.Get(gone, "https://claude.ai/meta")
	}
	if n := fetches.Load(); n != 1 {
		t.Errorf("%d fetches for a cached client", n)
	}
}
