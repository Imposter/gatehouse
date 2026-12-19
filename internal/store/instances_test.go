package store

import (
	"context"
	"testing"
)

// Instances record themselves, update their configuration's hash, are listed while seen
// recently (by every realm), and are forgotten when they stop or go silent for a day.
func TestInstances(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	a := &Instance{ID: "a", Hostname: "host-a", Version: "1.0", ConfigHash: "aaa", StartedAt: 10}
	b := &Instance{ID: "b", Hostname: "host-b", Version: "1.0", ConfigHash: "bbb", StartedAt: 20}
	for _, in := range []*Instance{a, b} {
		if err := st.Heartbeat(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	a.ConfigHash = "bbb"
	if err := st.Heartbeat(ctx, a); err != nil {
		t.Fatal(err)
	}
	got, err := st.Realm("other").Instances(ctx, now()-60)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "a" || got[0].ConfigHash != "bbb" || got[0].StartedAt != 10 || got[0].SeenAt < now()-5 || got[1].ID != "b" {
		t.Fatalf("instances: %+v", got)
	}
	if got, _ := st.Instances(ctx, now()+60); len(got) != 0 {
		t.Errorf("instances seen in the future: %+v", got)
	}
	// One stops; the other went silent long ago.
	if err := st.RemoveInstance(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if err := st.db.Model(&Instance{}).Where("id = ?", "b").Update("seen_at", now()-InstanceForgottenAfter-1).Error; err != nil {
		t.Fatal(err)
	}
	if err := st.Prune(ctx, PruneOptions{}); err != nil {
		t.Fatal(err)
	}
	var n int64
	st.db.Model(&Instance{}).Count(&n)
	if n != 0 {
		t.Errorf("%d instances left", n)
	}
}
