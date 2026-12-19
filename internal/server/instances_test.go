package server

import (
	"slices"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/store"
)

// The console lists the instances seen recently, and the dashboard warns when they run
// different configurations or versions.
func TestConsoleInstances(t *testing.T) {
	t.Parallel()
	e := newEnv(t, consoleYAML)
	e.gh.instanceID = "i-1"
	viewer := e.consoleLogin(person("vic"))
	beat := func(in store.Instance) {
		t.Helper()
		if err := e.store.Heartbeat(e.ctx(), &in); err != nil {
			t.Fatal(err)
		}
	}
	dashboard := func() instanceSummary {
		t.Helper()
		st, out := viewer.admin("GET", "/stats", nil)
		if st != 200 {
			t.Fatalf("stats: %d %s", st, out.body)
		}
		var d adminDashboard
		out.into(&d)
		return d.Instances
	}
	if d := dashboard(); d.Live != 0 || d.ConfigDrift || d.VersionDrift || d.Configs == nil || d.Versions == nil {
		t.Errorf("no instances: %+v", d)
	}
	start := time.Now().Unix()
	beat(store.Instance{ID: "i-1", Hostname: "web-1", Version: "1.2.0", ConfigHash: "aaaa", StartedAt: start})
	beat(store.Instance{ID: "i-2", Hostname: "web-2", Version: "1.2.0", ConfigHash: "aaaa", StartedAt: start + 1})
	if d := dashboard(); d.Live != 2 || d.ConfigDrift || d.VersionDrift || len(d.Configs) != 1 || d.Configs[0].Instances != 2 || !d.Configs[0].Current {
		t.Errorf("two instances alike: %+v", d)
	}
	// A third runs another config file, and a newer version; a fourth stopped long ago.
	beat(store.Instance{ID: "i-3", Hostname: "web-3", Version: "1.3.0", ConfigHash: "bbbb", StartedAt: start + 2})
	beat(store.Instance{ID: "i-4", Hostname: "web-4", Version: "0.9.0", ConfigHash: "cccc", StartedAt: 1})
	if err := e.store.DB().Model(&store.Instance{}).Where("id = ?", "i-4").Update("seen_at", start-600).Error; err != nil {
		t.Fatal(err)
	}
	d := dashboard()
	if d.Live != 3 || !d.ConfigDrift || !d.VersionDrift {
		t.Fatalf("drift: %+v", d)
	}
	if len(d.Configs) != 2 || d.Configs[0].Value != "aaaa" || d.Configs[0].Instances != 2 || !slices.Equal(d.Configs[0].Hostnames, []string{"web-1", "web-2"}) || !d.Configs[0].Current ||
		d.Configs[1].Value != "bbbb" || d.Configs[1].Current || !slices.Equal(d.Configs[1].Hostnames, []string{"web-3"}) {
		t.Errorf("configs: %+v", d.Configs)
	}
	if len(d.Versions) != 2 || d.Versions[0].Value != "1.2.0" || d.Versions[1].Value != "1.3.0" {
		t.Errorf("versions: %+v", d.Versions)
	}
	// Only the version differs.
	beat(store.Instance{ID: "i-3", Hostname: "web-3", Version: "1.3.0", ConfigHash: "aaaa", StartedAt: start + 2})
	if d := dashboard(); d.ConfigDrift || !d.VersionDrift {
		t.Errorf("version drift alone: %+v", d)
	}

	st, out := viewer.admin("GET", "/instances", nil)
	if st != 200 {
		t.Fatalf("instances: %d %s", st, out.body)
	}
	var list adminInstances
	out.into(&list)
	if len(list.Instances) != 3 || list.Instances[0].ID != "i-1" || !list.Instances[0].Current || list.Instances[1].Current ||
		list.Instances[2].Hostname != "web-3" || list.Instances[2].ConfigHash != "aaaa" || list.Live != 3 || list.ConfigDrift || !list.VersionDrift {
		t.Errorf("instances: %s", out.body)
	}
}
