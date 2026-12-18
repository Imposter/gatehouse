package server

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/Imposter/gatehouse/internal/store"
)

// The instances sharing the database, as their heartbeats record them (store.Instance),
// and whether they run the same configuration and version.

// InstanceLive is how recently an instance must have been seen to count as running: a few
// heartbeats.
const InstanceLive = 2 * time.Minute

// adminInstance is a running instance.
type adminInstance struct {
	ID         string `json:"id"`
	Hostname   string `json:"hostname"`
	Version    string `json:"version"`
	ConfigHash string `json:"config_hash"`
	StartedAt  int64  `json:"started_at"`
	SeenAt     int64  `json:"seen_at"`
	// Current: this is the instance that answered the request.
	Current bool `json:"current"`
}

// instanceGroup is the running instances with one config hash, or one version.
type instanceGroup struct {
	Value     string   `json:"value"`
	Instances int      `json:"instances"`
	Hostnames []string `json:"hostnames"`
	// Current: the instance that answered is one of them.
	Current bool `json:"current"`
}

// instanceSummary is what the dashboard shows about the running instances. ConfigDrift:
// they run more than one configuration (config file); VersionDrift: more than one
// version. Groups come most instances first.
type instanceSummary struct {
	Live         int             `json:"live"`
	ConfigDrift  bool            `json:"config_drift"`
	VersionDrift bool            `json:"version_drift"`
	Configs      []instanceGroup `json:"configs"`
	Versions     []instanceGroup `json:"versions"`
}

// adminInstances is GET /admin/api/v1/instances.
type adminInstances struct {
	instanceSummary
	Instances []adminInstance `json:"instances"`
}

// liveInstances reads the instances seen within InstanceLive.
func (s *Server) liveInstances(ctx context.Context) ([]*store.Instance, error) {
	return s.store.Instances(ctx, time.Now().Add(-InstanceLive).Unix())
}

func summarizeInstances(live []*store.Instance, current string) instanceSummary {
	group := func(key func(*store.Instance) string) []instanceGroup {
		var out []instanceGroup
		for _, in := range live {
			i := slices.IndexFunc(out, func(g instanceGroup) bool { return g.Value == key(in) })
			if i < 0 {
				out = append(out, instanceGroup{Value: key(in), Hostnames: []string{}})
				i = len(out) - 1
			}
			g := &out[i]
			g.Instances++
			g.Current = g.Current || (current != "" && in.ID == current)
			if !slices.Contains(g.Hostnames, in.Hostname) {
				g.Hostnames = append(g.Hostnames, in.Hostname)
			}
		}
		for i := range out {
			slices.Sort(out[i].Hostnames)
		}
		slices.SortStableFunc(out, func(a, b instanceGroup) int {
			return cmp.Or(b.Instances-a.Instances, cmp.Compare(a.Value, b.Value))
		})
		if out == nil {
			out = []instanceGroup{}
		}
		return out
	}
	sum := instanceSummary{Live: len(live),
		Configs:  group(func(in *store.Instance) string { return in.ConfigHash }),
		Versions: group(func(in *store.Instance) string { return in.Version })}
	sum.ConfigDrift, sum.VersionDrift = len(sum.Configs) > 1, len(sum.Versions) > 1
	return sum
}

func (s *Server) adminInstances(w http.ResponseWriter, r *http.Request) {
	live, err := s.liveInstances(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	out := adminInstances{instanceSummary: summarizeInstances(live, s.instanceID), Instances: []adminInstance{}}
	for _, in := range live {
		out.Instances = append(out.Instances, adminInstance{ID: in.ID, Hostname: in.Hostname, Version: in.Version, ConfigHash: in.ConfigHash,
			StartedAt: in.StartedAt, SeenAt: in.SeenAt, Current: s.instanceID != "" && in.ID == s.instanceID})
	}
	writeJSON(w, http.StatusOK, out)
}
