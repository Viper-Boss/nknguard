package discovery

import "time"

// LookupSummary is aggregate, local evidence. Replica replies do not imply
// the device is online, approved by the mesh, or carrying application data.
type LookupSummary struct {
	Bootstrap int       `json:"connected_bootstrap"`
	Hints     int       `json:"bootstrap_hints"`
	At        time.Time `json:"at"`
	Asked     int       `json:"queried"`
	Direct    int       `json:"direct_records"`
	Shared    int       `json:"replica_sources"`
	Replicas  int       `json:"replica_records"`
}
