package mesh

import (
	"net/netip"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/nat"
)

// Keep only the display hint across short gaps in STUN coverage. Never
// substitute an old address or port-preservation result for a fresh probe.
const mappingHintLifetime = 2 * time.Minute

type mappingHistory struct {
	behaviour nat.Behaviour
	measured  time.Time
	publicIP  netip.Addr
}

func (h *mappingHistory) observe(m nat.PortMapping, now time.Time) {
	switch m.Behaviour {
	case nat.BehaviourOpen, nat.BehaviourAddressDependent, nat.BehaviourEndpointIndependent:
		*h = mappingHistory{m.Behaviour, now, m.PublicIP}
	default:
		if m.PublicIP.IsValid() && m.PublicIP != h.publicIP {
			*h = mappingHistory{}
		}
	}
}

func (c *Controller) invalidateCandidatesLocked() {
	c.gatherID++
	c.selfCands = nil
	c.mapping = nat.PortMapping{}
	c.natHistory = mappingHistory{}
}

// MappingStatus supplies one consistent dashboard snapshot. Timestamps are
// Unix seconds, with zero indicating there is no usable measurement.
func (c *Controller) MappingStatus() (nat.Behaviour, int64, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.natHistory.status(c.mapping.Behaviour, time.Now())
}

func (h mappingHistory) status(current nat.Behaviour, now time.Time) (nat.Behaviour, int64, bool) {
	if h.measured.IsZero() || now.Before(h.measured) || now.Sub(h.measured) >= mappingHintLifetime {
		return nat.BehaviourUnknown, 0, false
	}
	return h.behaviour, h.measured.Unix(), current != h.behaviour
}
