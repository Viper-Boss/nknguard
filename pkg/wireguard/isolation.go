package wireguard

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

func (m *LinuxManager) isolationRule(direction string) []string {
	return []string{direction, m.ifaceName, "-m", "comment", "--comment", "nknguard:" + m.ifaceName + ":nas-only", "-j", "DROP"}
}

// SetNASOnlyPolicy blocks forwarding in both directions on this interface.
// INPUT/OUTPUT remain untouched, so NAS services are reachable. Rules are
// inserted before Docker ACCEPT rules; neither global forwarding nor other
// programs' firewall rules are changed.
func (m *LinuxManager) SetNASOnlyPolicy(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, err := m.runner.Look(tool); err != nil {
			return fmt.Errorf("NAS isolation requires %s: %w", tool, err)
		}
	}
	m.isolated = true // retain protection if later setup fails until Down succeeds.
	if _, err := m.ensureIsolationLocked(ctx); err != nil {
		return err
	}
	return m.clearSubnetPolicyLocked(ctx)
}

// ensureIsolationLocked inserts whichever isolation rules are missing.
func (m *LinuxManager) ensureIsolationLocked(ctx context.Context) (inserted bool, err error) {
	for _, tool := range []string{"iptables", "ip6tables"} {
		for _, direction := range []string{"-i", "-o"} {
			rule := m.isolationRule(direction)
			_, err := m.runner.Run(ctx, tool, append([]string{"-w", "3", "-C", "FORWARD"}, rule...)...)
			if err == nil {
				continue
			}
			// Only exit status 1 says the rule is absent. Inserting after a
			// busy lock would pile up duplicates.
			var exit interface{ ExitCode() int }
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				return inserted, fmt.Errorf("check NAS isolation: %w", err)
			}
			if _, err := m.runner.Run(ctx, tool, append([]string{"-w", "3", "-I", "FORWARD", "1"}, rule...)...); err != nil {
				return inserted, fmt.Errorf("install NAS isolation: %w", err)
			}
			inserted = true
		}
	}
	return inserted, nil
}

// MaintainForwarding puts back firewall rules that another program removed.
// Isolation comes first; the subnet policy is reinstalled when its rules, the
// LAN interface or the isolation rules above it changed.
func (m *LinuxManager) MaintainForwarding(ctx context.Context) (repaired bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.isolated {
		return false, nil
	}
	repaired, err = m.ensureIsolationLocked(ctx)
	if err != nil || len(m.gateway.routes) == 0 {
		return repaired, err
	}
	devices, err := m.subnetDevices(ctx, m.gateway.routes)
	if err != nil {
		return repaired, err
	}
	if !repaired && slices.Equal(devices, m.gateway.devices) {
		rules, err := m.subnetRules(ctx)
		if err != nil {
			return false, err
		}
		if rules == m.gateway.rules {
			return false, nil
		}
	}
	return true, m.replaceSubnetPolicy(ctx, m.grants, m.gateway.routes, devices)
}

func (m *LinuxManager) clearIsolationLocked(ctx context.Context) error {
	if err := m.clearSubnetPolicyLocked(ctx); err != nil {
		return err
	}
	var result error
	for _, tool := range []string{"iptables", "ip6tables"} {
		// A cleanup command has a new manager, but rules from a stopped or
		// killed daemon still belong to this interface. Check exact ownership
		// instead of relying on process-local state. Ordinary clients may not
		// have firewall tools when no isolation policy was installed.
		if _, err := m.runner.Look(tool); err != nil {
			if m.isolated {
				result = errors.Join(result, err)
			}
			continue
		}
		for _, direction := range []string{"-i", "-o"} {
			rule := m.isolationRule(direction)
			if _, err := m.runner.Run(ctx, tool, append([]string{"-w", "3", "-C", "FORWARD"}, rule...)...); err != nil {
				var exit interface{ ExitCode() int }
				if !errors.As(err, &exit) || exit.ExitCode() != 1 {
					result = errors.Join(result, err)
				}
				continue
			}
			_, err := m.runner.Run(ctx, tool, append([]string{"-w", "3", "-D", "FORWARD"}, rule...)...)
			result = errors.Join(result, err)
		}
	}
	if result == nil {
		m.isolated = false
	}
	return result
}
