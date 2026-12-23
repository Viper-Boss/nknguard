package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Viper-Boss/nknguard/internal/app"
	"github.com/Viper-Boss/nknguard/internal/state"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

func clientSubnets(g globals, args []string, out io.Writer) ([]string, error) {
	cfg, _, err := loadConfig(g)
	if err != nil {
		return nil, err
	}
	store := state.New(cfg.Paths.StateDir)
	member, err := store.LoadMembership()
	if err != nil {
		return nil, err
	}
	if member.IsOwner || len(member.Members) != 1 || !cfg.Pairing.ApprovalRequired {
		return nil, errors.New("请先用配对链接绑定一台 NAS。NAS 端的共享范围在管理网页设置")
	}
	if len(args) == 0 {
		routes, err := store.LoadSubnets(member.NetworkID, member.DeviceID)
		if err == nil {
			fmt.Fprintln(out, strings.Join(routes, "\n"))
		}
		return routes, err
	}
	if _, err := app.NewClient(cfg.Paths.Socket).Status(); err == nil {
		return nil, errors.New("请先断开 VPN，再修改子网范围")
	}
	var routes []string
	if !(len(args) == 1 && args[0] == "--clear") {
		routes, err = wireguard.ValidateSubnets(wireguard.SubnetFields(strings.Join(args, " ")), cfg.OverlayPrefix())
		if err != nil {
			return nil, err
		}
	}
	return routes, store.SaveSubnets(member.NetworkID, member.DeviceID, routes)
}

// subnetWarnings names routes that overlap a network this computer is on.
func subnetWarnings(g globals, routes []string) []string {
	cfg, _, err := loadConfig(g)
	if err != nil || len(routes) == 0 {
		return nil
	}
	return wireguard.SubnetConflicts(routes, wireguard.LocalPrefixes(cfg.OverlayPrefix()))
}
