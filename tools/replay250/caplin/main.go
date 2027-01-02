// SPDX-License-Identifier: GPL-3.0-only
// Build from Erigon 017fe428379f516820e72f8b92bd13dee4929737.
package main

import (
	"fmt"
	"os"

	"github.com/erigontech/erigon/cl/clparams"
	"github.com/erigontech/erigon/cl/cltypes"
	"github.com/erigontech/erigon/cl/phase1/core/state"
	"github.com/erigontech/erigon/cl/transition"
)

func replay(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: caplin PRE.ssz OUT.ssz BLOCK.ssz ...")
	}
	cfg := &clparams.MainnetBeaconConfig
	s := state.New(cfg)
	pre, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	if err := s.DecodeSSZ(pre, int(clparams.FuluVersion)); err != nil {
		return err
	}
	for _, path := range args[2:] {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		block := cltypes.NewSignedBeaconBlock(cfg, clparams.FuluVersion)
		if err := block.DecodeSSZ(data, int(clparams.FuluVersion)); err != nil {
			return err
		}
		if err := transition.TransitionState(s, block, nil, true); err != nil {
			return fmt.Errorf("slot %d: %w", block.Block.Slot, err)
		}
	}
	out, err := s.EncodeSSZ(nil)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(out); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func main() {
	if err := replay(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
