// SPDX-License-Identifier: GPL-3.0-only

// Build this file from Prysm's module root at 24cc458b58fcd0a5c054d9f7f0313974d06ec1f4.
// Read uncompressed mainnet Fulu SSZ, check every transition and write the final state.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/blocks"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/transition"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/encoding/ssz/detect"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
)

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: prysm-replay START.ssz OUTPUT.ssz BLOCK.ssz [BLOCK.ssz ...]")
		os.Exit(2)
	}
	if err := replay(os.Args[1], os.Args[2], os.Args[3:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func replay(start, output string, paths []string) error {
	raw, err := os.ReadFile(start)
	if err != nil {
		return err
	}
	decoder, err := detect.FromState(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", start, err)
	}
	cfg := params.BeaconConfig()
	if cfg.ConfigName != params.MainnetName || decoder.Config.ConfigName != params.MainnetName || decoder.Fork != version.Fulu {
		return errors.New("expected a mainnet Fulu checkpoint and mainnet build")
	}
	st, err := decoder.UnmarshalBeaconState(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", start, err)
	}
	if !bytes.Equal(st.GenesisValidatorsRoot(), cfg.GenesisValidatorsRoot[:]) {
		return errors.New("unexpected genesis validators root")
	}
	ctx := context.Background()
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// This decoder also checks the block slot against the fork schedule.
		signed, err := decoder.UnmarshalBeaconBlock(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if signed.Block().Slot() <= st.Slot() {
			return fmt.Errorf("%s: block slots must increase", path)
		}
		// Prysm verifies the proposer separately from the transition's batch.
		root, err := signed.Block().HashTreeRoot()
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := blocks.VerifyBlockSignatureUsingCurrentFork(st, signed, root); err != nil {
			if errors.Is(err, blocks.ErrInvalidSignature) {
				return fmt.Errorf("%s: invalid proposer signature", path)
			}
			return fmt.Errorf("%s: %w", path, err)
		}
		st, err = transition.ExecuteStateTransition(ctx, st, signed)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	post, err := st.MarshalSSZ()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(post)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(output)
	}
	return err
}
