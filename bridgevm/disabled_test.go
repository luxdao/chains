// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package bridgevm

import (
	"context"
	"testing"

	"github.com/luxfi/database/memdb"
	"github.com/luxfi/ids"
	"github.com/stretchr/testify/require"
)

// A genesis that declares no limits starts the chain, and every write
// refuses with errBridgingDisabled: one row per entry point.
func TestNoLimitsRefusesEveryWrite(t *testing.T) {
	vm := bootOn(t, memdb.New(), Limits{})
	require.True(t, vm.disabled)
	ctx := context.Background()
	s := &Service{vm: vm}

	for name, call := range map[string]func() error{
		"BuildBlock": func() error { _, err := vm.BuildBlock(ctx); return err },
		"VM.RegisterValidator": func() error {
			_, err := vm.RegisterValidator(&RegisterValidatorInput{NodeID: "NodeID-111111111111111111116DBWJs"})
			return err
		},
		"VM.SlashSigner": func() error { _, err := vm.SlashSigner(&SlashSignerInput{}); return err },
		"Block.Accept": func() error {
			peer := boot(t)
			pend(peer, requestFor(7, 10))
			blk, err := vm.ParseBlock(ctx, build(t, peer).Bytes())
			if err != nil {
				return err
			}
			return blk.Accept(ctx)
		},
		"EnableBridgeRelease":   func() error { return vm.EnableBridgeRelease(ctx, nil, nil, nil) },
		"RPC RegisterValidator": func() error { return s.RegisterValidator(nil, &RegisterValidatorArgs{}, &RegisterValidatorReply{}) },
		"RPC ReplaceSigner":     func() error { return s.ReplaceSigner(nil, &ReplaceSignerArgs{}, &ReplaceSignerReply{}) },
		"RPC SlashSigner":       func() error { return s.SlashSigner(nil, &SlashSignerArgs{}, &SlashSignerReply{}) },
		"RPC EstimateFee":       func() error { return s.EstimateFee(nil, &EstimateFeeArgs{Amount: "1"}, &EstimateFeeReply{}) },
		"RPC SubmitRequest":     func() error { return s.SubmitRequest(nil, &SubmitRequestArgs{Amount: "1"}, &SubmitRequestReply{}) },
		"RPC CancelRequest":     func() error { return s.CancelRequest(nil, &CancelRequestArgs{}, &CancelRequestReply{}) },
		"RPC GetSignature":      func() error { return s.GetSignature(nil, &GetSignatureArgs{}, &GetSignatureReply{}) },
	} {
		require.ErrorIs(t, call(), errBridgingDisabled, name)
	}

	r := vm.RemoveSigner(ids.GenerateTestNodeID(), nil)
	require.False(t, r.Success)
	require.Equal(t, errBridgingDisabled.Error(), r.Message)
}

// A block a peer built under real limits, carrying a funded transfer, is
// refused by a disabled chain for being disabled, and nothing moves.
func TestDisabledChainRefusesAPeersBlock(t *testing.T) {
	ctx := context.Background()
	peer := boot(t)
	req := requestFor(1, 10)
	pend(peer, req)
	offered := build(t, peer)

	vm := bootOn(t, memdb.New(), Limits{})
	pend(vm, req)
	blk, err := vm.ParseBlock(ctx, offered.Bytes())
	require.NoError(t, err)
	require.ErrorIs(t, blk.Verify(ctx), errBridgingDisabled)
	// Accept without Verify is refused too, and records nothing.
	require.ErrorIs(t, blk.Accept(ctx), errBridgingDisabled)
	require.Zero(t, moved(t, vm, offered.BlockTimestamp, dstChain))
}

// Reads answer, and say the bridge is disabled.
func TestDisabledChainSaysSo(t *testing.T) {
	vm := bootOn(t, memdb.New(), Limits{})
	s := &Service{vm: vm}

	var h HealthReply
	require.NoError(t, s.Health(nil, &HealthArgs{}, &h))
	require.True(t, h.Disabled)
	require.False(t, h.Ready)
	require.Equal(t, "disabled", h.Status)

	var info GetBridgeInfoReply
	require.NoError(t, s.GetBridgeInfo(nil, &GetBridgeInfoArgs{}, &info))
	require.True(t, info.Disabled)

	var chains GetSupportedChainsReply
	require.NoError(t, s.GetSupportedChains(nil, &GetSupportedChainsArgs{}, &chains))
	require.NotEmpty(t, chains.Chains)
	for _, c := range chains.Chains {
		require.False(t, c.Enabled, c.ChainName)
	}

	hc, err := vm.HealthCheck(context.Background())
	require.NoError(t, err)
	require.True(t, hc.Healthy)
	require.Equal(t, "disabled", hc.Details["status"])
	require.Equal(t, "true", hc.Details["disabled"])
}

// A negative signer-set size is refused, not handed to make.
func TestNegativeMaxSignersRefused(t *testing.T) {
	lim := testLimits()
	lim.MaxSigners = -1
	err := (&VM{}).Initialize(context.Background(), initFor(memdb.New(), lim))
	require.ErrorContains(t, err, "maxSigners -1 is negative")
}

// Declaring any limit means all of them are checked: a partial declaration is
// a mistake to refuse, not a request to disable.
func TestPartialLimitsStillRefused(t *testing.T) {
	vm := &VM{}
	err := vm.Initialize(context.Background(), initFor(memdb.New(), Limits{MaxBridgeAmount: 1}))
	require.ErrorContains(t, err, "minConfirmations must be at least 1")
}

// Declared limits run as before.
func TestDeclaredLimitsEnabled(t *testing.T) {
	require.False(t, boot(t).disabled)
}
