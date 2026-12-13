// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package bridgevm

import (
	"context"
	"testing"

	"github.com/luxfi/database/memdb"
	"github.com/stretchr/testify/require"
)

// A genesis that declares no limits starts the chain and refuses every write.
func TestNoLimitsStartsDisabled(t *testing.T) {
	vm := bootOn(t, memdb.New(), Limits{})
	require.True(t, vm.disabled)

	_, err := vm.BuildBlock(context.Background())
	require.ErrorIs(t, err, errBridgingDisabled)
	_, err = vm.RegisterValidator(&RegisterValidatorInput{NodeID: "NodeID-111111111111111111116DBWJs"})
	require.ErrorIs(t, err, errBridgingDisabled)
	_, err = vm.SlashSigner(&SlashSignerInput{})
	require.ErrorIs(t, err, errBridgingDisabled)
	require.ErrorIs(t, vm.EnableBridgeRelease(context.Background(), nil, nil, nil), errBridgingDisabled)

	s := &Service{vm: vm}
	require.ErrorIs(t, s.EstimateFee(nil, &EstimateFeeArgs{Amount: "1"}, &EstimateFeeReply{}), errBridgingDisabled)
	require.ErrorIs(t, s.SubmitRequest(nil, &SubmitRequestArgs{Amount: "1"}, &SubmitRequestReply{}), errBridgingDisabled)
	require.ErrorIs(t, s.RegisterValidator(nil, &RegisterValidatorArgs{}, &RegisterValidatorReply{}), errBridgingDisabled)
	require.ErrorIs(t, s.CancelRequest(nil, &CancelRequestArgs{}, &CancelRequestReply{}), errBridgingDisabled)
	require.ErrorIs(t, s.GetSignature(nil, &GetSignatureArgs{}, &GetSignatureReply{}), errBridgingDisabled)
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
