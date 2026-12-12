// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package aivm

import (
	"errors"
	"testing"

	"github.com/luxfi/geth/common"
	"github.com/luxfi/ids"
	"github.com/luxfi/precompile/poai"
	"github.com/stretchr/testify/require"
)

func TestAttestNeedsAThresholdOfDistinctAttestersOnOneTuple(t *testing.T) {
	r := newRigT(t, netDev, poai.Default(t0), 2)
	r.anchor(devAddr)
	task := r.settle(1)
	r.must(r.attestBy(r.att, t0+5, task, devAddr, 100))
	if _, err := r.em.Record(r.em.ClaimOf(task)); err == nil {
		t.Fatal("one vote registered a claim")
	}
	if err := r.issue(r.epochEnd(0, 0), task); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("issued on one vote: %v", err)
	}
	if err := r.attestBy(r.att, t0+6, task, devAddr, 100); !errors.Is(err, ErrDuplicateVote) {
		t.Fatalf("same key voted twice: %v", err)
	}
	// A different quality is a different tuple: the second key does not complete it.
	r.must(r.attestBy(r.a2, t0+7, task, devAddr, 90))
	if err := r.issue(r.epochEnd(0, 0), task); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("disagreeing votes registered: %v", err)
	}
	if err := r.attestBy(r.a2, t0+8, task, devAddr, 100); err != nil {
		t.Fatal(err)
	}
	r.must(r.issue(r.epochEnd(0, 0), task))
	rec := r.record(task).Record
	if rec.Requests != 1 || rec.Quality != 100 {
		t.Fatalf("requests %d quality %d", rec.Requests, rec.Quality)
	}
}

func TestAttestedUserAndProviderComeFromTheSettledTask(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	task := r.settle(1)
	r.must(r.attest(t0+5, task, devAddr, 100, 1))
	r.must(r.issue(r.epochEnd(0, 0), task))
	rec := r.record(task).Record
	if common.Address(rec.User) != requester || common.Address(rec.Provider) != provider || rec.Requests != 1 {
		t.Fatalf("record %+v", rec)
	}
	// A task with no winner has no provider to pay.
	dead := common.Hash{0xAB}
	writeTask(r.st, dead, taskRecord{Status: TaskSettled, Requester: requester})
	r.st.SetState(slotHash(nsSettled, dead), oneHash())
	if err := r.attest(t0+6, dead, devAddr, 100, 1); !errors.Is(err, ErrTaskNotSettled) {
		t.Fatalf("winnerless task: %v", err)
	}
}

func TestGovernorCannotAttestAndDuplicateGrantsAreRefused(t *testing.T) {
	r := newRig(t, netDev)
	if err := r.do(t0, r.gov, OpSetRole, append(append([]byte{RoleAttester}, r.gov.id[:]...), 1)); !errors.Is(err, ErrBadRole) {
		t.Fatalf("governor granted attester: %v", err)
	}
	if err := r.do(t0, r.gov, OpSetRole, append(append([]byte{RoleAttester}, r.att.id[:]...), 1)); !errors.Is(err, ErrBadRole) {
		t.Fatalf("duplicate grant: %v", err)
	}
	r.anchor(devAddr)
	if err := r.attestBy(r.gov, t0, r.settle(1), devAddr, 100); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("governor attested: %v", err)
	}
}

func TestParamsEpochsAreExactlyPlusOneAndEveryEpochIsServed(t *testing.T) {
	r := newRig(t, netDev)
	p := poai.Default(t0)
	p.Epoch = 3
	if err := r.do(t0, r.gov, OpUpdateParams, p.Marshal()); !errors.Is(err, ErrParamsEpoch) {
		t.Fatalf("skip accepted: %v", err)
	}
	p.Epoch = 2
	p.EraEpochs = 2922
	r.must(r.do(t0+50, r.gov, OpUpdateParams, p.Marshal()))
	g, at, err := r.em.ParamsAt(1)
	if err != nil || g.Epoch != 1 || at != t0 {
		t.Fatalf("epoch 1: %+v %d %v", g, at, err)
	}
	q, at, err := r.em.ParamsAt(2)
	if err != nil || q.EraEpochs != 2922 || at != t0+50 {
		t.Fatalf("epoch 2: %+v %d %v", q, at, err)
	}
	if _, _, err := r.em.ParamsAt(3); err == nil {
		t.Fatal("a params epoch that never existed was served")
	}
}

func TestEraTakesParamsInForceAtItsBoundary(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	era1 := t0 + poai.Default(t0).EraSeconds
	p := poai.Default(t0)
	p.Epoch = 2
	p.EraEpochs = 2922
	// Voted 30 days INTO era 1, before anything has advanced the ledger.
	r.must(r.do(era1+30*86400, r.gov, OpUpdateParams, p.Marshal()))
	r.must(r.attestBy(r.att, era1+31*86400, r.settle(1), devAddr, 100))
	if e := mustEra(r); e.Index != 1 || e.Epochs != poai.DayEpochs {
		t.Fatalf("era 1 adopted a vote cast after it began: %+v", e)
	}
}

func TestAnchorEraIsFixedAcrossGenerations(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	n := anchorFor(devAddr, nil)
	n.Era = 1
	if err := r.do(t0, r.gov, OpSupersedeAnchor, AnchorPayload(&n)); err == nil {
		t.Fatal("anchor moved to another era")
	}
}

func TestOpIsBoundToItsAChainAndExpires(t *testing.T) {
	r := newRig(t, netDev)
	op, err := SignOp(r.gov.sk, r.gov.pub, netDev, ids.ID{7}, OpAllowChain, 0, t0+100, AllowChainPayload(5, true))
	require.NoError(t, err)
	if err := r.em.Apply(t0, op); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("op for another A-chain applied: %v", err)
	}
	op, err = SignOp(r.gov.sk, r.gov.pub, netDev, r.em.chainID, OpAllowChain, r.em.Nonce(r.gov.id), t0+100, AllowChainPayload(5, true))
	require.NoError(t, err)
	if err := r.em.Apply(t0+101, op); !errors.Is(err, ErrEmissionExpired) {
		t.Fatalf("expired op applied: %v", err)
	}
	require.NoError(t, r.em.Apply(t0+100, op))
}

func TestOldSettledTaskCannotBeBatchedIntoALaterEpoch(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	old := r.settleAt(1, t0+5) // settled in epoch 0
	late := r.epochEnd(0, 0) + 1
	if err := r.attestBy(r.att, late, old, devAddr, 100); !errors.Is(err, ErrTaskTooOld) {
		t.Fatalf("closed-epoch task registered: %v", err)
	}
	// A task is registered in the epoch it settled in, not the epoch of the attest.
	fresh := r.settleAt(2, t0+6)
	r.must(r.attestBy(r.att, t0+7, fresh, devAddr, 100))
	r.must(r.issue(r.epochEnd(0, 0), fresh))
	if rec := r.record(fresh).Record; rec.Epoch != 0 {
		t.Fatalf("epoch %d", rec.Epoch)
	}
}

func TestEnqueueRefusesWhatCannotApply(t *testing.T) {
	vm := oneVM(t)
	pk := newActor(t, 5)
	mk := func(chain ids.ID, nonce, exp uint64) []byte {
		op, err := SignOp(pk.sk, pk.pub, vm.networkID, chain, OpAllowChain, nonce, exp, AllowChainPayload(1, true))
		require.NoError(t, err)
		return op
	}
	far := uint64(1) << 62
	require.ErrorIs(t, vm.EnqueueEmissionOp(mk(ids.ID{1}, 0, far)), ErrEmissionAuth) // wrong A-chain
	require.ErrorIs(t, vm.EnqueueEmissionOp(mk(vm.chainID, 0, 1)), ErrEmissionExpired)
	bad := mk(vm.chainID, 0, far)
	bad[len(bad)-1] ^= 1
	require.ErrorIs(t, vm.EnqueueEmissionOp(bad), ErrEmissionAuth)
	require.Empty(t, vm.pendingEmission)
	require.NoError(t, vm.EnqueueEmissionOp(mk(vm.chainID, 0, far)))
	for i := 1; i < MaxPendingEmission; i++ {
		require.NoError(t, vm.EnqueueEmissionOp(mk(vm.chainID, uint64(i), far)))
	}
	require.ErrorIs(t, vm.EnqueueEmissionOp(mk(vm.chainID, 5000, far)), ErrEmissionQueueFull)
}
