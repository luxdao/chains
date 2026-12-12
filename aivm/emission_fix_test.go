// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package aivm

import (
	"bytes"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/holiman/uint256"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/ids"
	"github.com/luxfi/precompile/poai"
	"github.com/stretchr/testify/require"
)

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
	r.must(r.attest(era1+31*86400, r.settle(1), devAddr, 100, 1))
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
	if err := r.attest(late, old, devAddr, 100, 1); !errors.Is(err, ErrTaskTooOld) {
		t.Fatalf("closed-epoch task registered: %v", err)
	}
	// A task is registered in the epoch it settled in, not the epoch of the attest.
	fresh := r.settleAt(2, t0+6)
	r.must(r.attest(t0+7, fresh, devAddr, 100, 1))
	r.must(r.issue(r.epochEnd(0, 0), fresh))
	if rec := r.record(fresh).Record; rec.Epoch != 0 {
		t.Fatalf("epoch %d", rec.Epoch)
	}
}

func TestAttestNeedsAThresholdOfDistinctAttestersOnOneTuple(t *testing.T) {
	r := newRig(t, netDev) // three of four
	r.anchor(devAddr)
	task := r.settle(1)
	r.must(r.attestBy(r.att, t0+5, task, devAddr, 100))
	if err := r.issue(r.epochEnd(0, 0), task); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("issued on one vote: %v", err)
	}
	// A key has one vote per task, whatever tuple it names.
	for _, q := range []uint8{100, 90} {
		if err := r.attestBy(r.att, t0+6, task, devAddr, q); !errors.Is(err, ErrDuplicateVote) {
			t.Fatalf("second vote of one key (q=%d): %v", q, err)
		}
	}
	r.must(r.attestBy(r.a2, t0+7, task, devAddr, 90))  // disagrees: a different tuple
	r.must(r.attestBy(r.a3, t0+8, task, devAddr, 100)) // two of tuple 100
	if err := r.issue(r.epochEnd(0, 0), task); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("below threshold registered: %v", err)
	}
	r.must(r.attestBy(r.a4, t0+9, task, devAddr, 100)) // third vote on tuple 100
	r.must(r.issue(r.epochEnd(0, 0), task))
	if rec := r.record(task).Record; rec.Requests != 1 || rec.Quality != 100 {
		t.Fatalf("requests %d quality %d", rec.Requests, rec.Quality)
	}
}

func TestOneAttesterCannotFanOneTaskIntoManyOps(t *testing.T) {
	r := newRig(t, netDev)
	for _, d := range []uint64{1, 2, 3, 4} {
		r.anchor(d)
	}
	task := r.settle(1)
	ok := 0
	for _, d := range []uint64{1, 2, 3, 4} {
		for q := uint8(1); q <= 100; q += 33 {
			if r.attestBy(r.att, t0+5, task, d, q) == nil {
				ok++
			}
		}
	}
	if ok != 1 {
		t.Fatalf("%d applicable ops from one key on one task", ok)
	}
}

func TestQuorumFloorAndGovernorCannotChangeTheAttesterSet(t *testing.T) {
	st := NewMemState()
	em := NewEmission(st, netDev, ids.ID{9})
	pk := func(b byte) []byte { return bytes.Repeat([]byte{b}, 1952) }
	a, b, c, d := pk(1), pk(2), pk(3), pk(4)
	g := common.Hash{9}
	for name, tc := range map[string]struct {
		set [][]byte
		thr uint32
	}{
		"threshold 1":     {[][]byte{a, b, c}, 1},
		"two thirds":      {[][]byte{a, b, c}, 2},
		"half of four":    {[][]byte{a, b, c, d}, 2},
		"governor in set": {[][]byte{a, b, pk(5)}, 3},
		"duplicate":       {[][]byte{a, a, b}, 3},
		"threshold > n":   {[][]byte{a, b}, 3},
		"short key":       {[][]byte{a, b, c[:10]}, 3},
	} {
		gov := g
		if name == "governor in set" {
			gov = KeyID(pk(5))
		}
		if err := em.Init(gov, poai.Default(t0), tc.set, tc.thr); !errors.Is(err, ErrBadRole) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	r := newRig(t, netDev)
	k := newActor(t, 0x70)
	if err := r.do(t0, r.gov, OpSetRole, AttesterAddPayload(k.pub)); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("governor changed the attester set: %v", err)
	}
	// Admitting a fifth would make the quorum 3 of 5, below two thirds: refused
	// when the vote completes.
	r.must(r.do(t0, r.att, OpSetRole, AttesterAddPayload(k.pub)))
	r.must(r.do(t0, r.a2, OpSetRole, AttesterAddPayload(k.pub)))
	if err := r.do(t0, r.a3, OpSetRole, AttesterAddPayload(k.pub)); !errors.Is(err, ErrBadRole) {
		t.Fatalf("admission that breaks two thirds: %v", err)
	}
	if r.em.AttesterGeneration() != 1 {
		t.Fatal("a refused change moved the generation")
	}
	// Removal: three of four remove one; the set is then 3 of 3.
	rm := AttesterRemovePayload(r.a4.pub)
	for _, a := range []actor{r.att, r.a2, r.a3} {
		r.must(r.do(t0, a, OpSetRole, rm))
	}
	if r.em.role(RoleAttester, r.a4.id) || r.em.AttesterGeneration() != 2 {
		t.Fatalf("removal: role %v gen %d", r.em.role(RoleAttester, r.a4.id), r.em.AttesterGeneration())
	}
	// A further removal would leave fewer than the threshold: refused.
	rm2 := AttesterRemovePayload(r.a3.pub)
	r.must(r.do(t0, r.att, OpSetRole, rm2))
	r.must(r.do(t0, r.a2, OpSetRole, rm2))
	if err := r.do(t0, r.a3, OpSetRole, rm2); !errors.Is(err, ErrBadRole) {
		t.Fatalf("set shrunk below the threshold: %v", err)
	}
	// The governor still manages submitters.
	sg := append(append([]byte{RoleSubmitter}, k.id[:]...), 1)
	r.must(r.do(t0, r.gov, OpSetRole, sg))
}

// The handoff the A-chain serves is exactly what a destination's applyAttesters
// parses and validates: the next generation's keys, the same threshold, the
// destination's chain id, and the generation the destination expects next.
func TestHandoffMessageIsWhatTheDestinationValidates(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	if _, err := r.em.AttesterHandoffMessage(devAddr, 2); !errors.Is(err, ErrEmissionUnknownID) {
		t.Fatalf("handoff to a generation that does not exist: %v", err)
	}
	if _, err := r.em.AttesterHandoffMessage(5, 2); !errors.Is(err, ErrNoAnchor) {
		t.Fatalf("handoff for a chain with no anchor: %v", err)
	}
	k := newActor(t, 0x71)
	// Rotate: remove a4, admit nobody (3 of 3 stays above two thirds).
	for _, a := range []actor{r.att, r.a2, r.a3} {
		r.must(r.do(t0, a, OpSetRole, AttesterRemovePayload(r.a4.pub)))
	}
	_ = k
	m, err := r.em.AttesterHandoffMessage(devAddr, 2)
	if err != nil {
		t.Fatal(err)
	}
	h, err := poai.UnmarshalHandoff(m.Payload)
	if err != nil || h.Validate() != nil {
		t.Fatalf("destination refuses it: %v %v", err, h.Validate())
	}
	if h.ChainID != devAddr || h.Generation != 2 || h.Threshold != 3 || len(h.Attesters) != 3 {
		t.Fatalf("%+v", h)
	}
	for i, want := range [][]byte{r.att.pub, r.a2.pub, r.a3.pub} {
		if !bytes.Equal(h.Attesters[i], want) {
			t.Fatalf("attester %d", i)
		}
	}
	// Bound to its destination: another chain's handoff differs and carries its id.
	r.anchor(96369)
	m2, _ := r.em.AttesterHandoffMessage(96369, 2)
	h2, _ := poai.UnmarshalHandoff(m2.Payload)
	if h2.ChainID != 96369 || h2.Digest() == h.Digest() {
		t.Fatal("handoffs of two destinations coincide")
	}
}

func TestEmissionNeedsAnApprovedModelAndADistinctProvider(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	task := r.settle(1)
	writeTask(r.st, task, taskRecord{Status: TaskSettled, Requester: requester, ModelSpecHash: common.Hash{0x66}})
	if err := r.attest(t0+5, task, devAddr, 100, 1); !errors.Is(err, ErrModelNotAllowed) {
		t.Fatalf("private model spec earned: %v", err)
	}
	r.must(r.do(t0, r.gov, OpAllowModel, AllowModelPayload(common.Hash{0x66}, true)))
	r.must(r.attest(t0+5, task, devAddr, 100, 1))
	self := r.settle(2)
	writeTask(r.st, self, taskRecord{Status: TaskSettled, Requester: provider, ModelSpecHash: spec})
	if err := r.attest(t0+6, self, devAddr, 100, 1); !errors.Is(err, ErrSelfDealt) {
		t.Fatalf("self-dealt task earned: %v", err)
	}
	if err := r.do(t0, r.att, OpAllowModel, AllowModelPayload(spec, false)); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("attester governed models: %v", err)
	}
}

func TestProviderDoesNotDependOnRevealOrder(t *testing.T) {
	pick := func(order []common.Address) common.Address {
		r := newRig(t, netDev)
		task := r.settle(1)
		out := common.Hash{0xCA, 1}
		for i, op := range order {
			r.st.SetState(slotHashIdx(nsRevealList, task, uint32(i)), common.BytesToHash(op.Bytes()))
			r.st.SetState(slotHashAddr(nsReveal, task, op), out)
		}
		r.st.SetState(slotHash(nsRevealCount, task), h32(uint256.NewInt(uint64(len(order)))))
		w, ok := r.em.winner(task)
		if !ok {
			t.Fatal("no winner")
		}
		return w
	}
	a, b, c := common.Address{0xA1}, common.Address{0xB2}, common.Address{0xC3}
	w := pick([]common.Address{a, b, c})
	for _, o := range [][]common.Address{{c, b, a}, {b, a, c}, {c, a, b}} {
		if pick(o) != w {
			t.Fatal("provider follows reveal order")
		}
	}
}

func TestHistoricParamsMessagesAreServed(t *testing.T) {
	r := newRig(t, netDev)
	p := poai.Default(t0)
	p.Epoch = 2
	r.must(r.do(t0+1, r.gov, OpUpdateParams, p.Marshal()))
	p.Epoch = 3
	r.must(r.do(t0+2, r.gov, OpUpdateParams, p.Marshal()))
	for ep := uint64(1); ep <= 3; ep++ {
		m, err := r.em.ParamsMessageAt(ep)
		if err != nil {
			t.Fatal(err)
		}
		if q, err := poai.UnmarshalParams(m.Payload); err != nil || q.Epoch != ep {
			t.Fatalf("epoch %d served %+v %v", ep, q, err)
		}
	}
	if _, err := r.em.ParamsMessageAt(4); err == nil {
		t.Fatal("future epoch served")
	}
}

// seededVM is a VM whose ledger has a governor, three attesters and n
// submitters, all pre-seeded outside consensus.
func seededVM(t *testing.T, subs []actor) (*VM, actor, []actor) {
	vm := oneVM(t)
	now := uint64(time.Now().Unix())
	gov := newActor(t, 1)
	att := []actor{newActor(t, 2), newActor(t, 4), newActor(t, 6), newActor(t, 7)}
	require.NoError(t, vm.Seed(func(st QuorumState, _ QuorumLedger) error {
		em := NewEmission(st, vm.networkID, vm.chainID)
		if err := em.Init(gov.id, poai.Default(now-100), [][]byte{att[0].pub, att[1].pub, att[2].pub, att[3].pub}, 3); err != nil {
			return err
		}
		do := func(a actor, kind uint8, p []byte) {
			op, _ := SignOp(a.sk, a.pub, vm.networkID, vm.chainID, kind, em.Nonce(a.id), math.MaxUint64, p)
			require.NoError(t, em.Apply(now, op))
		}
		for i, s := range subs {
			do(gov, OpSetRole, append(append([]byte{RoleSubmitter}, s.id[:]...), 1))
			do(gov, OpAllowChain, AllowChainPayload(uint64(1000+i), true))
		}
		return nil
	}))
	return vm, gov, att
}

func TestQueueRefusesUnauthorisedFutureAndFarDatedOps(t *testing.T) {
	vm, gov, _ := seededVM(t, nil)
	now := uint64(time.Now().Unix())
	stranger := newActor(t, 0x50)
	mk := func(a actor, chain ids.ID, nonce, exp uint64, kind uint8, p []byte) []byte {
		op, err := SignOp(a.sk, a.pub, vm.networkID, chain, kind, nonce, exp, p)
		require.NoError(t, err)
		return op
	}
	near := now + 600
	pl := AllowChainPayload(1, true)
	require.ErrorIs(t, vm.EnqueueEmissionOp(mk(stranger, vm.chainID, 0, near, OpAttest, make([]byte, 41))), ErrEmissionAuth) // no role
	require.ErrorIs(t, vm.EnqueueEmissionOp(mk(stranger, vm.chainID, 0, near, OpAllowChain, pl)), ErrEmissionAuth)
	require.ErrorIs(t, vm.EnqueueEmissionOp(mk(gov, vm.chainID, 5, near, OpAllowChain, pl)), ErrEmissionNonce) // future nonce
	require.ErrorIs(t, vm.EnqueueEmissionOp(mk(gov, vm.chainID, 0, math.MaxUint64, OpAllowChain, pl)), ErrEmissionExpired)
	require.ErrorIs(t, vm.EnqueueEmissionOp(mk(gov, ids.ID{1}, 0, near, OpAllowChain, pl)), ErrEmissionAuth) // another A-chain
	require.ErrorIs(t, vm.EnqueueEmissionOp(mk(gov, vm.chainID, 0, 1, OpAllowChain, pl)), ErrEmissionExpired)
	require.Empty(t, vm.pendingEmission)
	// A flood of fresh keys cannot keep the governor out.
	for i := 0; i < 2*MaxPendingEmission; i++ {
		k := newActor(t, byte(0x80+i%100))
		_ = vm.EnqueueEmissionOp(mk(k, vm.chainID, 0, near, OpAllowChain, pl))
	}
	require.Empty(t, vm.pendingEmission)
	require.NoError(t, vm.EnqueueEmissionOp(mk(gov, vm.chainID, 0, near, OpAllowChain, pl)))
	// One pending op per key.
	require.ErrorIs(t, vm.EnqueueEmissionOp(mk(gov, vm.chainID, 0, near, OpAllowChain, AllowChainPayload(2, true))), ErrEmissionQueueFull)
}

func TestPickBoundsABlockAndLeavesTheRestQueued(t *testing.T) {
	const n = MaxEmissionOpsPerBlock + 6
	subs := make([]actor, n)
	for i := range subs {
		subs[i] = newActor(t, byte(0x20+i))
	}
	vm, _, _ := seededVM(t, subs)
	now := uint64(time.Now().Unix())
	for i, s := range subs {
		a := anchorFor(uint64(1000+i), nil)
		op, err := SignOp(s.sk, s.pub, vm.networkID, vm.chainID, OpSubmitAnchor, 0, now+600, AnchorPayload(&a))
		require.NoError(t, err)
		require.NoError(t, vm.EnqueueEmissionOp(op))
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	st := newOverlay(vm.qstate)
	_, ops, _ := vm.pick(st, newStateLedger(st), 1, now)
	require.NotEmpty(t, ops)
	require.Less(t, len(ops), n, "the block is bounded; the rest wait")
	require.LessOrEqual(t, len(ops), MaxEmissionOpsPerBlock)
	require.Len(t, vm.pendingEmission, n, "carried ops stay until their block is accepted; the rest wait")
	size := 0
	for _, o := range ops {
		size += len(o)
	}
	require.LessOrEqual(t, size, MaxEmissionBytesPerBlock)
}
