// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package aivm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/holiman/uint256"
	"github.com/luxfi/crypto/pq/mldsa/mldsa65"
	"github.com/luxfi/database/memdb"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/precompile/poai"
	"github.com/luxfi/runtime"
	vmcore "github.com/luxfi/vm"
	"github.com/luxfi/warp"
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
	// A key has one live vote per task: the same tuple again is refused, it may
	// move its vote once, and then it is spent.
	if err := r.attestBy(r.att, t0+6, task, devAddr, 100); !errors.Is(err, ErrDuplicateVote) {
		t.Fatalf("same vote twice: %v", err)
	}
	r.must(r.attestBy(r.att, t0+6, task, devAddr, 90)) // moved to tuple 90
	if err := r.attestBy(r.att, t0+6, task, devAddr, 80); !errors.Is(err, ErrDuplicateVote) {
		t.Fatalf("second move: %v", err)
	}
	r.must(r.attestBy(r.a2, t0+7, task, devAddr, 90))  // two on 90
	r.must(r.attestBy(r.a3, t0+8, task, devAddr, 100)) // one on 100
	r.must(r.attestBy(r.a4, t0+9, task, devAddr, 100)) // two on 100: a 2-2 split, nothing reaches 3
	if err := r.issue(r.epochEnd(0, 0), task); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("below threshold registered: %v", err)
	}
	r.must(r.attestBy(r.a3, t0+10, task, devAddr, 90)) // an honest voter moves to the majority: three on 90
	r.must(r.issue(r.epochEnd(0, 0), task))
	if rec := r.record(task).Record; rec.Requests != 1 || rec.Quality != 90 {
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
	if ok != 2 { // its vote, and one move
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
		"three keys":      {[][]byte{a, b, c}, 3},
		"threshold 1":     {[][]byte{a, b, c, d}, 1},
		"two thirds":      {[][]byte{a, b, c, d}, 2},
		"unanimity":       {[][]byte{a, b, c, d}, 4},
		"governor in set": {[][]byte{a, b, c, pk(5)}, 3},
		"duplicate":       {[][]byte{a, a, b, c}, 3},
		"short key":       {[][]byte{a, b, c, d[:10]}, 3},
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
	// Three of four admit a fifth: the quorum becomes 4 of 5 and the generation 2.
	for _, a := range []actor{r.att, r.a2, r.a3} {
		r.must(r.do(t0, a, OpSetRole, AttesterAddPayload(k.pub)))
	}
	if g := r.em.AttesterGeneration(); g != 2 || r.em.meta64(mThreshold) != 4 || !r.em.role(RoleAttester, k.id) {
		t.Fatalf("after admission: gen %d thr %d", g, r.em.meta64(mThreshold))
	}
	// Removal now needs 4 of 5, and returns the set to 4 of 4's quorum, 3.
	for _, a := range []actor{r.att, r.a2, r.a3, r.a4} {
		r.must(r.do(t0, a, OpSetRole, AttesterRemovePayload(k.pub)))
	}
	if r.em.role(RoleAttester, k.id) || r.em.AttesterGeneration() != 3 || r.em.meta64(mThreshold) != 3 {
		t.Fatal("removal of the admitted key")
	}
	// A set of four never shrinks.
	for _, a := range []actor{r.att, r.a2, r.a3} {
		err := r.do(t0, a, OpSetRole, AttesterRemovePayload(r.a4.pub))
		if a.id == r.a3.id && !errors.Is(err, ErrBadRole) {
			t.Fatalf("set shrunk below four: %v", err)
		}
	}
	// The governor still manages submitters.
	sg := append(append([]byte{RoleSubmitter}, k.id[:]...), 1)
	r.must(r.do(t0, r.gov, OpSetRole, sg))
}

// A set change voids every open tally: votes of a key that is gone, or cast
// under the set that changed, never count toward the next one, and the on/off
// direction is part of what is voted.
func TestSetChangeVoidsOpenVotes(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	z, k := newActor(t, 0x5A), newActor(t, 0x5B)
	// A task is half-voted by a4 under generation 1.
	task := r.settle(1)
	r.must(r.attestBy(r.a4, t0+5, task, devAddr, 100))
	// A pending admission of k gets a4's vote too.
	r.must(r.do(t0, r.a4, OpSetRole, AttesterAddPayload(k.pub)))
	// Z is admitted (3 of 4), then removed (4 of 5): the key can be voted out
	// by the very members who voted it in, because direction is in the subject.
	for _, a := range []actor{r.att, r.a2, r.a3} {
		r.must(r.do(t0, a, OpSetRole, AttesterAddPayload(z.pub)))
	}
	for _, a := range []actor{r.att, r.a2, r.a3, r.a4} {
		r.must(r.do(t0, a, OpSetRole, AttesterRemovePayload(z.pub)))
	}
	if r.em.role(RoleAttester, z.id) {
		t.Fatal("an admitted key cannot be removed")
	}
	// A removed key is not barred from readmission by its removers' old votes.
	for _, a := range []actor{r.att, r.a2, r.a3} {
		r.must(r.do(t0, a, OpSetRole, AttesterAddPayload(z.pub)))
	}
	if !r.em.role(RoleAttester, z.id) {
		t.Fatal("a removed key can never be readmitted")
	}
	// a4's pre-change vote for k and for the task do not count now: k needs a
	// fresh quorum under the current set (4 of 5), not two more.
	r.must(r.do(t0, r.att, OpSetRole, AttesterAddPayload(k.pub)))
	r.must(r.do(t0, r.a2, OpSetRole, AttesterAddPayload(k.pub)))
	if r.em.role(RoleAttester, k.id) {
		t.Fatal("a stale vote completed an admission")
	}
	r.must(r.attest(t0+6, task, devAddr, 100, 1)) // att, a2, a3 vote anew under the new set
	if err := r.issue(r.epochEnd(0, 0), task); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("3 votes registered under a 4-of-5 quorum: %v", err)
	}
}

// A removed attester's stale vote must never complete a tuple.
func TestRemovedAttestersVoteDoesNotCount(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	z := newActor(t, 0x5A)
	for _, a := range []actor{r.att, r.a2, r.a3} {
		r.must(r.do(t0, a, OpSetRole, AttesterAddPayload(z.pub)))
	}
	task := r.settle(1)
	r.must(r.attestBy(r.a4, t0+5, task, devAddr, 100))
	for _, a := range []actor{r.att, r.a2, r.a3, r.a4} {
		r.must(r.do(t0+5, a, OpSetRole, AttesterRemovePayload(z.pub)))
	}
	r.must(r.attestBy(r.att, t0+6, task, devAddr, 100))
	r.must(r.attestBy(r.a2, t0+6, task, devAddr, 100))
	if err := r.issue(r.epochEnd(0, 0), task); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("stale vote completed a quorum: %v", err)
	}
}

// The handoff the A-chain serves is exactly what a destination's applyAttesters
// parses and validates: the next generation's keys, that generation's quorum,
// the destination's chain id, and the generation expected next.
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
	for _, a := range []actor{r.att, r.a2, r.a3} {
		r.must(r.do(t0, a, OpSetRole, AttesterAddPayload(k.pub)))
	}
	for _, a := range []actor{r.att, r.a2, r.a3, r.a4} {
		r.must(r.do(t0, a, OpSetRole, AttesterRemovePayload(k.pub)))
	}
	check := func(gen uint64, n int, thr uint32) poai.AttesterHandoff {
		m, err := r.em.AttesterHandoffMessage(devAddr, gen)
		if err != nil {
			t.Fatal(err)
		}
		h, err := poai.UnmarshalHandoff(m.Payload)
		if err != nil || h.Validate() != nil {
			t.Fatalf("destination refuses it: %v %v", err, h.Validate())
		}
		if h.ChainID != devAddr || h.Generation != gen || h.Threshold != thr || len(h.Attesters) != n {
			t.Fatalf("%+v", h)
		}
		if HandoffSigner(gen) != gen-1 {
			t.Fatal("signer generation")
		}
		return h
	}
	h2 := check(2, 5, 4)
	if !bytes.Equal(h2.Attesters[4], k.pub) {
		t.Fatal("admitted key missing")
	}
	check(3, 4, 3)
	r.anchor(96369)
	m2, _ := r.em.AttesterHandoffMessage(96369, 2)
	x, _ := poai.UnmarshalHandoff(m2.Payload)
	if x.ChainID != 96369 || x.Digest() == h2.Digest() {
		t.Fatal("handoffs of two destinations coincide")
	}
}

// signEnvelope has the keys of set at idx sign msg and returns the encoded
// envelope, in the cert-set lane layout a destination verifies:
// [2]index | ML-DSA-65 signature per signer, indices strictly increasing.
func signEnvelope(t *testing.T, msg *warp.Message, sks []*mldsa65.PrivateKey, idx []int) []byte {
	t.Helper()
	d := msg.ID()
	var set []byte
	for k, i := range idx {
		sig, err := mldsa65.Sign(sks[k], warp.MLDSASigningBytes(d), nil, false)
		require.NoError(t, err)
		set = append(set, byte(i>>8), byte(i))
		set = append(set, sig...)
	}
	e, err := warp.NewEnvelope(msg, warp.BitSetSignature{}, nil, set)
	require.NoError(t, err)
	b, err := e.Bytes()
	require.NoError(t, err)
	return b
}

// openAsDestination is what a destination pinned at generation pin with the
// given keys does to an envelope: parse, require the source chain, network and
// generation, and count distinct pinned signers over the message id.
func openAsDestination(t *testing.T, env []byte, net uint32, aChain ids.ID, pin uint64, keys [][]byte, thr int) ([]byte, error) {
	e, err := warp.ParseEnvelope(env)
	if err != nil {
		return nil, err
	}
	m := &e.Message
	if m.NetworkID != net || m.SourceChainID != aChain || m.SourceGeneration != pin {
		return nil, errors.New("wrong network, chain or generation")
	}
	set, next, n := e.MLDSACertSet, 0, 0
	const entry = 2 + mldsa65.SignatureSize
	d := m.ID()
	for off := 0; off+entry <= len(set); off += entry {
		i := int(set[off])<<8 | int(set[off+1])
		if i < next || i >= len(keys) {
			return nil, errors.New("bad signer index")
		}
		next = i + 1
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(keys[i]); err != nil || !mldsa65.Verify(&pk, warp.MLDSASigningBytes(d), nil, set[off+2:off+entry]) {
			return nil, errors.New("bad signature")
		}
		n++
	}
	if n < thr {
		return nil, errors.New("below the pinned threshold")
	}
	return m.Payload, nil
}

// The served handoff, signed by the generation it replaces, opens under that
// generation's pin and not under any other; a record does the same under the
// current generation.
func TestServedMessagesCarryTheSigningGeneration(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	k := newActor(t, 0x71)
	for _, a := range []actor{r.att, r.a2, r.a3} {
		r.must(r.do(t0, a, OpSetRole, AttesterAddPayload(k.pub)))
	}
	m, err := r.em.AttesterHandoffMessage(devAddr, 2)
	require.NoError(t, err)
	require.Equal(t, uint64(1), m.SourceGeneration)
	// Generation 1 is {att, a2, a3, a4}, quorum 3.
	g1 := [][]byte{r.att.pub, r.a2.pub, r.a3.pub, r.a4.pub}
	env := signEnvelope(t, m, []*mldsa65.PrivateKey{r.att.sk, r.a2.sk, r.a3.sk}, []int{0, 1, 2})
	payload, err := openAsDestination(t, env, netDev, r.em.chainID, 1, g1, 3)
	require.NoError(t, err)
	h, err := poai.UnmarshalHandoff(payload)
	require.NoError(t, err)
	require.NoError(t, h.Validate())
	require.Equal(t, uint64(2), h.Generation)
	// Not under a destination already at generation 2, nor with a quorum short.
	_, err = openAsDestination(t, env, netDev, r.em.chainID, 2, g1, 3)
	require.Error(t, err)
	short := signEnvelope(t, m, []*mldsa65.PrivateKey{r.att.sk, r.a2.sk}, []int{0, 1})
	_, err = openAsDestination(t, short, netDev, r.em.chainID, 1, g1, 3)
	require.Error(t, err)
	// Everything else the ledger serves is stamped with the current generation (2).
	pm, err := r.em.ParamsMessage()
	require.NoError(t, err)
	require.Equal(t, uint64(2), pm.SourceGeneration)
}

// The largest signed envelopes, really encoded, fit a destination's 128 KiB
// transaction cap: a handoff of a full 31-key set with its 21-signature quorum.
func TestWorstCaseEnvelopesFitTheCap(t *testing.T) {
	const cap = 128 << 10
	keys := make([][]byte, MaxAttesterSet)
	sks := make([]*mldsa65.PrivateKey, QuorumOf(MaxAttesterSet))
	for i := range keys {
		pk, sk, err := mldsa65.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, 32))
		require.NoError(t, err)
		keys[i], _ = pk.MarshalBinary()
		if i < len(sks) {
			sks[i] = sk
		}
	}
	idx := make([]int, len(sks))
	for i := range idx {
		idx[i] = i
	}
	h := poai.AttesterHandoff{ChainID: ^uint64(0), Generation: ^uint64(0), Threshold: uint32(len(sks)), KeyEra: ^uint64(0), Attesters: keys}
	require.NoError(t, h.Validate())
	hm, err := warp.NewMessage(^uint32(0), ids.ID{0xFF}, h.Marshal())
	require.NoError(t, err)
	hm.SourceGeneration, hm.SourceKeyEraID = ^uint64(0), ^uint64(0)
	env := signEnvelope(t, hm, sks, idx)
	t.Logf("31-key handoff envelope: %d bytes of %d (slack %d)", len(env), cap, cap-len(env))
	require.LessOrEqual(t, len(env), cap)
	require.Len(t, (&poai.Record{}).Marshal(), 274, "Record v2")
	rm, err := warp.NewMessage(^uint32(0), ids.ID{0xFF}, (&poai.Record{}).Marshal())
	require.NoError(t, err)
	rm.SourceGeneration = ^uint64(0)
	renv := signEnvelope(t, rm, sks, idx)
	t.Logf("mint envelope under a 31-key set: %d bytes", len(renv))
	require.LessOrEqual(t, len(renv), cap)
}

func TestHandoffIsServedFromCacheOutsideTheLock(t *testing.T) {
	vm, gov, atts := seededVM(t, nil)
	_ = gov
	_ = atts
	s := &emissionService{vm: vm}
	s.handoffs.Store([2]uint64{36964, 2}, map[string]any{"generation": uint64(2), "signerGeneration": uint64(1), "message": "0x00"})
	vm.mu.Lock() // a held lock must not block a cached read
	defer vm.mu.Unlock()
	done := make(chan struct{})
	go func() {
		rr := httptest.NewRecorder()
		s.getHandoff(rr, httptest.NewRequest(http.MethodGet, "/poai/getHandoff?chain=36964&generation=2", nil))
		if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"signerGeneration":1`) {
			t.Errorf("%d %s", rr.Code, rr.Body.String())
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cached handoff blocked on the VM lock")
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

// The Hanzo replay is pinned to the start_proposed ledger of emission-replay
// (cc283e8), read from a vendored copy whose hash is checked here.
func TestHanzoReplayPinMatchesTheVendoredLedger(t *testing.T) {
	raw, err := os.ReadFile("testdata/emission-replay-summary.json")
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	require.Equal(t, "0fdbb9bb47702d93ae70cc57155fe26a96aeca4dd4a891f428476b5697b41a35", hex.EncodeToString(sum[:]))
	var s struct {
		Scenarios map[string]struct {
			User, Provider, Emitted string
			Epochs                  uint32
		} `json:"-"`
	}
	_ = s
	var doc struct {
		Scenarios map[string]map[string]any `json:"scenarios"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	sc := doc.Scenarios["start_proposed"]
	user := uint256.MustFromDecimal(sc["user_wei"].(string))
	prov := uint256.MustFromDecimal(sc["provider_hanzo_wei"].(string))
	total := new(uint256.Int).Add(user, prov)
	pin := canonicalPins[36963]
	require.Equal(t, uint32(sc["epochs"].(float64)), pin.Epochs)
	require.True(t, total.Eq(&pin.Cumulative), "user %s + provider %s = %s, pinned %s", user.Dec(), prov.Dec(), total.Dec(), pin.Cumulative.Dec())
	require.True(t, total.Eq(uint256.MustFromDecimal(sc["emitted_wei"].(string))))
	require.Equal(t, "81314000000000000000000", pin.Cumulative.Dec())
}

func TestReplayPinIsFixedAtAdmissionAndBindsReplayAndAnchor(t *testing.T) {
	p := wide()
	r := newRigP(t, netDev, p)
	hanzo := canonicalPins[36963]
	// Hanzo is admitted with exactly its pin: any other figure is refused.
	for _, bad := range []ReplayPin{{Epochs: 84, Cumulative: hanzo.Cumulative}, {Epochs: 85}, {Epochs: 85, Cumulative: *uint256.NewInt(1)}, {}} {
		if err := r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(36963, true, bad)); !errors.Is(err, ErrReplayPin) {
			t.Fatalf("hanzo admitted with %+v: %v", bad, err)
		}
	}
	r.must(r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(36963, true, hanzo)))
	// A pin once recorded never changes, even through withdrawal and re-admission.
	r.allowReplay(devAddr, p, 2)
	other := ReplayPin{Epochs: 2, Cumulative: *new(uint256.Int).Add(uniformSum(p, 2), uint256.NewInt(1))}
	if err := r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(devAddr, true, other)); !errors.Is(err, ErrReplayPin) {
		t.Fatalf("pin changed: %v", err)
	}
	r.must(r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(devAddr, false, ReplayPin{})))
	if err := r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(devAddr, true, other)); !errors.Is(err, ErrReplayPin) {
		t.Fatalf("pin changed after withdrawal: %v", err)
	}
	r.allowReplay(devAddr, p, 2)
	// The replay cannot pass the pin, and the last epoch must land on it.
	r2 := newRigP(t, netDev, p)
	r2.must(r2.do(t0, r2.gov, OpAllowChain, AllowChainPinPayload(79, true, ReplayPin{Epochs: 2, Cumulative: *uint256.NewInt(2_000_000_000_000_000_000)})))
	r2.must(r2.replay(r2.epochEnd(0, 0), ReplayPayload(79, 0, 1, 100)))
	if err := r2.replay(r2.epochEnd(0, 1), ReplayPayload(79, 1, 2, 200)); !errors.Is(err, ErrReplayPin) {
		t.Fatalf("last epoch off the pin: %v", err)
	}
	r.must(r.replay(r.epochEnd(0, 0), ReplayPayload(devAddr, 0, uint32(big), big*100)))
	r.must(r.replay(r.epochEnd(0, 1), ReplayPayload(devAddr, 1, uint32(big), big*100)))
	if err := r.replay(r.epochEnd(0, 2), ReplayPayload(devAddr, 2, uint32(big), big*100)); !errors.Is(err, ErrReplayPin) {
		t.Fatalf("epoch beyond the pin: %v", err)
	}
	// The anchor must carry the pin.
	_, sum := r.em.Replay(devAddr)
	bad := anchorFor(devAddr, &sum, 1)
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&bad)); err == nil {
		t.Fatal("anchor off the pin accepted")
	}
	good := anchorFor(devAddr, &sum, 2)
	r.must(r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&good)))
	// A chain admitted with no replay cannot replay at all.
	r.anchor(77)
	if err := r.replay(r.epochEnd(0, 0), ReplayPayload(77, 0, 1, 100)); !errors.Is(err, ErrReplayClosed) {
		t.Fatalf("replay for an anchored chain: %v", err)
	}
	r.allow(78)
	if err := r.replay(r.epochEnd(0, 0), ReplayPayload(78, 0, 1, 100)); !errors.Is(err, ErrReplayPin) {
		t.Fatalf("replay for an unpinned chain: %v", err)
	}
}

func TestLateVoteConsumesItsNonce(t *testing.T) {
	r := newRig(t, netDev) // three of four
	r.anchor(devAddr)
	t1, t2 := r.settle(1), r.settle(2)
	r.must(r.attest(t0+5, t1, devAddr, 100, 1)) // att, a2, a3: quorum reached
	r.st.SetState(slotHash(nsTaskTime, t2), h32(uint256.NewInt(t0+5)))
	n := r.em.Nonce(r.a4.id)
	r.must(r.attestBy(r.a4, t0+6, t1, devAddr, 100)) // late vote: lands, nonce used
	if r.em.Nonce(r.a4.id) != n+1 {
		t.Fatal("late vote left its nonce unused")
	}
	if err := r.attestBy(r.a4, t0+6, t1, devAddr, 100); !errors.Is(err, ErrClaimSpent) {
		t.Fatalf("second late vote: %v", err)
	}
	r.must(r.attestBy(r.a4, t0+6, t2, devAddr, 100)) // the next op applies
}

// The attestation sent to a destination is the 124-byte record: it carries the
// anchor's claims root and cumulative as pinned at admission, and round-trips
// through the wire.
func TestAnchorAttestationIs124BytesWithTheClaimsRootAndCumulative(t *testing.T) {
	p := wide()
	r := newRigP(t, netDev, p)
	root := [32]byte{0x35, 0xd5, 0xc5, 0xf3}
	pin := ReplayPin{Epochs: 2, Cumulative: *uniformSum(p, 2), ClaimsRoot: root}
	r.must(r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(devAddr, true, pin)))
	replayAll(r, devAddr, p, 2)
	_, sum := r.em.Replay(devAddr)
	a := anchorFor(devAddr, &sum, 2)
	a.ClaimsRoot = [32]byte{9}
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&a)); !errors.Is(err, ErrReplayPin) {
		t.Fatalf("anchor with another claims root: %v", err)
	}
	a.ClaimsRoot = root
	r.must(r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&a)))

	m, err := r.em.AnchorMessage(devAddr)
	require.NoError(t, err)
	require.Len(t, m.Payload, poai.AnchorAttestationSize)
	require.Equal(t, 124, poai.AnchorAttestationSize)
	at, err := poai.UnmarshalAnchorAttestation(m.Payload)
	require.NoError(t, err)
	require.Equal(t, root, at.ClaimsRoot)
	require.True(t, at.Cumulative.Eq(&sum))
	require.Equal(t, uint32(2), at.ReplayEpochs)
	require.Equal(t, a.Digest(), at.AnchorDigest)
	require.Equal(t, m.Payload, at.Marshal())
	// The same figures come back through the Emission read.
	got, err := r.em.Attestation(devAddr)
	require.NoError(t, err)
	require.Equal(t, at, got)
}

// A chain with no ledger is seeded from its config: public keys only, quorum
// derived from the set; an existing ledger is never changed by a later config.
func TestChainConfigSeedsTheLedgerOnce(t *testing.T) {
	gov := newActor(t, 1)
	atts := []actor{newActor(t, 2), newActor(t, 4), newActor(t, 6), newActor(t, 7)}
	cfg := DefaultConfig()
	cfg.PoAIGovernor = hex.EncodeToString(gov.pub)
	for _, a := range atts {
		cfg.PoAIAttesters = append(cfg.PoAIAttesters, hex.EncodeToString(a.pub))
	}
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	db := memdb.New()
	chain := ids.GenerateTestID()
	boot := func(c []byte) *VM {
		vm := &VM{}
		require.NoError(t, vm.Initialize(context.Background(), vmcore.Init{
			Runtime:  &runtime.Runtime{ChainID: chain, NetworkID: 96369, Log: log.NewNoOpLogger()},
			DB:       db,
			ToEngine: make(chan vmcore.Message, 8),
			Log:      log.NewNoOpLogger(),
			Genesis:  []byte(`{"timestamp":0,"version":1,"message":""}`),
			Config:   c,
		}))
		return vm
	}
	vm := boot(raw)
	em := vm.Emission()
	p, err := em.Params()
	require.NoError(t, err)
	require.Equal(t, uint64(1), p.Epoch)
	require.Equal(t, uint64(1), em.AttesterGeneration())
	require.Equal(t, uint64(3), em.meta64(mThreshold))
	require.True(t, em.role(RoleAttester, atts[0].id))
	require.False(t, em.role(RoleAttester, gov.id))
	require.NoError(t, vm.Shutdown(context.Background()))
	// A restart under a different config leaves the ledger as it was.
	other := newActor(t, 9)
	cfg.PoAIGovernor = hex.EncodeToString(other.pub)
	raw2, _ := json.Marshal(cfg)
	vm2 := boot(raw2)
	require.Equal(t, uint64(1), vm2.Emission().AttesterGeneration())
	require.NoError(t, vm2.Shutdown(context.Background()))
	// A set below four keys fails Initialize.
	cfg.PoAIAttesters = cfg.PoAIAttesters[:3]
	raw3, _ := json.Marshal(cfg)
	bad := &VM{}
	require.Error(t, bad.Initialize(context.Background(), vmcore.Init{
		Runtime: &runtime.Runtime{ChainID: ids.GenerateTestID(), NetworkID: 96369, Log: log.NewNoOpLogger()},
		DB:      memdb.New(), ToEngine: make(chan vmcore.Message, 8), Log: log.NewNoOpLogger(),
		Genesis: []byte(`{"timestamp":0,"version":1,"message":""}`), Config: raw3,
	}))
}

// The attestation for the published genesis claim root satisfies the
// destination's wire and room rules (precompile v0.19.29 applyAnchor): exact
// 124 bytes, ReplayEpochs within the era, Cumulative within ReplayRoom.
func TestAttestationForTheGenesisClaimRootFitsTheDestinationRules(t *testing.T) {
	root := [32]byte{0x38, 0x8a, 0x77, 0xf7, 0x1d, 0x91, 0x41, 0x21, 0xd2, 0x17, 0x9a, 0xa9, 0x89, 0x0f, 0x74, 0x1d,
		0x9f, 0x13, 0x7a, 0x48, 0x52, 0xac, 0x08, 0xf4, 0x13, 0x01, 0xde, 0xd6, 0xc1, 0x4c, 0x89, 0xf4}
	cum, _ := uint256.FromDecimal("81314000000000000000000")
	p := poai.Default(1789776000)
	at := poai.AnchorAttestation{ChainID: 36963, Generation: 1, SeqFloor: 1, Era: 0, ReplayEpochs: 85, ClaimsRoot: root, Cumulative: *cum}
	b := at.Marshal()
	require.Len(t, b, 124)
	got, err := poai.UnmarshalAnchorAttestation(b)
	require.NoError(t, err)
	require.Equal(t, at, got)
	require.LessOrEqual(t, got.ReplayEpochs, p.EraEpochs)
	room := poai.ReplayRoom(got.Era, p.EraEpochs, got.ReplayEpochs)
	require.False(t, got.Cumulative.Gt(&room), "cumulative exceeds the destination's replay room")
}

// An epoch with no work is a fact: it is replayed in order, consumes the epoch
// and mints nothing; a zero that carries an amount is refused.
func TestEmptyEpochsReplayAndMintNothing(t *testing.T) {
	p := wide()
	r := newRigP(t, netDev, p)
	budget := poai.EpochBudget(0, p.EraEpochs)
	one := poai.Payout(&budget, &p.Ceiling, 7, 700, 700)
	r.must(r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(devAddr, true, ReplayPin{Epochs: 4, Cumulative: *new(uint256.Int).Mul(&one, uint256.NewInt(2))})))

	// A zero-request op carrying work, and work with no requests, are refused.
	require.ErrorIs(t, r.replay(r.epochEnd(0, 0), ReplayPayload(devAddr, 0, 0, 5)), ErrNoPayout)
	require.ErrorIs(t, r.replay(r.epochEnd(0, 0), ReplayPayload(devAddr, 0, 3, 0)), ErrNoPayout)
	// Out of order stays refused, and the epoch must have ended.
	require.ErrorIs(t, r.replay(r.epochEnd(0, 1), ReplayPayload(devAddr, 1, 0, 0)), ErrReplayOrder)

	r.must(r.replay(r.epochEnd(0, 0), ReplayPayload(devAddr, 0, 0, 0))) // empty
	next, sum := r.em.Replay(devAddr)
	require.Equal(t, uint32(1), next)
	require.True(t, sum.IsZero(), "an empty epoch mints nothing")
	require.ErrorIs(t, r.replay(r.epochEnd(0, 0), ReplayPayload(devAddr, 0, 0, 0)), ErrReplayOrder, "an epoch is consumed once")

	r.must(r.replay(r.epochEnd(0, 1), ReplayPayload(devAddr, 1, 7, 700)))
	r.must(r.replay(r.epochEnd(0, 2), ReplayPayload(devAddr, 2, 0, 0)))
	// The last epoch must land exactly on the pin.
	r2 := newRigP(t, netDev, p)
	r2.must(r2.do(t0, r2.gov, OpAllowChain, AllowChainPinPayload(devAddr, true, ReplayPin{Epochs: 1, Cumulative: one})))
	require.ErrorIs(t, r2.replay(r2.epochEnd(0, 0), ReplayPayload(devAddr, 0, 0, 0)), ErrReplayPin)
	r.must(r.replay(r.epochEnd(0, 3), ReplayPayload(devAddr, 3, 7, 700)))
	next, sum = r.em.Replay(devAddr)
	require.Equal(t, uint32(4), next)
	require.True(t, sum.Eq(new(uint256.Int).Mul(&one, uint256.NewInt(2))))
}

// The recorded Hanzo ledger replays through the real path: 85 epochs, six of
// them empty, and the paid total is exactly the pin. The ledger's epoch figures
// are fractional AI; a replay pays whole requests at the 1 AI ceiling, so each
// epoch carries floor(wei/1e18) requests and the 1,000-fold remainders are
// handed to the epochs with the largest fractions until the total is exact.
func TestHanzoLedgerReplaysThroughTheRealPath(t *testing.T) {
	raw, err := os.ReadFile("testdata/emission-replay-periods.csv")
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	require.Equal(t, "d0011c4bd6639495dac22e1aec6d9e2f5684ab1fd738ad504a75351c0c5ad756", hex.EncodeToString(sum[:]))
	recs, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	require.NoError(t, err)
	rows := recs[1:]
	require.Len(t, rows, 85)

	one := uint256.NewInt(1_000_000_000_000_000_000)
	wei := make([]*uint256.Int, len(rows))
	req := make([]uint32, len(rows))
	total := new(uint256.Int)
	var empty []int
	for i, row := range rows {
		u, p := uint256.MustFromDecimal(row[4]), uint256.MustFromDecimal(row[5])
		wei[i] = new(uint256.Int).Add(u, p)
		total.Add(total, wei[i])
		if wei[i].IsZero() {
			empty = append(empty, i)
		}
		req[i] = uint32(new(uint256.Int).Div(wei[i], one).Uint64())
	}
	pin := canonicalPins[36963]
	require.True(t, total.Eq(&pin.Cumulative))
	require.Equal(t, []int{0, 1, 2, 3, 8, 80}, empty)

	// Hand the remainder, one request each, to the largest fractions of non-empty epochs.
	have := uint64(0)
	for _, q := range req {
		have += uint64(q)
	}
	need := new(uint256.Int).Div(total, one).Uint64() - have
	type frac struct {
		i int
		f uint64
	}
	var fr []frac
	for i := range wei {
		if !wei[i].IsZero() {
			fr = append(fr, frac{i, new(uint256.Int).Mod(wei[i], one).Uint64()})
		}
	}
	sort.SliceStable(fr, func(a, b int) bool { return fr[a].f > fr[b].f })
	for _, f := range fr[:need] {
		req[f.i]++
	}

	p := poai.Default(t0)
	r := newRigP(t, netDev, p)
	r.must(r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(devAddr, true, pin)))
	budget := poai.EpochBudget(0, p.EraEpochs)
	paid := new(uint256.Int)
	maxDiff := new(uint256.Int)
	for i := range rows {
		work := uint64(req[i]) * 100
		r.must(r.replay(r.epochEnd(0, uint32(i)), ReplayPayload(devAddr, uint32(i), req[i], work)))
		pay := new(uint256.Int)
		if req[i] != 0 {
			// The precompile's own Payout for the same claim.
			x := poai.Payout(&budget, &p.Ceiling, req[i], work, work)
			pay.Set(&x)
		}
		paid.Add(paid, pay)
		d := new(uint256.Int)
		if pay.Gt(wei[i]) {
			d.Sub(pay, wei[i])
		} else {
			d.Sub(wei[i], pay)
		}
		if d.Gt(maxDiff) {
			maxDiff.Set(d)
		}
	}
	require.True(t, maxDiff.Lt(new(uint256.Int).Mul(one, uint256.NewInt(1))), "per-epoch rounding is under 1 AI, got %s", maxDiff.Dec())
	next, got := r.em.Replay(devAddr)
	require.Equal(t, uint32(85), next)
	require.True(t, got.Eq(paid), "ledger sum %s != precompile Payout sum %s", got.Dec(), paid.Dec())
	require.True(t, got.Eq(&pin.Cumulative), "paid %s, pinned %s", got.Dec(), pin.Cumulative.Dec())
}

// The three Hanzo chains carry one canonical pin, claims root included: the
// governor cannot choose who the replay credits, and a chain outside the table
// still takes its root as an input.
func TestCanonicalPinFixesTheClaimsRoot(t *testing.T) {
	for _, chain := range []uint64{36962, 36963, 36964} {
		r := newRigP(t, netDev, poai.Default(t0))
		pin := canonicalPins[chain]
		require.Equal(t, hanzoPin.ClaimsRoot, pin.ClaimsRoot)
		evil := pin
		evil.ClaimsRoot = [32]byte{0xEE}
		require.ErrorIs(t, r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(chain, true, evil)), ErrReplayPin)
		require.ErrorIs(t, r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(chain, true, ReplayPin{})), ErrReplayPin)
		r.must(r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(chain, true, pin)))
	}
	r := newRigP(t, netDev, poai.Default(t0))
	r.must(r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(devAddr, true, ReplayPin{Epochs: 1, Cumulative: *uint256.NewInt(1e18), ClaimsRoot: [32]byte{7}})))
}

// A vote below the threshold that named the wrong tuple does not lock its voter
// out: the key moves its one live vote to the right tuple.
func TestAWrongReplayVoteCanBeMovedOnce(t *testing.T) {
	p := poai.Default(t0)
	r := newRigP(t, netDev, p)
	r.must(r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(devAddr, true, ReplayPin{Epochs: 1, Cumulative: *uint256.NewInt(1e18)})))
	ts := r.epochEnd(0, 0)
	wrong, right := ReplayPayload(devAddr, 0, 2, 200), ReplayPayload(devAddr, 0, 1, 100)
	r.must(r.do(ts, r.att, OpReplay, wrong))
	r.must(r.do(ts, r.a2, OpReplay, wrong))
	r.must(r.do(ts, r.att, OpReplay, right)) // moved
	require.ErrorIs(t, r.do(ts, r.att, OpReplay, wrong), ErrDuplicateVote, "one move only")
	r.must(r.do(ts, r.a2, OpReplay, right)) // moved
	n, _ := r.em.Replay(devAddr)
	require.Equal(t, uint32(0), n)
	r.must(r.do(ts, r.a3, OpReplay, right)) // third on the right tuple
	n, sum := r.em.Replay(devAddr)
	require.Equal(t, uint32(1), n)
	require.True(t, sum.Eq(uint256.NewInt(1e18)))
	// The wrong tuple's tally was drained when its voters moved: a fourth key alone cannot revive it.
	require.Error(t, r.do(ts, r.a4, OpReplay, wrong))
}

// A task escrows one ceiling per request. Its claim burns exactly its gross
// emission from that escrow, once, before the record exists, and the rest goes
// back to the requester.
func TestTheClaimBurnsItsGrossAndRefundsTheRest(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	p := poai.Default(t0)

	// A task that escrowed less than a ceiling is refused at attest.
	short := r.settle(1)
	r.st.SetState(slotHash(nsTaskEmit, short), h32(new(uint256.Int).SubUint64(&p.Ceiling, 1)))
	require.ErrorIs(t, r.attestBy(r.att, t0+5, short, devAddr, 100), ErrFeeBelowMin)
	none := r.settle(2)
	r.st.SetState(slotHash(nsTaskEmit, none), h32(new(uint256.Int)))
	require.ErrorIs(t, r.attestBy(r.att, t0+5, none, devAddr, 100), ErrFeeBelowMin)

	task := r.settle(3)
	escrowBefore := newStateLedger(r.st).GetBalance(EscrowAccount).Clone()
	r.must(r.attest(t0+5, task, devAddr, 100, 1))
	r.must(r.issue(r.epochEnd(0, 0), task))
	rec := r.record(task).Record

	// Fee covers the gross, and is the burned amount, and the record passes Check.
	require.False(t, rec.Fee.Lt(&rec.Gross))
	require.True(t, rec.Fee.Eq(&rec.Gross), "fee %s gross %s", rec.Fee.Dec(), rec.Gross.Dec())
	require.NoError(t, rec.Check(&p))
	burn := readUint(r.st, slotHash(nsEmitBurn, r.em.ClaimOf(task)))
	require.True(t, burn.Eq(&rec.Fee))
	lg := newStateLedger(r.st)
	require.True(t, lg.GetBalance(BurnAddress).Eq(&rec.Fee), "the burn address holds exactly the fee")

	// The refund is exactly the unburned part, credited to the requester.
	back := new(uint256.Int).Sub(&p.Ceiling, &rec.Fee)
	require.True(t, readCredit(r.st, requester).Eq(back), "refund %s, want %s", readCredit(r.st, requester).Dec(), back.Dec())
	require.True(t, readUint(r.st, slotHash(nsTaskEmit, task)).IsZero(), "the escrow is empty once the claim issues")
	// Conservation: escrow account paid out only the burn.
	paid := new(uint256.Int).Sub(escrowBefore, lg.GetBalance(EscrowAccount))
	require.True(t, paid.Eq(&rec.Fee))

	// There is no second burn and no second refund: the claim is spent, and the
	// refund path finds an empty escrow.
	require.ErrorIs(t, r.issue(r.epochEnd(0, 0), task), ErrClaimSpent)
	require.NoError(t, r.em.refundEscrow(task, requester, new(uint256.Int)))
	require.True(t, readCredit(r.st, requester).Eq(back), "a repeated refund pays nothing")
	require.ErrorIs(t, func() error { // the burn entry is final: a second burn is refused
		if isSet(r.st.GetState(slotHash(nsEmitBurn, r.em.ClaimOf(task)))) {
			return ErrAlreadyBurned
		}
		return nil
	}(), ErrAlreadyBurned)
}

// A claim voided by a superseded anchor burns nothing: the whole escrow returns.
func TestAVoidedClaimRefundsTheWholeEscrow(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	task := r.settle(1)
	r.must(r.attest(t0+5, task, devAddr, 100, 1))
	r.must(r.do(t0+6, r.gov, OpSupersedeAnchor, AnchorPayload(&poai.Anchor{ChainID: devAddr})))
	r.must(r.issue(r.epochEnd(0, 0), task))
	require.True(t, newStateLedger(r.st).GetBalance(BurnAddress).IsZero())
	require.True(t, readCredit(r.st, requester).Eq(uint256.NewInt(1_000_000_000_000_000_000)))
}

// A settled task that never earned a claim returns its escrow after the claim
// window, once, and never when a claim exists; a late attest cannot then mint.
func TestReclaimReturnsTheEscrowOfAnUnattestedTaskOnce(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	p := poai.Default(t0)
	ceiling := uint256.NewInt(1_000_000_000_000_000_000)
	ttl := t0 + 5 + p.ClaimTTL
	end := r.epochEnd(0, 0)
	open := max(ttl, end)

	task := r.settleAt(1, t0+5)
	reclaim := func(ts uint64) error { return r.do(ts, r.sub, OpReclaim, ReclaimPayload(task)) }

	require.ErrorIs(t, reclaim(open-1), ErrReclaimEarly)
	// Votes below the quorum, then the window closes and the escrow is reclaimed.
	r.must(r.attestBy(r.att, t0+6, task, devAddr, 100))
	r.must(reclaim(open))
	require.True(t, readCredit(r.st, requester).Eq(ceiling))
	require.True(t, readUint(r.st, slotHash(nsTaskEmit, task)).IsZero())
	require.ErrorIs(t, reclaim(open+1), ErrNothingToReclaim, "once")

	// A late attest finds no escrow (and the epoch has closed): it cannot register.
	late := r.attestBy(r.a2, open+2, task, devAddr, 100)
	require.Error(t, late)
	require.True(t, errors.Is(late, ErrFeeBelowMin) || errors.Is(late, ErrTaskTooOld), "late attest: %v", late)

	// A task with a registered claim cannot be reclaimed, and unsettled ones neither.
	live := r.settleAt(2, t0+5)
	r.must(r.attest(t0+6, live, devAddr, 100, 1))
	require.ErrorIs(t, r.do(open, r.sub, OpReclaim, ReclaimPayload(live)), ErrClaimSpent)
	require.ErrorIs(t, r.do(open, r.sub, OpReclaim, ReclaimPayload(common.Hash{0xDD})), ErrTaskNotSettled)
	// Only a role holder may ask.
	require.ErrorIs(t, r.do(open, newActor(t, 0x55), OpReclaim, ReclaimPayload(task)), ErrEmissionAuth)
}

// The emission keeps its own burn total, apart from the engine's request fees:
// it equals the sum of the Fee of every issued record.
func TestEmissionBurnCounterEqualsTheIssuedFees(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	sum := new(uint256.Int)
	for n := byte(1); n <= 3; n++ {
		task := r.settle(n)
		r.must(r.attest(t0+5, task, devAddr, 100, 1))
	}
	for n := byte(1); n <= 3; n++ {
		task := common.Hash{0xAA, n}
		r.must(r.issue(r.epochEnd(0, 0), task))
		fee := r.record(task).Record.Fee
		sum.Add(sum, &fee)
	}
	burned, claims := r.em.Burned()
	require.True(t, burned.Eq(sum), "counter %s, fees %s", burned.Dec(), sum.Dec())
	require.Equal(t, uint64(3), claims)
	require.True(t, newStateLedger(r.st).GetBalance(BurnAddress).Eq(sum))
}
