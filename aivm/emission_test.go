// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package aivm

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/holiman/uint256"
	"github.com/luxfi/crypto/pq/mldsa/mldsa65"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/ids"
	"github.com/luxfi/precompile/poai"
)

const (
	t0      = uint64(1789776000) // era 0 start, 2026-09-19 00:00:00 UTC
	netDev  = uint32(36964)      // an A-chain whose network id is a sovereign devnet id
	devAddr = uint64(4242)
	big     = uint64(4_000_000_000) // requests large enough for pro-rata and the budget to bind
)

type actor struct {
	sk  *mldsa65.PrivateKey
	pub []byte
	id  common.Hash
}

func newActor(t testing.TB, seed byte) actor {
	t.Helper()
	pk, sk, err := mldsa65.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pk.MarshalBinary()
	return actor{sk, b, KeyID(b)}
}

type rig struct {
	t   testing.TB
	st  *MemState
	em  *Emission
	gov actor
	att actor
	sub actor
	a2  actor // second attester
	a3  actor // third attester
	a4  actor // fourth attester
}

// wide is the parameter set whose per-request ceiling is the maximum and whose
// eras have 4096 epochs, so an epoch budget is small enough for pro-rata and
// for the budget itself to bind.
func wide() poai.Params {
	p := poai.Default(t0)
	p.Ceiling = *uint256.NewInt(1_000_000_000_000_000_000)
	p.EraEpochs = 4096
	return p
}

func newRig(t testing.TB, net uint32) *rig { return newRigP(t, net, poai.Default(t0)) }

func newRigP(t testing.TB, net uint32, p poai.Params) *rig { return newRigT(t, net, p, 3) }

// newRigT is a rig with four attesters of whom threshold must agree.
func newRigT(t testing.TB, net uint32, p poai.Params, threshold uint32) *rig {
	st := NewMemState()
	r := &rig{t: t, st: st, em: NewEmission(st, net, ids.ID{9}), gov: newActor(t, 1), att: newActor(t, 2), sub: newActor(t, 3), a2: newActor(t, 4), a3: newActor(t, 6), a4: newActor(t, 7)}
	if err := r.em.Init(r.gov.id, p, [][]byte{r.att.pub, r.a2.pub, r.a3.pub, r.a4.pub}, threshold); err != nil {
		t.Fatal(err)
	}
	r.do(t0, r.gov, OpAllowModel, AllowModelPayload(spec, true))
	r.do(t0, r.gov, OpSetRole, append(append([]byte{RoleSubmitter}, r.sub.id[:]...), 1))
	return r
}

func (r *rig) sign(a actor, kind uint8, payload []byte) []byte {
	op, err := SignOp(a.sk, a.pub, r.em.netID, r.em.chainID, kind, r.em.Nonce(a.id), math.MaxUint64, payload)
	if err != nil {
		r.t.Fatal(err)
	}
	return op
}

func (r *rig) do(ts uint64, a actor, kind uint8, payload []byte) error {
	return r.em.Apply(ts, r.sign(a, kind, payload))
}

func (r *rig) must(err error) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) allow(chain uint64) {
	r.must(r.do(t0, r.gov, OpAllowChain, AllowChainPayload(chain, true)))
}

func anchorFor(chain uint64, cum *uint256.Int, replayEpochs ...uint32) poai.Anchor {
	a := poai.Anchor{ChainID: chain, GenesisHash: [32]byte{1}, StateRoot: [32]byte{2}, ClaimsRoot: [32]byte{},
		ReplayLedger: [32]byte{4}, SupplyTable: [32]byte{5}}
	if cum != nil {
		a.Cumulative.Set(cum)
	}
	if len(replayEpochs) > 0 {
		a.ReplayEpochs = replayEpochs[0]
	}
	return a
}

// anchor admits and anchors a chain with no replay (zero genesis emission).
func (r *rig) anchor(chain uint64) {
	r.allow(chain)
	a := anchorFor(chain, nil)
	r.must(r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&a)))
}

func (r *rig) epochEnd(era, epoch uint32) uint64 { return r.em.eraInfo(era).epochEnd(epoch) }

var (
	spec      = common.Hash{0x5E}
	requester = common.Address{1}
	provider  = common.Address{2}
)

// settle fabricates a settled task with a requester and one winning operator.
// Its settlement time is stamped by the first attest that touches it unless
// settleAt fixes it.
func (r *rig) settle(n byte) common.Hash {
	id := common.Hash{0xAA, n}
	writeTask(r.st, id, taskRecord{Status: TaskSettled, Requester: requester, ModelSpecHash: spec})
	r.hold(id, uint256.NewInt(1_000_000_000_000_000_000))
	r.st.SetState(slotHash(nsSettled, id), oneHash())
	out := common.Hash{0xCA, n}
	r.st.SetState(slotHash(nsCanonical, id), out)
	r.st.SetState(slotHashIdx(nsRevealList, id, 0), common.BytesToHash(provider.Bytes()))
	r.st.SetState(slotHash(nsRevealCount, id), h32(uint256.NewInt(1)))
	r.st.SetState(slotHashAddr(nsReveal, id, provider), out)
	return id
}

// hold puts amount in the task's emission escrow, as the request would have.
func (r *rig) hold(id common.Hash, amount *uint256.Int) {
	lg := newStateLedger(r.st)
	if cur := readUint(r.st, slotHash(nsTaskEmit, id)); !cur.IsZero() {
		return // a task settled again keeps the escrow it has
	}
	if err := lg.Credit(EscrowAccount, amount); err != nil {
		r.t.Fatal(err)
	}
	r.st.SetState(slotHash(nsTaskEmit, id), h32(amount))
}

func (r *rig) settleAt(n byte, ts uint64) common.Hash {
	id := r.settle(n)
	r.st.SetState(slotHash(nsTaskTime, id), h32(uint256.NewInt(ts)))
	return id
}

// attest has attester a vote for (task, dest, q). The task's settlement time
// defaults to ts, as if it settled in the block that is attesting it.
func (r *rig) attestBy(a actor, ts uint64, task common.Hash, dest uint64, q uint8) error {
	if readUint64(r.st, slotHash(nsTaskTime, task)) == 0 {
		r.st.SetState(slotHash(nsTaskTime, task), h32(uint256.NewInt(ts)))
	}
	return r.do(ts, a, OpAttest, AttestPayload(task, dest, q))
}

// attest has the first three attesters vote the same tuple (the rig's default
// quorum is three of four). It reports the first error.
func (r *rig) attest(ts uint64, task common.Hash, dest uint64, q uint8, _ uint64) error {
	if err := r.attestBy(r.att, ts, task, dest, q); err != nil {
		return err
	}
	if err := r.attestBy(r.a2, ts, task, dest, q); err != nil {
		return err
	}
	return r.attestBy(r.a3, ts, task, dest, q)
}

// replay has the first three attesters vote the same replay epoch.
func (r *rig) replay(ts uint64, payload []byte) error {
	for _, a := range []actor{r.att, r.a2} {
		if err := r.do(ts, a, OpReplay, payload); err != nil {
			return err
		}
	}
	return r.do(ts, r.a3, OpReplay, payload)
}

func (r *rig) issue(ts uint64, task common.Hash) error {
	return r.do(ts, r.att, OpIssue, IssuePayload(r.em.ClaimOf(task)))
}

func (r *rig) record(task common.Hash) IssuedRecord {
	ir, err := r.em.Record(r.em.ClaimOf(task))
	if err != nil {
		r.t.Fatal(err)
	}
	return ir
}

func TestProRataSharesTheEpochBudgetAndNeverExceedsIt(t *testing.T) {
	r := newRigP(t, netDev, wide())
	r.anchor(devAddr)
	// A busy epoch: prior registered work brings the epoch total to 6e11, so the
	// budget (not the 1 AI ceiling) is what binds. Two claims of work 100 and 50.
	r.em.setEpoch(0, 0, 600_000_000_000-150, new(uint256.Int))
	a, b := r.settle(1), r.settle(2)
	r.must(r.attest(t0+5, a, devAddr, 100, 1))
	r.must(r.attest(t0+6, b, devAddr, 50, 1))
	if err := r.issue(t0+10, a); !errors.Is(err, ErrEpochOpen) {
		t.Fatalf("issued before the epoch closed: %v", err)
	}
	end := r.epochEnd(0, 0)
	r.must(r.issue(end, a))
	r.must(r.issue(end, b))
	ra, rb := r.record(a).Record, r.record(b).Record
	p := wide()
	for _, x := range []poai.Record{ra, rb} {
		if err := x.Check(&p); err != nil {
			t.Fatal(err)
		}
		if x.Epoch != 0 || x.EraEpochs != 4096 {
			t.Fatalf("epoch %d of %d", x.Epoch, x.EraEpochs)
		}
	}
	if ra.EpochWork != 600_000_000_000 || ra.Seq != 1 || rb.Seq != 2 {
		t.Fatalf("epoch work %d seqs %d %d", ra.EpochWork, ra.Seq, rb.Seq)
	}
	// 2/3 and 1/3 of the budget, rounded down; together never above it.
	var sum uint256.Int
	sum.Add(&ra.Gross, &rb.Gross)
	if sum.Gt(&ra.EpochBudget) || !rb.CumulativeAfter.Eq(&sum) {
		t.Fatalf("paid %v of %v", sum.Dec(), ra.EpochBudget.Dec())
	}
	two := new(uint256.Int).Mul(&rb.Gross, uint256.NewInt(2))
	if d := new(uint256.Int).Sub(&ra.Gross, two); d.Gt(uint256.NewInt(2)) {
		t.Fatalf("not pro-rata: %v vs %v", ra.Gross.Dec(), rb.Gross.Dec())
	}
}

func TestCeilingBindsPerRequestAndUnpaidBudgetIsNotMintedOrCarried(t *testing.T) {
	r := newRig(t, netDev) // ceiling 0.01 AI
	r.anchor(devAddr)
	a := r.settle(1)
	r.must(r.attest(t0+5, a, devAddr, 100, 1))
	r.must(r.issue(r.epochEnd(0, 0), a))
	g := r.record(a).Record.Gross
	if g.Uint64() != 1_000_000_000_000_000_000 {
		t.Fatalf("ceiling x requests, got %v", g.Dec())
	}
	// Epoch 1 has the SAME budget: nothing carried from epoch 0's unpaid remainder.
	b := r.settle(2)
	r.must(r.attest(r.epochEnd(0, 0)+5, b, devAddr, 100, 1))
	r.must(r.issue(r.epochEnd(0, 1), b))
	rb := r.record(b).Record
	ba := r.record(a).Record.EpochBudget
	if rb.Epoch != 1 || !rb.EpochBudget.Eq(&ba) || !rb.CumulativeAfter.Eq(&rb.Gross) {
		t.Fatalf("carry or shared cumulative: %+v", rb)
	}
	if e, _ := r.em.Era(); e.Cumulative.Uint64() != 2*1_000_000_000_000_000_000 {
		t.Fatalf("era total %v", e.Cumulative.Dec())
	}
}

func TestDoubleRegistrationRefusedAnyDestination(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	r.anchor(96369)
	task := r.settle(1)
	r.must(r.attest(t0, task, devAddr, 100, 1))
	for _, dest := range []uint64{devAddr, 96369} {
		if err := r.attest(t0+1, task, dest, 100, 1); !errors.Is(err, ErrClaimSpent) {
			t.Fatalf("dest %d: %v", dest, err)
		}
	}
	r.must(r.issue(r.epochEnd(0, 0), task))
	if err := r.issue(r.epochEnd(0, 0), task); !errors.Is(err, ErrClaimSpent) {
		t.Fatalf("double issue: %v", err)
	}
	if err := r.attest(r.epochEnd(0, 0)+1, task, devAddr, 100, 1); !errors.Is(err, ErrClaimSpent) {
		t.Fatalf("re-register after issue: %v", err)
	}
	if e, _ := r.em.Era(); e.Seq != 1 {
		t.Fatal("refused ops moved the ledger")
	}
}

func TestAttestRefusals(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	if err := r.attest(t0, r.settle(1), 7, 50, 1); !errors.Is(err, ErrNoAnchor) {
		t.Fatalf("unanchored dest: %v", err)
	}
	if err := r.attest(t0, common.Hash{0xBB}, devAddr, 50, 1); !errors.Is(err, ErrTaskNotSettled) {
		t.Fatalf("unsettled: %v", err)
	}
	if err := r.do(t0, r.sub, OpAttest, AttestPayload(r.settle(2), devAddr, 50)); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("submitter attested: %v", err)
	}
	for name, c := range map[string][2]uint64{"zero quality": {0, 1}, "quality>100": {101, 1}} {
		if err := r.attest(t0, r.settle(3), devAddr, uint8(c[0]), c[1]); err == nil {
			t.Fatalf("%s registered", name)
		}
	}
	if err := r.issue(t0, common.Hash{0xCC}); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("issue unregistered: %v", err)
	}
}

func TestBadSignatureAndNonceReplay(t *testing.T) {
	r := newRig(t, netDev)
	r.allow(devAddr)
	a := anchorFor(devAddr, nil)
	op := r.sign(r.sub, OpSubmitAnchor, AnchorPayload(&a))
	bad := append([]byte(nil), op...)
	bad[len(bad)-1] ^= 1
	if err := r.em.Apply(t0, bad); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("flipped sig: %v", err)
	}
	r.must(r.em.Apply(t0, op))
	if err := r.em.Apply(t0, op); !errors.Is(err, ErrEmissionNonce) {
		t.Fatalf("replayed op: %v", err)
	}
	// An op signed for another A-chain's network id does not verify here.
	x := newRig(t, 2)
	foreign := x.sign(x.sub, OpUpdateParams, (&poai.Params{}).Marshal())
	if err := r.em.Apply(t0, foreign); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("cross-network op: %v", err)
	}
}

func TestEraCapGuardAndNextEraRegime(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	a := r.settle(1)
	r.must(r.attest(t0, a, devAddr, 100, 1))
	// The era total (replay plus records) may never pass the era cap.
	capk := poai.EraCap(0)
	r.em.setEraCum(0, new(uint256.Int).Sub(&capk, uint256.NewInt(1)))
	if err := r.issue(r.epochEnd(0, 0), a); !errors.Is(err, ErrEraCapExhausted) {
		t.Fatalf("past the era cap: %v", err)
	}
	r.em.setEraCum(0, uint256.NewInt(0))
	// Work registered in era 1 is charged to era 1 with a halved budget.
	era1 := t0 + poai.Default(t0).EraSeconds
	b := r.settle(2)
	r.must(r.attest(era1+3, b, devAddr, 100, 1))
	r.must(r.issue(r.em.eraInfo(1).epochEnd(0), b))
	rb := r.record(b).Record
	want := poai.EpochBudget(1, poai.DayEpochs)
	if rb.Era != 1 || rb.Epoch != 0 || !rb.EpochBudget.Eq(&want) {
		t.Fatalf("era 1 record %+v", rb)
	}
	if e, _ := r.em.Era(); e.Index != 1 || !e.Cap.Eq(new(uint256.Int).Rsh(poai.Pool, 2)) {
		t.Fatalf("era %+v", e)
	}
}

func TestEraSecondsAndEpochsAreForwardOnly(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	p := poai.Default(t0)
	p.Epoch = 2
	p.EraSeconds = 6 * 365 * 24 * 3600
	p.EraEpochs = 2922
	if err := r.do(t0, r.sub, OpUpdateParams, p.Marshal()); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("submitter set params: %v", err)
	}
	r.must(r.do(t0, r.gov, OpUpdateParams, p.Marshal()))
	if e, _ := r.em.Era(); e.Seconds != poai.Default(t0).EraSeconds || e.Epochs != poai.DayEpochs {
		t.Fatalf("running era changed: %+v", e)
	}
	a := r.settle(1)
	r.must(r.attest(t0+5, a, devAddr, 100, 1))
	r.must(r.issue(r.epochEnd(0, 0), a))
	if got := r.record(a).Record; got.EraEpochs != poai.DayEpochs || got.ParamsEpoch != 2 {
		t.Fatalf("era 0 epoch count moved: %+v", got)
	}
	// Era 1 begins at the OLD boundary with the NEW length and epoch count.
	era1 := t0 + poai.Default(t0).EraSeconds
	b := r.settle(2)
	r.must(r.attest(era1, b, devAddr, 100, 1))
	if e, _ := r.em.Era(); e.Index != 1 || e.Start != era1 || e.Seconds != p.EraSeconds || e.Epochs != 2922 {
		t.Fatalf("era 1 %+v", e)
	}
	r.must(r.issue(r.em.eraInfo(1).epochEnd(0), b))
	if got := r.record(b).Record; got.EraEpochs != 2922 {
		t.Fatalf("era 1 epochs %d", got.EraEpochs)
	}
	// Epoch boundaries come from the snapshot: epoch 2921 is the last and ends the era.
	if i := r.em.eraInfo(1); i.epochEnd(2921) != i.start+i.seconds || i.epochOf(i.start+i.seconds-1) != 2921 {
		t.Fatal("epoch boundaries are not derived from the era snapshot")
	}
}

func TestParamsGovernedMonotonicAndBounded(t *testing.T) {
	r := newRig(t, netDev)
	p := poai.Default(t0)
	p.Epoch = 2
	same := p
	r.must(r.do(t0, r.gov, OpUpdateParams, p.Marshal()))
	if err := r.do(t0, r.gov, OpUpdateParams, same.Marshal()); !errors.Is(err, ErrParamsEpoch) {
		t.Fatalf("same epoch: %v", err)
	}
	for name, f := range map[string]func(*poai.Params){
		"split":   func(q *poai.Params) { q.UserBps = 1 },
		"genesis": func(q *poai.Params) { q.GenesisStart++ },
		"ceiling": func(q *poai.Params) { q.Ceiling = *uint256.NewInt(1) },
		"epochs":  func(q *poai.Params) { q.EraEpochs = 0 },
	} {
		q := p
		q.Epoch = 3
		f(&q)
		if err := r.do(t0, r.gov, OpUpdateParams, q.Marshal()); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// A claim keeps the params it registered under; a later threshold does not strand it.
	r.anchor(devAddr)
	a := r.settle(1)
	r.must(r.attest(t0, a, devAddr, 50, 1))
	q := p
	q.Epoch = 3
	q.QualityMin = 90
	r.must(r.do(t0, r.gov, OpUpdateParams, q.Marshal()))
	if err := r.attest(t0, r.settle(2), devAddr, 50, 1); !errors.Is(err, ErrNoPayout) {
		t.Fatalf("below-threshold registered: %v", err)
	}
	r.must(r.issue(r.epochEnd(0, 0), a))
	if r.record(a).Record.ParamsEpoch != 2 {
		t.Fatal("record not computed under its registration params")
	}
}

// uniformSum is what replayAll charges for epochs epochs under p.
func uniformSum(p poai.Params, epochs int) *uint256.Int {
	budget := poai.EpochBudget(0, p.EraEpochs)
	pay := poai.Payout(&budget, &p.Ceiling, uint32(big), big*100, big*100)
	return new(uint256.Int).Mul(&pay, uint256.NewInt(uint64(epochs)))
}

// allowReplay admits chain with the pin of a uniform epochs-epoch replay.
func (r *rig) allowReplay(chain uint64, p poai.Params, epochs int) {
	r.must(r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(chain, true, ReplayPin{Epochs: uint32(epochs), Cumulative: *uniformSum(p, epochs)})))
}

func replayAll(r *rig, chain uint64, p poai.Params, epochs int) *uint256.Int {
	sum := new(uint256.Int)
	budget := poai.EpochBudget(0, p.EraEpochs)
	for i := 0; i < epochs; i++ {
		r.must(r.replay(r.epochEnd(0, uint32(i)), ReplayPayload(chain, uint32(i), uint32(big), big*100)))
		pay := poai.Payout(&budget, &p.Ceiling, uint32(big), big*100, big*100)
		sum.Add(sum, &pay)
	}
	return sum
}

func TestReplayInOrderThenAnchorMustEqualTheSum(t *testing.T) {
	p := wide()
	r := newRigP(t, netDev, p)
	r.allowReplay(devAddr, p, 3)
	sum := replayAll(r, devAddr, p, 3)
	if n, got := r.em.Replay(devAddr); n != 3 || !got.Eq(sum) {
		t.Fatalf("replay %d %v", n, got.Dec())
	}
	// each back-dated epoch is capped by its budget (ceiling x requests is larger here)
	b := poai.EpochBudget(0, p.EraEpochs)
	if sum.Cmp(new(uint256.Int).Mul(&b, uint256.NewInt(3))) != 0 {
		t.Fatalf("replay not budget-bound: %v", sum.Dec())
	}
	if e, _ := r.em.Era(); !e.Cumulative.Eq(sum) {
		t.Fatal("replay not charged to era 0")
	}
	short := new(uint256.Int).Sub(sum, uint256.NewInt(1))
	bad := anchorFor(devAddr, short, 3)
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&bad)); !errors.Is(err, ErrAnchorMismatch) {
		t.Fatalf("anchor sum mismatch: %v", err)
	}
	good := anchorFor(devAddr, sum, 3)
	r.must(r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&good)))
	if e, _ := r.em.Era(); !e.Cumulative.Eq(sum) {
		t.Fatal("anchor re-added the replay to the era total")
	}
	// After the anchor, no back-dated attestation.
	err := r.replay(r.epochEnd(0, 3), ReplayPayload(devAddr, 3, uint32(big), big*100))
	if !errors.Is(err, ErrReplayClosed) {
		t.Fatalf("back-dated attest after anchor: %v", err)
	}
	// Supply invariant: genesis supply is the replay; the rest of era 0 is cap - replay.
	capk := poai.EraCap(0)
	rest := new(uint256.Int).Sub(&capk, sum)
	if e, _ := r.em.Era(); new(uint256.Int).Add(&e.Cumulative, rest).Cmp(&capk) != 0 {
		t.Fatal("supply invariant")
	}
}

func TestReplayGapReorderRepeatAndFutureRefused(t *testing.T) {
	p := wide()
	r := newRigP(t, netDev, p)
	r.allowReplay(devAddr, p, 3)
	rep := func(ts uint64, e uint32) error {
		return r.replay(ts, ReplayPayload(devAddr, e, uint32(big), big*100))
	}
	if err := rep(r.epochEnd(0, 1), 1); !errors.Is(err, ErrReplayOrder) {
		t.Fatalf("gap at start: %v", err)
	}
	r.must(rep(r.epochEnd(0, 0), 0))
	if err := rep(r.epochEnd(0, 1), 0); !errors.Is(err, ErrReplayOrder) {
		t.Fatalf("repeat: %v", err)
	}
	if err := rep(r.epochEnd(0, 2), 2); !errors.Is(err, ErrReplayOrder) {
		t.Fatalf("gap: %v", err)
	}
	if err := rep(r.epochEnd(0, 1)-1, 1); !errors.Is(err, ErrReplayFuture) {
		t.Fatalf("open epoch: %v", err)
	}
	r.must(rep(r.epochEnd(0, 1), 1))
	if n, _ := r.em.Replay(devAddr); n != 2 {
		t.Fatalf("cursor %d", n)
	}
	// Not for a chain this A-chain does not admit.
	if err := r.replay(r.epochEnd(0, 0), ReplayPayload(5, 0, 1, 100)); !errors.Is(err, ErrChainNotAllowed) {
		t.Fatalf("unadmitted chain: %v", err)
	}
	// A submitter cannot attest work.
	if err := r.do(r.epochEnd(0, 2), r.sub, OpReplay, ReplayPayload(devAddr, 2, 1, 100)); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("submitter replay: %v", err)
	}
}

func TestReplayCeilingBindsWhenRequestsAreFew(t *testing.T) {
	r := newRig(t, netDev)
	r.must(r.do(t0, r.gov, OpAllowChain, AllowChainPinPayload(devAddr, true, ReplayPin{Epochs: 1, Cumulative: *uint256.NewInt(10_000_000_000_000_000_000)})))
	r.must(r.replay(r.epochEnd(0, 0), ReplayPayload(devAddr, 0, 10, 1000)))
	if _, s := r.em.Replay(devAddr); s.Uint64() != 10*1_000_000_000_000_000_000 {
		t.Fatalf("ceiling x requests, got %v", s.Dec())
	}
}

func TestAnchorRulesDuplicateNetworkAdmission(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	a := anchorFor(devAddr, nil)
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&a)); !errors.Is(err, ErrAnchorExists) {
		t.Fatalf("duplicate: %v", err)
	}
	// The payload's network id is the sovereign chain's id: any other is refused.
	r.allow(102)
	w := anchorFor(102, nil)
	pl := AnchorPayload(&w)
	copy(pl, u32be(1))
	if err := r.do(t0, r.sub, OpSubmitAnchor, pl); !errors.Is(err, ErrWrongNetwork) {
		t.Fatalf("wrong network id: %v", err)
	}
	// A chain this A-chain was not told to admit is refused.
	n := anchorFor(103, nil)
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&n)); !errors.Is(err, ErrChainNotAllowed) {
		t.Fatalf("unadmitted: %v", err)
	}
	// A genesis emission with no attested replay behind it is refused.
	r.allow(104)
	m := anchorFor(104, uint256.NewInt(5))
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&m)); !errors.Is(err, ErrAnchorMismatch) {
		t.Fatalf("unbacked emission: %v", err)
	}
	if _, _, err := r.em.Anchor(102); !errors.Is(err, ErrAnchorUnknown) {
		t.Fatal("rejected anchor stored")
	}
}

func TestMainnetSupersedeRefusedUnconditionally(t *testing.T) {
	for _, net := range []uint32{MainnetNetworkID, 36963, 200200} {
		r := newRig(t, net)
		r.anchor(96369)
		b := anchorFor(96369, nil)
		if err := r.do(t0, r.gov, OpSupersedeAnchor, AnchorPayload(&b)); !errors.Is(err, ErrSupersedeMainnet) {
			t.Fatalf("net %d: %v", net, err)
		}
		junk := (&Op{Kind: OpSupersedeAnchor}).Marshal()
		if err := r.em.Apply(t0, junk); !errors.Is(err, ErrSupersedeMainnet) {
			t.Fatalf("net %d junk: %v", net, err)
		}
	}
	for _, net := range []uint32{2, 3, 1337, 36962, 36964} {
		if IsMainnetNetwork(net) {
			t.Fatalf("%d treated as mainnet", net)
		}
	}
}

func TestDevnetSupersedeVoidsOldRecordsAndPendingClaims(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	a, b := r.settle(1), r.settle(2)
	r.must(r.attest(t0+1, a, devAddr, 100, 1))
	r.must(r.attest(t0+2, b, devAddr, 100, 1))
	r.must(r.issue(r.epochEnd(0, 0), a)) // issued under generation 1
	n := anchorFor(devAddr, nil)
	n.GenesisHash = [32]byte{9}
	if err := r.do(t0, r.sub, OpSupersedeAnchor, AnchorPayload(&n)); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("submitter supersede: %v", err)
	}
	r.must(r.do(t0, r.gov, OpSupersedeAnchor, AnchorPayload(&n)))
	at, _ := r.em.Attestation(devAddr)
	if at.Generation != 2 || at.SeqFloor != 2 {
		t.Fatalf("attestation %+v", at)
	}
	if !r.record(a).Void {
		t.Fatal("old record not voided")
	}
	if _, err := r.em.RecordMessage(r.em.ClaimOf(a)); !errors.Is(err, ErrRecordVoid) {
		t.Fatal("void record still has a message")
	}
	// A claim of the old generation is voided cleanly: the op lands, nothing is
	// issued, and the claim cannot issue again.
	seq := mustEra(r).Seq
	r.must(r.issue(r.epochEnd(0, 0), b))
	if mustEra(r).Seq != seq {
		t.Fatal("voided claim moved the ledger")
	}
	if err := r.issue(r.epochEnd(0, 0), b); !errors.Is(err, ErrClaimVoided) {
		t.Fatalf("voided claim issued twice: %v", err)
	}
	// A claim of the old generation stays spent: a reset cannot re-mint the work.
	if err := r.attest(r.epochEnd(0, 0)+1, a, devAddr, 100, 1); !errors.Is(err, ErrClaimSpent) {
		t.Fatalf("voided claim re-registered: %v", err)
	}
	// Work registered under the new generation clears the floor.
	c := r.settle(3)
	r.must(r.attest(r.epochEnd(0, 0)+2, c, devAddr, 100, 1))
	r.must(r.issue(r.epochEnd(0, 1), c))
	if rc := r.record(c); rc.Void || rc.Record.Seq < at.SeqFloor {
		t.Fatal("record under the new generation is void")
	}
	// A superseding anchor cannot change the genesis supply it already fixed.
	bad := anchorFor(devAddr, uint256.NewInt(1))
	if err := r.do(t0, r.gov, OpSupersedeAnchor, AnchorPayload(&bad)); !errors.Is(err, ErrAnchorMismatch) {
		t.Fatalf("supersede changing supply: %v", err)
	}
	u := anchorFor(5, nil)
	r.allow(5)
	if err := r.do(t0, r.gov, OpSupersedeAnchor, AnchorPayload(&u)); !errors.Is(err, ErrAnchorUnknown) {
		t.Fatalf("supersede unknown: %v", err)
	}
	m, err := r.em.AnchorMessage(devAddr)
	if err != nil || len(m.Payload) != poai.AnchorAttestationSize {
		t.Fatalf("anchor message %v", err)
	}
}

func TestRestartPersistence(t *testing.T) {
	p := wide()
	r := newRigP(t, netDev, p)
	r.allowReplay(devAddr, p, 2)
	sum := replayAll(r, devAddr, p, 2)
	a := anchorFor(devAddr, sum, 2)
	r.must(r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&a)))
	task := r.settle(1)
	r.must(r.attest(r.epochEnd(0, 2)+1, task, devAddr, 60, 3))
	root := r.em.Root()
	// A fresh handle over the same state — a restarted VM — sees everything,
	// including the registered-but-unissued claim, which then issues.
	em2 := NewEmission(r.st, netDev, ids.ID{9})
	if _, gen, err := em2.Anchor(devAddr); err != nil || gen != 1 || em2.Root() != root {
		t.Fatalf("restart lost anchor/root: %v", err)
	}
	if n, s := em2.Replay(devAddr); n != 2 || !s.Eq(sum) {
		t.Fatal("restart lost replay progress")
	}
	r.em = em2
	r.must(r.issue(r.epochEnd(0, 3), task))
	m, err := em2.RecordMessage(em2.ClaimOf(task))
	if err != nil || len(m.Payload) != poai.RecordSize {
		t.Fatalf("message %v", err)
	}
	if err := em2.Init(r.gov.id, p, [][]byte{r.att.pub, r.a2.pub, r.a3.pub, r.a4.pub}, 3); !errors.Is(err, ErrEmissionInit) {
		t.Fatal("re-init allowed")
	}
}

func TestApplyIsAtomic(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr)
	root, n := r.em.Root(), len(r.st.m)
	// Passes authentication, fails in the body: nothing may stick.
	_ = r.replay(t0, ReplayPayload(devAddr, 5, 1, 100))
	_ = r.do(t0, r.att, OpIssue, IssuePayload([32]byte{1}))
	if len(r.st.m) != n || r.em.Root() != root {
		t.Fatal("failed op left state behind")
	}
}

func TestOpDecoderFuzzSeeds(t *testing.T) {
	r := newRig(t, netDev)
	good := r.sign(r.sub, OpSubmitAnchor, make([]byte, 4+poai.AnchorSize))
	for i := range good {
		_, _ = ParseOp(good[:i])
	}
	if _, err := ParseOp(append(good, 0)); err == nil {
		t.Fatal("trailing byte accepted")
	}
}

func FuzzParseOp(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		o, err := ParseOp(b)
		if err == nil && !bytes.Equal(o.Marshal(), b) {
			t.Fatal("non-canonical op accepted")
		}
	})
}

func FuzzApply(f *testing.F) {
	st := NewMemState()
	em := NewEmission(st, netDev, ids.ID{9})
	_ = em.Init(common.Hash{1}, poai.Default(t0), [][]byte{bytes.Repeat([]byte{2}, 1952), bytes.Repeat([]byte{3}, 1952), bytes.Repeat([]byte{4}, 1952)}, 3)
	f.Add([]byte{OpAttest, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		before := em.Root()
		if err := em.Apply(t0, b); err == nil && em.Root() == before {
			t.Fatal("op applied without moving the root")
		}
	})
}

func TestBlockWireCarriesEmissionOps(t *testing.T) {
	r := newRig(t, netDev)
	a := anchorFor(devAddr, nil)
	op := r.sign(r.sub, OpSubmitAnchor, AnchorPayload(&a))
	blk := &Block{Height_: 7, EmissionOps: [][]byte{op, op[:10]}}
	wire, err := blk.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var got Block
	if err := parseBlock(wire, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.EmissionOps) != 2 || !bytes.Equal(got.EmissionOps[0], op) || !bytes.Equal(got.EmissionOps[1], op[:10]) {
		t.Fatal("emission ops did not round-trip")
	}
	if again, _ := got.Marshal(); !bytes.Equal(again, wire) {
		t.Fatal("block encoding not stable")
	}
}

func TestEmissionRootFoldsIntoReceiptRoot(t *testing.T) {
	r := newRig(t, netDev)
	rr := common.Hash{7}
	// the rig's role ops already moved the ledger root
	if foldEmissionRoot(r.st, rr) == rr {
		t.Fatal("ledger state not bound into the block root")
	}
	if foldEmissionRoot(NewMemState(), rr) != rr {
		t.Fatal("an unused ledger must leave the receipt root untouched")
	}
}

// The reference model in poai accounts anchors plus records against the era
// cap. The ledger must agree with it record for record: one accounting, two
// implementations that cannot drift.
func TestAgreesWithReferenceLedger(t *testing.T) {
	p := wide()
	r := newRigP(t, netDev, p)
	r.allowReplay(devAddr, p, 2)
	sum := replayAll(r, devAddr, p, 2)
	a := anchorFor(devAddr, sum, 2)
	r.must(r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&a)))
	model := poai.NewLedger()
	if err := model.Seed(&a, p.EraEpochs); err != nil {
		t.Fatal(err)
	}
	var tasks []common.Hash
	for i := byte(1); i <= 5; i++ {
		task := r.settle(i)
		tasks = append(tasks, task)
		r.must(r.attest(r.epochEnd(0, 1)+uint64(i), task, devAddr, 100-10*i, big/uint64(i)))
	}
	for _, task := range tasks {
		r.must(r.issue(r.epochEnd(0, 2), task))
		rec := r.record(task).Record
		if err := model.Admit(&rec, &p); err != nil {
			t.Fatalf("reference ledger refuses a record the A-chain issued: %v", err)
		}
	}
	if e, _ := r.em.Era(); !e.Cumulative.Eq(&[]uint256.Int{model.Total(0)}[0]) {
		t.Fatalf("era total %v vs model", e.Cumulative.Dec())
	}
	c := model.Cumulative(0, 2)
	if got := r.record(tasks[4]).Record.CumulativeAfter; !got.Eq(&c) {
		t.Fatal("epoch cumulative disagrees with the model")
	}
}

func TestReplayedEpochsAreClosedAndAnchorNamesTheSpan(t *testing.T) {
	p := wide()
	r := newRigP(t, netDev, p)
	r.allowReplay(devAddr, p, 2)
	sum := replayAll(r, devAddr, p, 2)
	// the anchor must name exactly the epochs replayed
	for _, n := range []uint32{0, 1, 3} {
		bad := anchorFor(devAddr, sum, n)
		if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&bad)); !errors.Is(err, ErrAnchorMismatch) {
			t.Fatalf("span %d: %v", n, err)
		}
	}
	a := anchorFor(devAddr, sum, 2)
	r.must(r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&a)))
	at, _ := r.em.Attestation(devAddr)
	if at.Era != 0 || at.ReplayEpochs != 2 || len(at.Marshal()) != poai.AnchorAttestationSize {
		t.Fatalf("attestation %+v", at)
	}
	// Live work cannot register into a replayed epoch, whatever the block time claims.
	r.anchor(77)
	if err := r.attest(t0+1, r.settle(1), devAddr, 100, 1); !errors.Is(err, ErrEpochReplayed) {
		t.Fatalf("live work into a replayed epoch: %v", err)
	}
	// A superseding anchor cannot shrink the replayed span.
	shrunk := anchorFor(devAddr, sum, 1)
	if err := r.do(t0, r.gov, OpSupersedeAnchor, AnchorPayload(&shrunk)); !errors.Is(err, ErrAnchorMismatch) {
		t.Fatalf("shrinking span: %v", err)
	}
	// An anchor claiming more replayed epochs than the era has is inadmissible.
	over := anchorFor(5, nil, uint32(p.EraEpochs)+1)
	r.allow(5)
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(&over)); err == nil {
		t.Fatal("span beyond the era accepted")
	}
}

func TestChainsReplayingTheSameEpochShareItsBudget(t *testing.T) {
	p := wide()
	r := newRigP(t, netDev, p)
	r.allowReplay(devAddr, p, 1)
	r.allowReplay(96369, p, 1)
	budget := poai.EpochBudget(0, p.EraEpochs)
	// the first chain's replay of epoch 0 already takes the whole budget
	r.must(r.replay(r.epochEnd(0, 0), ReplayPayload(devAddr, 0, uint32(big), big*100)))
	err := r.replay(r.epochEnd(0, 0), ReplayPayload(96369, 0, uint32(big), big*100))
	if !errors.Is(err, ErrEraCapExhausted) {
		t.Fatalf("second chain over the epoch budget: %v", err)
	}
	if c := r.em.epochCum(0, 0); c.Cmp(&budget) > 0 {
		t.Fatal("epoch cumulative passed its budget")
	}
}

func mustEra(r *rig) EraState {
	e, err := r.em.Era()
	if err != nil {
		r.t.Fatal(err)
	}
	return e
}
