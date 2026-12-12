// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package aivm

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/luxfi/crypto/pq/mldsa/mldsa65"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/ids"
	"github.com/luxfi/precompile/poai"
)

// EmissionClient is the caller's side of the Proof-of-AI RPC. BaseURL is the
// A-chain's route root, e.g. https://api.lux.cloud/v1/chain/A.
type EmissionClient struct {
	BaseURL   string
	NetworkID uint32       // the A-chain's own network id (1/2/3/1337); binds the signed op, not the anchor
	HTTP      *http.Client // nil means a 30s timeout

	mu sync.Mutex // serialises nonce read and submit so concurrent calls cannot reuse a nonce
}

func (c *EmissionClient) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, rd)
	if err != nil {
		return err
	}
	h := c.HTTP
	if h == nil {
		h = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := h.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("poai rpc %s: %s", path, strings.TrimSpace(string(raw)))
	}
	return json.Unmarshal(raw, out)
}

// Nonce is the next nonce key must sign.
func (c *EmissionClient) Nonce(ctx context.Context, key common.Hash) (uint64, error) {
	var r struct{ Nonce uint64 }
	err := c.do(ctx, http.MethodGet, "/poai/getNonce?key="+key.Hex(), nil, &r)
	return r.Nonce, err
}

// SubmitAnchor signs and queues a GenesisEmissionAnchor. sk must hold the
// governor or submitter role on the A-chain.
func (c *EmissionClient) SubmitAnchor(ctx context.Context, chainID ids.ID, sk *mldsa65.PrivateKey, pub []byte, a *poai.Anchor) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	nonce, err := c.Nonce(ctx, KeyID(pub))
	if err != nil {
		return err
	}
	op, err := SignOp(sk, pub, c.NetworkID, chainID, OpSubmitAnchor, nonce, uint64(time.Now().Add(10*time.Minute).Unix()), AnchorPayload(a))
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, "/poai/submitAnchor", map[string]string{"op": "0x" + hex.EncodeToString(op)}, &struct{}{})
}

// GetAnchor reads a chain's committed anchor, its generation and the unsigned
// warp message the A-chain's validators sign for it.
func (c *EmissionClient) GetAnchor(ctx context.Context, chain uint64) (poai.Anchor, uint64, []byte, error) {
	var r struct {
		Anchor     string
		Generation uint64
		Message    string
	}
	if err := c.do(ctx, http.MethodGet, fmt.Sprintf("/poai/getAnchor?chain=%d", chain), nil, &r); err != nil {
		return poai.Anchor{}, 0, nil, err
	}
	ab, err := hex.DecodeString(strings.TrimPrefix(r.Anchor, "0x"))
	if err != nil {
		return poai.Anchor{}, 0, nil, err
	}
	a, err := poai.UnmarshalAnchor(ab)
	if err != nil {
		return poai.Anchor{}, 0, nil, err
	}
	mb, err := hex.DecodeString(strings.TrimPrefix(r.Message, "0x"))
	return a, r.Generation, mb, err
}
