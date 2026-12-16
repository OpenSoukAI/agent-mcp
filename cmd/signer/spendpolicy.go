package main

import (
	"fmt"
	"math/big"
	"os"
	"strings"
)

// spendPolicy is the owner's limits on pay_for_product and setup_rewards_wallet, read from the
// environment at boot so the model cannot talk its way past them.
type spendPolicy struct {
	maxPerTx  *big.Int        // nil = no cap
	maxPerDay *big.Int        // nil = no cap; enforced by reserve
	merchants map[string]bool // empty = any merchant
	// the only merchants setup_rewards_wallet may send a transaction for. Empty = none
	rewardsMerchants map[string]bool
}

var signerSpendPolicy spendPolicy

// spendPolicyFromEnv parses MAX_PAYMENT_PER_TX and MAX_PAYMENT_PER_DAY (USDC base units),
// MERCHANT_ALLOWLIST and REWARDS_MERCHANT_IDS (comma-separated decimal merchant ids).
func spendPolicyFromEnv() (spendPolicy, error) {
	var p spendPolicy
	for name, dst := range map[string]**big.Int{"MAX_PAYMENT_PER_TX": &p.maxPerTx, "MAX_PAYMENT_PER_DAY": &p.maxPerDay} {
		v := strings.TrimSpace(os.Getenv(name))
		if v == "" {
			continue
		}
		n, ok := new(big.Int).SetString(v, 10)
		if !ok || n.Sign() < 0 {
			return p, fmt.Errorf("%s %q: want a non-negative integer in USDC base units", name, v)
		}
		*dst = n
	}
	if v := strings.TrimSpace(os.Getenv("MERCHANT_ALLOWLIST")); v != "" {
		p.merchants = map[string]bool{}
		for _, raw := range strings.Split(v, ",") {
			n, ok := new(big.Int).SetString(strings.TrimSpace(raw), 10)
			if !ok {
				return p, fmt.Errorf("MERCHANT_ALLOWLIST entry %q: want a decimal merchant id", raw)
			}
			p.merchants[n.String()] = true
		}
	}
	if v := strings.TrimSpace(os.Getenv("REWARDS_MERCHANT_IDS")); v != "" {
		p.rewardsMerchants = map[string]bool{}
		for _, raw := range strings.Split(v, ",") {
			n, ok := new(big.Int).SetString(strings.TrimSpace(raw), 10)
			if !ok || n.Sign() < 0 {
				return p, fmt.Errorf("REWARDS_MERCHANT_IDS entry %q: want a decimal merchant id", raw)
			}
			p.rewardsMerchants[n.String()] = true
		}
	}
	return p, nil
}

// check refuses a purchase the policy does not allow. liveAmount is the merchant's current
// price, maxAmount the caller's max_amount (may be empty), merchantID from the token.
func (p spendPolicy) check(liveAmount, maxAmount, merchantID string) error {
	if len(p.merchants) > 0 && !p.merchants[canonicalDecimal(merchantID)] {
		return fmt.Errorf("merchant %s is not in MERCHANT_ALLOWLIST", merchantID)
	}
	if p.maxPerTx == nil {
		return nil
	}
	if strings.TrimSpace(maxAmount) == "" {
		return fmt.Errorf("MAX_PAYMENT_PER_TX is set, so max_amount is required on every pay_for_product call")
	}
	live, ok := new(big.Int).SetString(liveAmount, 10)
	if !ok {
		return fmt.Errorf("invalid live amount %q", liveAmount)
	}
	if live.Cmp(p.maxPerTx) > 0 {
		return fmt.Errorf("live price %s exceeds MAX_PAYMENT_PER_TX %s", live, p.maxPerTx)
	}
	return nil
}

// canonicalDecimal strips leading zeros so "007" and "7" name the same merchant; a non-numeric
// input is returned as-is and will simply not match.
func canonicalDecimal(id string) string {
	if n, ok := new(big.Int).SetString(strings.TrimSpace(id), 10); ok {
		return n.String()
	}
	return id
}
