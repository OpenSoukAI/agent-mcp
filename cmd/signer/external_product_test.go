package main

// product_id_vectors.json is copied from OpenSoukAI/backend internal/extmerchant/testdata at
// dev ccfe51e; keep it byte-identical.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestExternalProductID_Vectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/product_id_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []struct {
		Provider     string `json:"provider"`
		Slug         string `json:"slug"`
		PackageValue string `json:"package_value"`
		ProductID    string `json:"product_id"`
	}
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) != 4 {
		t.Fatalf("want 4 vectors, got %d", len(vs))
	}
	for _, v := range vs {
		id := externalProductID(v.Provider, v.Slug, v.PackageValue)
		if got := "0x" + hex.EncodeToString(id[:]); got != v.ProductID {
			t.Errorf("%s/%s/%s: got %s want %s", v.Provider, v.Slug, v.PackageValue, got, v.ProductID)
		}
	}
}

func TestValidateExternalSlug(t *testing.T) {
	ok := []string{"amazon_com-usa", "a", "0x", strings.Repeat("a", 128)}
	bad := []string{"", "-a", "_a", "A", "amazon.com", "a b", "é", strings.Repeat("a", 129)}
	for _, s := range ok {
		if err := validateExternalSlug(s); err != nil {
			t.Errorf("slug %q: unexpected error %v", s, err)
		}
	}
	for _, s := range bad {
		if err := validateExternalSlug(s); err == nil {
			t.Errorf("slug %q: expected error", s)
		}
	}
}

func TestValidateExternalPackageValue(t *testing.T) {
	ok := []string{"25", "25.00", "€25", strings.Repeat("é", 64), "25​"}
	bad := []string{"", "\xff", strings.Repeat("é", 65), "2 5", "25\t", "25\n", "25 ", "25\u0085", "25 ", "25　"}
	for _, s := range ok {
		if err := validateExternalPackageValue(s); err != nil {
			t.Errorf("value %q: unexpected error %v", s, err)
		}
	}
	for _, s := range bad {
		if err := validateExternalPackageValue(s); err == nil {
			t.Errorf("value %q: expected error", s)
		}
	}
}
