package main

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ethereum/go-ethereum/crypto"
)

const (
	externalProviderBitrefill = "bitrefill"
	externalProviderX402      = "x402"
)

var externalSlugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)

// externalProductID derives the on-chain product ID of an external product; mirrors backend
// extmerchant.ProductID.
func externalProductID(provider, slug, packageValue string) [32]byte {
	return crypto.Keccak256Hash([]byte("external:" + provider + ":" + slug + ":" + packageValue))
}

// externalEndpointProductID derives the product ID of an x402 product from its canonical
// endpoint; mirrors backend extmerchant.EndpointProductID.
func externalEndpointProductID(endpoint string) [32]byte {
	return crypto.Keccak256Hash([]byte("external:" + externalProviderX402 + ":" + endpoint))
}

func validateExternalSlug(slug string) error {
	if !externalSlugRE.MatchString(slug) {
		return fmt.Errorf("slug must match %s", externalSlugRE)
	}
	return nil
}

func validateExternalPackageValue(v string) error {
	if v == "" {
		return errors.New("package value is empty")
	}
	if !utf8.ValidString(v) {
		return errors.New("package value is not valid UTF-8")
	}
	if utf8.RuneCountInString(v) > 64 {
		return errors.New("package value exceeds 64 characters")
	}
	if strings.IndexFunc(v, unicode.IsSpace) >= 0 {
		return errors.New("package value must not contain whitespace")
	}
	return nil
}
