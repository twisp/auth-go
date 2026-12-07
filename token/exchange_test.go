package token

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testJWT(header, payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(header)) + "." + enc([]byte(payload)) + "." + enc([]byte("signature"))
}

func TestExpiry(t *testing.T) {
	want := time.Unix(1796417684, 0)

	// The algorithm in the header must not matter: Expiry reads the payload
	// only. ML-DSA-44 is one that golang-jwt does not implement.
	for _, alg := range []string{"RS256", "ML-DSA-44", "not-an-algorithm"} {
		t.Run(alg, func(t *testing.T) {
			got, err := Expiry(testJWT(`{"alg":"`+alg+`","kid":"k","typ":"JWT"}`, `{"sub":"s","exp":1796417684}`))
			require.NoError(t, err)
			require.True(t, want.Equal(got), "got %s", got)
		})
	}

	t.Run("fractional exp", func(t *testing.T) {
		got, err := Expiry(testJWT(`{"alg":"RS256"}`, `{"exp":1796417684.5}`))
		require.NoError(t, err)
		require.True(t, want.Add(500*time.Millisecond).Equal(got), "got %s", got)
	})
}

func TestExpiryErrors(t *testing.T) {
	for name, token := range map[string]string{
		"not three parts":  "a.b",
		"payload not b64":  "aGVhZGVy.!!!.c2ln",
		"payload not json": testJWT(`{"alg":"RS256"}`, `not json`),
		"no exp claim":     testJWT(`{"alg":"RS256"}`, `{"sub":"s"}`),
		"exp not a number": testJWT(`{"alg":"RS256"}`, `{"exp":"soon"}`),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Expiry(token)
			require.Error(t, err)
		})
	}
}
