package token

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

type opt func(*GetTokenOptions)

var OptAssumeRole = func(assumeRoleArn string) opt {
	return func(o *GetTokenOptions) {
		o.AssumeRoleARN = assumeRoleArn
	}
}

// Exchange takes the IAM credentials (from environment) and exchanges
// it for an OIDC token from twisp to use on twisp's /graphql
// endpoint.  The principal on the policies that Twisp evaluates
// should be set to the ARN of the AWS role.
func Exchange(ctx context.Context, account string, region string, opts ...opt) ([]byte, time.Time, error) {
	authURL := fmt.Sprintf("https://auth.%s.%s.twisp.com/", region, account)
	tokenURL := fmt.Sprintf("%stoken/iam", authURL)

	gen, err := NewGenerator(true)
	if err != nil {
		return nil, time.Time{}, err
	}

	o := GetTokenOptions{
		ClusterID: authURL,
		Region:    region,
	}

	for _, op := range opts {
		op(&o)
	}

	t, err := gen.GetWithOptions(&o)
	if err != nil {
		return nil, time.Time{}, err
	}

	j, err := json.Marshal(t)
	if err != nil {
		return nil, time.Time{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewBuffer(j))
	if err != nil {
		return nil, time.Time{}, err
	}
	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, time.Time{}, err
	}

	if resp.StatusCode/100 != 2 {
		return nil, time.Time{}, fmt.Errorf("iam token exchange got response %d %s", resp.StatusCode, string(body))
	}

	expiry, err := Expiry(string(body))
	if err != nil {
		return nil, time.Time{}, err
	}

	return body, expiry, nil
}

// Expiry reads the exp claim of a token. It does not verify the token: that
// is the job of the service that receives it. It decodes the payload itself
// and ignores the header, so it does not depend on the algorithm that signed
// the token. A JWT library refuses a token whose algorithm it does not
// implement, even when it is told not to verify the signature.
func Expiry(token string) (time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, fmt.Errorf("token: malformed jwt, expected 3 parts got %d", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, fmt.Errorf("token: malformed jwt payload: %v", err)
	}
	var claims struct {
		// Exp is a NumericDate (RFC 7519): seconds since the epoch, which
		// can have a fraction.
		Exp *float64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return time.Time{}, fmt.Errorf("token: malformed jwt claims: %v", err)
	}
	if claims.Exp == nil {
		return time.Time{}, errors.New("token: jwt has no exp claim")
	}
	sec, frac := math.Modf(*claims.Exp)
	return time.Unix(int64(sec), int64(frac*float64(time.Second))), nil
}
