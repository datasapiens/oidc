package rp

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tu "github.com/datasapiens/oidc/v3/internal/testutil"
	"github.com/datasapiens/oidc/v3/pkg/oidc"
)

// signedLogoutToken builds a valid sid-only logout token, applies modify
// and returns the signed token.
func signedLogoutToken(modify func(*oidc.LogoutTokenClaims)) string {
	claims := oidc.NewLogoutTokenClaims(
		tu.ValidIssuer, "", oidc.Audience(oidc.AppendClientIDToAudience(tu.ValidClientID, tu.ValidAudience)),
		tu.ValidExpiration, tu.ValidJWTID, tu.ValidSessionID, tu.ValidSkew,
	)
	if modify != nil {
		modify(claims)
	}
	return tu.SignClaims(claims)
}

// tamperSignature flips a bit in the token's signature.
// It mutates the decoded signature bytes, as the final base64 character
// carries padding bits a lenient decoder would ignore.
func tamperSignature(t *testing.T, token string) string {
	t.Helper()
	i := strings.LastIndexByte(token, '.')
	require.GreaterOrEqual(t, i, 0)
	sig, err := base64.RawURLEncoding.DecodeString(token[i+1:])
	require.NoError(t, err)
	sig[0] ^= 0x01
	return token[:i+1] + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifyLogoutToken(t *testing.T) {
	verifier := NewLogoutTokenVerifier(
		[]string{tu.ValidIssuer},
		tu.ValidClientID,
		tu.KeySet{},
		WithSupportedLogoutTokenSigningAlgorithms(string(tu.SignatureAlgorithm)),
		WithLogoutTokenIssuedAtOffset(time.Second),
		WithLogoutTokenIssuedAtMaxAge(2*time.Minute),
	)

	tests := []struct {
		name string
		// verifier overrides the default verifier for this test case
		verifier *LogoutTokenVerifier
		// tokenClaims returns the token to verify and,
		// for the happy paths, the expected claims
		tokenClaims func() (string, *oidc.LogoutTokenClaims)
		wantErr     error
	}{
		{
			name:        "sid only",
			tokenClaims: tu.ValidLogoutToken,
		},
		{
			name: "sub only",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				audience := oidc.Audience(oidc.AppendClientIDToAudience(tu.ValidClientID, tu.ValidAudience))
				return tu.NewLogoutToken(tu.ValidIssuer, tu.ValidSubject, audience,
					tu.ValidExpiration, tu.ValidJWTID, "", tu.ValidSkew)
			},
		},
		{
			name: "sub and sid",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				audience := oidc.Audience(oidc.AppendClientIDToAudience(tu.ValidClientID, tu.ValidAudience))
				return tu.NewLogoutToken(tu.ValidIssuer, tu.ValidSubject, audience,
					tu.ValidExpiration, tu.ValidJWTID, tu.ValidSessionID, tu.ValidSkew)
			},
		},
		{
			name: "malformed token",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return "not.a.token", nil
			},
			wantErr: oidc.ErrParse,
		},
		{
			name: "wrong issuer",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.Issuer = "https://evil.example.com"
				}), nil
			},
			wantErr: oidc.ErrIssuerInvalid,
		},
		{
			name: "wrong audience",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.Audience = oidc.Audience{"someone-else"}
				}), nil
			},
			wantErr: oidc.ErrAudience,
		},
		{
			name: "unsupported algorithm",
			verifier: NewLogoutTokenVerifier(
				[]string{tu.ValidIssuer},
				tu.ValidClientID,
				tu.KeySet{},
				WithSupportedLogoutTokenSigningAlgorithms(string(jose.PS256)),
			),
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(nil), nil
			},
			wantErr: oidc.ErrSignatureUnsupportedAlg,
		},
		{
			name: "tampered signature",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return tamperSignature(t, signedLogoutToken(nil)), nil
			},
			wantErr: oidc.ErrSignatureInvalid,
		},
		{
			name: "expired",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.Expiration = oidc.FromTime(time.Now().Add(-time.Hour))
				}), nil
			},
			wantErr: oidc.ErrExpired,
		},
		{
			name: "missing exp",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.Expiration = 0
				}), nil
			},
			wantErr: oidc.ErrExpired,
		},
		{
			name: "missing iat",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.IssuedAt = 0
				}), nil
			},
			wantErr: oidc.ErrIatMissing,
		},
		{
			name: "iat in future",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.IssuedAt = oidc.FromTime(time.Now().Add(time.Hour))
				}), nil
			},
			wantErr: oidc.ErrIatInFuture,
		},
		{
			name: "iat too old",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.IssuedAt = oidc.FromTime(time.Now().Add(-time.Hour))
				}), nil
			},
			wantErr: oidc.ErrIatToOld,
		},
		{
			name: "missing sub and sid",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.Subject = ""
					c.SessionID = ""
				}), nil
			},
			wantErr: oidc.ErrSubjectOrSessionIDMissing,
		},
		{
			name: "missing events",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.Events = nil
				}), nil
			},
			wantErr: oidc.ErrEventsInvalid,
		},
		{
			name: "events missing the back-channel logout member",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.Events = map[string]any{"urn:example:other": struct{}{}}
				}), nil
			},
			wantErr: oidc.ErrEventsInvalid,
		},
		{
			name: "event member not an object",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.Events = map[string]any{oidc.EventBackChannelLogout: "yes"}
				}), nil
			},
			wantErr: oidc.ErrEventsInvalid,
		},
		{
			name: "nonce present",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					c.Nonce = "12345"
				}), nil
			},
			wantErr: oidc.ErrNoncePresent,
		},
		{
			name: "nonce present but empty",
			tokenClaims: func() (string, *oidc.LogoutTokenClaims) {
				return signedLogoutToken(func(c *oidc.LogoutTokenClaims) {
					// an empty nonce is dropped from the typed claims by
					// omitempty, so smuggle it in via the custom claims map
					// to prove the raw payload check catches it
					c.Claims = map[string]any{"nonce": ""}
				}), nil
			},
			wantErr: oidc.ErrNoncePresent,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := tt.verifier
			if v == nil {
				v = verifier
			}
			token, want := tt.tokenClaims()
			got, err := VerifyLogoutToken[*oidc.LogoutTokenClaims](context.Background(), token, v)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, want, got)
			assert.Equal(t, tu.ValidJWTID, got.JWTID)
		})
	}
}
