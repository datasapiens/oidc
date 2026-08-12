package rp

import (
	"context"
	"time"

	"github.com/datasapiens/oidc/v3/pkg/client"
	"github.com/datasapiens/oidc/v3/pkg/oidc"
)

// LogoutTokenVerifier verifies logout tokens received on a back-channel
// logout URI, as specified in OpenID Connect Back-Channel Logout 1.0.
// https://openid.net/specs/openid-connect-backchannel-1_0.html
type LogoutTokenVerifier oidc.Verifier

// LogoutTokenVerifierOption is the type for providing dynamic options to the LogoutTokenVerifier.
type LogoutTokenVerifierOption func(*LogoutTokenVerifier)

// WithSupportedLogoutTokenSigningAlgorithms overwrites the default RS256, ES256 and PS256 signing algorithms.
func WithSupportedLogoutTokenSigningAlgorithms(algs ...string) LogoutTokenVerifierOption {
	return func(v *LogoutTokenVerifier) {
		v.SupportedSignAlgs = algs
	}
}

// WithLogoutTokenIssuedAtOffset mitigates the risk of iat to be in the future
// because of clock skews with the ability to add an offset to the current time.
func WithLogoutTokenIssuedAtOffset(offset time.Duration) LogoutTokenVerifierOption {
	return func(v *LogoutTokenVerifier) {
		v.Offset = offset
	}
}

// WithLogoutTokenIssuedAtMaxAge provides the ability to define the maximum duration between iat and now.
func WithLogoutTokenIssuedAtMaxAge(maxAge time.Duration) LogoutTokenVerifierOption {
	return func(v *LogoutTokenVerifier) {
		v.MaxAgeIAT = maxAge
	}
}

// NewLogoutTokenVerifier returns a LogoutTokenVerifier suitable for logout token verification.
// The arguments match the corresponding fields of an IDTokenVerifier, so the verifier
// can be assembled from a RelyingParty's IDTokenVerifier or directly from provider
// configuration.
func NewLogoutTokenVerifier(issuers []string, clientID string, keySet oidc.KeySet, options ...LogoutTokenVerifierOption) *LogoutTokenVerifier {
	v := &LogoutTokenVerifier{
		Issuers:  issuers,
		ClientID: clientID,
		KeySet:   keySet,
		Offset:   time.Second,
	}

	for _, opt := range options {
		opt(v)
	}

	return v
}

// VerifyLogoutToken validates a logout token according to
// OpenID Connect Back-Channel Logout 1.0, section 2.6:
// signature and signing algorithm, the iss, aud, exp and iat claims,
// presence of a sub and/or sid claim, presence of the back-channel logout
// member in the events claim and absence of a nonce claim.
// https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation
//
// Replay detection on the jti claim (section 2.6, step 8) is the caller's
// responsibility; the jti is available on the returned claims.
func VerifyLogoutToken[C oidc.Claims](ctx context.Context, token string, v *LogoutTokenVerifier) (claims C, err error) {
	ctx, span := client.Tracer.Start(ctx, "VerifyLogoutToken")
	defer span.End()

	var nilClaims C

	decrypted, err := oidc.DecryptToken(token)
	if err != nil {
		return nilClaims, err
	}
	payload, err := oidc.ParseToken(decrypted, &claims)
	if err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckIssuer(claims, v.Issuers); err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckAudience(claims, v.ClientID); err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckSignature(ctx, decrypted, payload, claims, v.SupportedSignAlgs, v.KeySet); err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckExpiration(claims, v.Offset); err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckIssuedAt(claims, v.MaxAgeIAT, v.Offset); err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckLogoutTokenSubjectOrSessionID(payload); err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckLogoutTokenEvents(payload); err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckLogoutTokenNonceAbsent(payload); err != nil {
		return nilClaims, err
	}

	return claims, nil
}
