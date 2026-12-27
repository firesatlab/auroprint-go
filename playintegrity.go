package auroprint

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/api/option"
	"google.golang.org/api/playintegrity/v1"
)

// verifyIntegrityToken verifies the Play Integrity token if one was sent and
// reports whether it did. platform is what attestation proved, if anything.
func verifyIntegrityToken(ctx context.Context, req Request, platform Platform, opts *VerifyOptions) (bool, error) {
	if req.IntegrityToken == "" {
		if opts.RequirePlayIntegrity && platform != PlatformIOS {
			return false, errors.New("play integrity token missing")
		}
		return false, nil
	}
	if opts.PlayIntegrityPackageName == "" {
		return false, fmt.Errorf("%w: PlayIntegrityPackageName required when IntegrityToken is provided", ErrConfig)
	}
	if err := verifyPlayIntegrity(ctx, req, opts); err != nil {
		return false, fmt.Errorf("play integrity verification failed: %w", err)
	}
	return true, nil
}

// verifyPlayIntegrity checks device and app integrity with Google Play Integrity API.
func verifyPlayIntegrity(ctx context.Context, req Request, opts *VerifyOptions) error {
	var clientOpts []option.ClientOption
	if len(opts.GoogleCredentialsJSON) > 0 {
		clientOpts = append(clientOpts, option.WithCredentialsJSON(opts.GoogleCredentialsJSON))
	}

	service, err := playintegrity.NewService(ctx, clientOpts...)
	if err != nil {
		return fmt.Errorf("failed to create integrity service: %w", err)
	}

	response, err := service.V1.DecodeIntegrityToken(
		opts.PlayIntegrityPackageName,
		&playintegrity.DecodeIntegrityTokenRequest{IntegrityToken: req.IntegrityToken},
	).Context(ctx).Do()
	if err != nil {
		return fmt.Errorf("failed to decode integrity token: %w", err)
	}

	return checkIntegrityVerdict(response.TokenPayloadExternal, integrityNonce(req.Payload), opts, now())
}

// integrityNonce is the nonce a token must carry to belong to payload. The
// client computes the same value (AuroprintResult.integrityNonce).
func integrityNonce(payload string) string {
	h := sha256.Sum256([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// checkIntegrityVerdict applies the integrity policy to a decoded token.
func checkIntegrityVerdict(verdict *playintegrity.TokenPayloadExternal, nonce string, opts *VerifyOptions, now time.Time) error {
	if verdict == nil {
		return errors.New("empty integrity verdict")
	}

	// The token must have been requested by this app. A Cloud project linked
	// to several apps can decode tokens from any of them.
	if verdict.RequestDetails == nil {
		return errors.New("play integrity token missing request details")
	}
	if verdict.RequestDetails.RequestPackageName != opts.PlayIntegrityPackageName {
		return errors.New("play integrity token was requested by a different app")
	}

	// The token must have been requested for this payload. Otherwise a token
	// from a genuine device could be attached to any request.
	if strings.TrimRight(verdict.RequestDetails.Nonce, "=") != nonce {
		return errors.New("play integrity nonce does not match the payload")
	}

	// Check device integrity
	if verdict.DeviceIntegrity == nil || len(verdict.DeviceIntegrity.DeviceRecognitionVerdict) == 0 {
		return errors.New("no device integrity verdict")
	}

	// Accept MEETS_DEVICE_INTEGRITY or MEETS_STRONG_INTEGRITY
	deviceOK := false
	for _, v := range verdict.DeviceIntegrity.DeviceRecognitionVerdict {
		if v == "MEETS_DEVICE_INTEGRITY" || v == "MEETS_STRONG_INTEGRITY" {
			deviceOK = true
			break
		}
	}
	if !deviceOK {
		return errors.New("device integrity check failed - possibly rooted or emulator")
	}

	// Check app integrity
	if verdict.AppIntegrity == nil {
		return errors.New("no app integrity verdict")
	}
	if verdict.AppIntegrity.AppRecognitionVerdict != "PLAY_RECOGNIZED" {
		return errors.New("app not recognized - possibly modified or sideloaded")
	}

	// Optional: Verify timestamp freshness to prevent old token replay
	if opts.PlayIntegrityMaxAgeSeconds > 0 {
		if verdict.RequestDetails.TimestampMillis == 0 {
			return errors.New("play integrity token missing timestamp")
		}

		tokenAge := now.Unix() - verdict.RequestDetails.TimestampMillis/1000
		if tokenAge > opts.PlayIntegrityMaxAgeSeconds {
			return fmt.Errorf("play integrity token too old (%d seconds, max allowed: %d)", tokenAge, opts.PlayIntegrityMaxAgeSeconds)
		}

		// Also check for future timestamps (clock skew protection)
		if tokenAge < -30 {
			return fmt.Errorf("play integrity token timestamp is in the future (%d seconds ahead)", -tokenAge)
		}
	}

	return nil
}
