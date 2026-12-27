package auroprint

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RevocationChecker reports whether an Android attestation certificate has been
// revoked. serial is the certificate serial number in lowercase hex, without
// leading zeros. Implementations must be safe for concurrent use.
type RevocationChecker interface {
	IsRevoked(ctx context.Context, serial string) (bool, error)
}

const (
	googleRevocationURL = "https://android.googleapis.com/attestation/status"

	// revocationMaxStale is how long the last downloaded list stays usable
	// while Google cannot be reached.
	revocationMaxStale = 7 * 24 * time.Hour

	revocationRetry   = 10 * time.Second
	revocationTimeout = 10 * time.Second
	revocationMaxSize = 64 << 20
)

var defaultRevocation RevocationChecker = &revocationList{url: googleRevocationURL, client: http.DefaultClient}

func checkRevocation(ctx context.Context, certs []*x509.Certificate, checker RevocationChecker) error {
	if checker == nil {
		checker = defaultRevocation
	}
	for i, cert := range certs {
		revoked, err := checker.IsRevoked(ctx, cert.SerialNumber.Text(16))
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRevocationUnavailable, err)
		}
		if revoked {
			return fmt.Errorf("certificate %d has been revoked", i)
		}
	}
	return nil
}

// revocationList downloads Google's list and caches it for as long as the
// response allows.
type revocationList struct {
	url    string
	client *http.Client

	mu        sync.Mutex
	revoked   map[string]struct{} // nil until the first download succeeds
	fetchedAt time.Time
	refreshAt time.Time
	lastErr   error
}

func (l *revocationList) IsRevoked(ctx context.Context, serial string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if t := now(); !t.Before(l.refreshAt) {
		revoked, maxAge, err := l.download(ctx)
		if err != nil {
			l.lastErr = err
			l.refreshAt = t.Add(revocationRetry)
		} else {
			l.revoked, l.fetchedAt, l.refreshAt = revoked, t, t.Add(maxAge)
		}
	}
	if l.revoked == nil || now().Sub(l.fetchedAt) > revocationMaxStale {
		return false, l.lastErr
	}
	_, found := l.revoked[serial]
	return found, nil
}

func (l *revocationList) download(ctx context.Context) (map[string]struct{}, time.Duration, error) {
	// The list is shared, so one caller giving up must not fail the download.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revocationTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.url, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("unexpected status %s", resp.Status)
	}

	var list struct {
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, revocationMaxSize)).Decode(&list); err != nil {
		return nil, 0, fmt.Errorf("invalid list: %w", err)
	}
	if list.Entries == nil {
		return nil, 0, fmt.Errorf("invalid list: no entries")
	}

	// Every listed certificate is revoked or suspended; neither is acceptable.
	revoked := make(map[string]struct{}, len(list.Entries))
	for serial := range list.Entries {
		revoked[strings.ToLower(serial)] = struct{}{}
	}
	return revoked, cacheDuration(resp.Header.Get("Cache-Control")), nil
}

// cacheDuration reads max-age, kept between five minutes and one day.
func cacheDuration(cacheControl string) time.Duration {
	const shortest, longest = 5 * time.Minute, 24 * time.Hour
	for _, directive := range strings.Split(cacheControl, ",") {
		value, ok := strings.CutPrefix(strings.TrimSpace(strings.ToLower(directive)), "max-age=")
		if !ok {
			continue
		}
		seconds, err := strconv.Atoi(value)
		if err != nil {
			break
		}
		return min(max(time.Duration(seconds)*time.Second, shortest), longest)
	}
	return longest
}
