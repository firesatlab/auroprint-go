package auroprint

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func fixTime(t *testing.T, at time.Time) *time.Time {
	t.Helper()
	old := now
	current := at
	now = func() time.Time { return current }
	t.Cleanup(func() { now = old })
	return &current
}

type revokedSerial string

func (s revokedSerial) IsRevoked(_ context.Context, serial string) (bool, error) {
	return serial == string(s), nil
}

type brokenChecker struct{}

func (brokenChecker) IsRevoked(context.Context, string) (bool, error) {
	return false, errors.New("offline")
}

func TestRevokedCertificateRejected(t *testing.T) {
	dev := newAndroidDevice(t)
	chain := attest(t, dev, goodAttestation())
	certs, err := parseChain(chain)
	if err != nil {
		t.Fatal(err)
	}
	for i, cert := range certs {
		opts := testOptions()
		opts.Revocation = revokedSerial(cert.SerialNumber.Text(16))
		wantError(t, Verify(context.Background(), dev.request(t, chain...), opts), fmt.Sprintf("certificate %d has been revoked", i))
	}
}

func TestRevocationFailureRejectsWithItsOwnError(t *testing.T) {
	dev := newAndroidDevice(t)
	opts := testOptions()
	opts.Revocation = brokenChecker{}
	r := Verify(context.Background(), dev.request(t, attest(t, dev, goodAttestation())...), opts)
	if r.Valid || !errors.Is(r.Error, ErrRevocationUnavailable) {
		t.Fatalf("Valid = %v, error = %v, want ErrRevocationUnavailable", r.Valid, r.Error)
	}
}

func TestRevocationListCaching(t *testing.T) {
	clock := fixTime(t, time.Unix(1_800_000_000, 0))
	requests, status := 0, http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(status)
		fmt.Fprint(w, `{"entries":{"abc123":{"status":"REVOKED"},"def456":{"status":"SUSPENDED"}}}`)
	}))
	defer srv.Close()
	list := &revocationList{url: srv.URL, client: srv.Client()}

	check := func(serial string, want bool, wantRequests int) {
		t.Helper()
		got, err := list.IsRevoked(context.Background(), serial)
		if err != nil || got != want {
			t.Fatalf("IsRevoked(%s) = %v, %v, want %v", serial, got, err, want)
		}
		if requests != wantRequests {
			t.Fatalf("requests = %d, want %d", requests, wantRequests)
		}
	}

	check("abc123", true, 1)
	check("def456", true, 1)
	check("999", false, 1)

	*clock = clock.Add(time.Hour)
	check("abc123", true, 2)

	// While Google is down the last list stays in use, with limited retries.
	status = http.StatusServiceUnavailable
	*clock = clock.Add(time.Hour)
	check("abc123", true, 3)
	check("abc123", true, 3)
	*clock = clock.Add(revocationRetry)
	check("abc123", true, 4)

	*clock = clock.Add(revocationMaxStale)
	if _, err := list.IsRevoked(context.Background(), "999"); err == nil {
		t.Fatal("outdated list still in use")
	}

	status = http.StatusOK
	*clock = clock.Add(revocationRetry)
	check("999", false, 6)
}

func TestRevocationListNeverLoaded(t *testing.T) {
	fixTime(t, time.Unix(1_800_000_000, 0))
	for name, body := range map[string]string{"not JSON": "<html>", "no entries": "{}"} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
			defer srv.Close()
			list := &revocationList{url: srv.URL, client: srv.Client()}
			for range 2 { // the second call is served from the failed state
				if _, err := list.IsRevoked(context.Background(), "abc123"); err == nil {
					t.Fatal("no error without a list")
				}
			}
		})
	}
}

func TestCacheDuration(t *testing.T) {
	for header, want := range map[string]time.Duration{
		"":                       24 * time.Hour,
		"public, max-age=3600":   time.Hour,
		"max-age=1":              5 * time.Minute,
		"max-age=99999999":       24 * time.Hour,
		"max-age=x":              24 * time.Hour,
		"no-cache":               24 * time.Hour,
		"private, MAX-AGE=43200": 12 * time.Hour,
	} {
		if got := cacheDuration(header); got != want {
			t.Errorf("cacheDuration(%q) = %v, want %v", header, got, want)
		}
	}
}
