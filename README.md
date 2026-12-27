# auroprint-go

Go library for server-side verification of [auroprint](https://github.com/firesatlab/auroprint-flutter) device fingerprints.

## Installation

```bash
go get github.com/firesatlab/auroprint-go
```

Version 0.3.0 needs version 0.2.0 or later of the Flutter plugin.

## Usage

A device registers once. After that, every request is checked against the key it
registered.

### 1. Configure your apps

```go
var opts = &auroprint.VerifyOptions{
    AndroidApps: []auroprint.AndroidApp{{
        PackageName: "com.example.app",
        // The app signing key certificate from Play Console, not the upload key.
        SigningCertSHA256: []string{"AA:BB:CC:..."},
    }},
    AppleApps: []auroprint.AppleApp{{
        TeamID:   "ABCDE12345",
        BundleID: "com.example.app",
    }},
}
```

### 2. Register a device

Give the client a one-time challenge:

```go
challenge, err := auroprint.NewChallenge()
// Store it with a short expiry, then send it to the client.
```

Verify what the client sends back. Take the challenge from your own storage, and
delete it before verifying so that it cannot be used twice:

```go
var req auroprint.Request
if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
    // ...
}

result := auroprint.VerifyRegistration(ctx, req, challenge, opts)
if !result.Valid {
    // See "Errors" below.
}
saveDevice(result.Device) // by result.Device.ID; replaces an earlier key
```

A known device ID registering again is normal: reinstalling an Android app creates
a new key.

### 3. Verify requests

```go
lookup := func(ctx context.Context, deviceID string) (*auroprint.Device, error) {
    return loadDevice(ctx, deviceID) // nil if there is none
}

result := auroprint.VerifyRegistered(ctx, req, lookup, opts)
if errors.Is(result.Error, auroprint.ErrNotRegistered) {
    // Ask the client to register again.
}
if !result.Valid {
    // Reject.
}

// Anti-replay: check the time in both directions, then the nonce.
age := time.Now().Unix() - result.Payload.Timestamp
if age > 30 || age < -30 {
    // Reject.
}
// Reject result.Payload.Nonce if you have seen it before.
```

### Without registration

`Verify` checks a single Android request on its own, using the attestation chain
that every request carries. It needs no storage, but it proves less:

- It cannot attest iOS devices.
- It cannot tell whether the key is fresh, because no server challenge is involved.
- It does not enforce certificate expiry. On newer devices the certificates expire
  within weeks, while the key and its chain stay in use.
- It does not tie a device ID to one key.

## What is verified

**Android registration**

- The certificate chain ends in a Google hardware attestation root
- No certificate is on Google's revocation list
- Remotely provisioned certificates are within their validity period
- The key was generated in a TEE or StrongBox, for your challenge
- The bootloader is locked and the system is unmodified
- The key was created by one of your `AndroidApps`: package name and signing certificate

**iOS registration**

- The App Attest certificate chain ends in Apple's root
- The attestation was made by one of your `AppleApps`, in the production environment
- It covers this exact payload: device ID, signing key and challenge

**Every request**

- The signature matches the registered key
- A Play Integrity token, if sent or required, was requested by your app for this
  exact payload, and its device and app verdicts pass

## What is not verified

- **Replay.** Check timestamps and nonces as shown above, and accept each challenge once.
- **Revocation after registration.** The list is consulted when a device registers.
- **App Attest risk metrics.** The receipt is not used.
- **Post-quantum (ML-DSA) attestation keys.** The plugin does not create them.

## Errors

A failed verification is not always the client's fault. Check these with
`errors.Is` before you hold a failure against a user:

| Error | Meaning |
|---|---|
| `ErrConfig` | `VerifyOptions` is incomplete. |
| `ErrRevocationUnavailable` | Google's revocation list could not be loaded. The client can try again. |
| `ErrNotRegistered` | The device is unknown or has a new key. The client has to register again. |

Play Integrity errors can also come from Google's service being unavailable.

## Revocation list

Google's list is downloaded on first use and cached for as long as Google allows,
at most one day. If Google cannot be reached, the last list stays in use for up to
seven days. The server needs access to `https://android.googleapis.com`. To use
another source, set `VerifyOptions.Revocation`.

## Options

| Option | Effect |
|---|---|
| `AndroidApps` | Apps allowed to create Android keys. Required for Android. |
| `AppleApps` | Apps allowed to register from iOS. Required for iOS. |
| `RequirePlayIntegrity` | Reject requests without a Play Integrity token. Devices proven to be iOS are exempt. |
| `PlayIntegrityPackageName` | Your package name. Required if tokens are sent. |
| `GoogleCredentialsJSON` | Service account for the Play Integrity API. Default credentials if empty. |
| `PlayIntegrityMaxAgeSeconds` | Extra age limit for tokens. |
| `Revocation` | Your own revocation source. |
| `AllowUnverifiedBoot` | Accept unlocked or custom Android systems. Check `Result.BootVerified`. |
| `AllowUnattested` | Accept requests without attestation. Anyone can create those without a phone; check `Result.Attested`. |
| `AllowAppAttestDevelopment` | Accept App Attest's development environment. Development only. |
| `SkipAttestationVerification` | Turn attestation checks off. Development only. |

## License

MIT
