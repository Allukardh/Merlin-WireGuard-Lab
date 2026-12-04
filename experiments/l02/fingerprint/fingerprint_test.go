package main

import (
 "crypto/ecdh"
 "crypto/sha512"
 "encoding/base64"
 "errors"
 "testing"
)

// Local-only proof of concept for the fingerprint format documented by
// ProtonVPN/python-proton-vpn-api-core. Inputs must be synthetic in this lab.
func fingerprint(encoded string) (string, error) {
 raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
 if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != encoded {
  return "", errors.New("invalid X25519 key encoding")
 }
 defer clear(raw)
 var nz byte
 for _, b := range raw { nz |= b }
 if nz == 0 { return "", errors.New("zero key") }
 key, err := ecdh.X25519().NewPrivateKey(raw)
 if err != nil { return "", errors.New("invalid X25519 key") }
 hash := sha512.Sum512(key.PublicKey().Bytes())
 return base64.StdEncoding.EncodeToString(hash[:]), nil
}

func TestFingerprint(t *testing.T) {
 const fixture = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
 const expected = "vezp4r4g24w3tRpsDa3+5xlKb22SqkxOA2CNvSc9y77yLehpc5Z7F2mHI3/NRRQpV5l0LMHvxHi6WC5jUjvO/w=="
 got, err := fingerprint(fixture)
 if err != nil || got != expected { t.Fatal("independent reference mismatch") }
 for _, s := range []string{"", "invalid!", fixture+"\n", fixture[:len(fixture)-1], base64.StdEncoding.EncodeToString(make([]byte,31)), base64.StdEncoding.EncodeToString(make([]byte,33)), base64.StdEncoding.EncodeToString(make([]byte,32))} {
  if _, err := fingerprint(s); err == nil { t.Fatal("invalid fixture accepted") }
 }
 // Different effective key material must not match this reference.
 other := make([]byte,32); other[1]=42
 if f, err := fingerprint(base64.StdEncoding.EncodeToString(other)); err != nil || f == expected { t.Fatal("different key fixture mismatch") }
}
