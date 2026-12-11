package main

import (
	"strings"
	"testing"
)

func TestMFASecretEncryption(t *testing.T) {
	secret, err := newTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	application := &app{jwtKey: []byte(strings.Repeat("k", 32))}
	encrypted, err := application.encryptMFASecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	if encrypted == secret || strings.Contains(encrypted, secret) {
		t.Fatal("stored authenticator secret must be encrypted")
	}
	decrypted, err := application.decryptMFASecret(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted != secret {
		t.Fatal("decrypted authenticator secret did not match original")
	}
	otherKey := &app{jwtKey: []byte(strings.Repeat("x", 32))}
	if _, err := otherKey.decryptMFASecret(encrypted); err == nil {
		t.Fatal("secret must not decrypt with a different application key")
	}
}
