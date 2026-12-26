package crypto

import (
	"testing"
)

func TestAES256GCMRoundTripAndKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	b1, err := NewBox("", dir)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := b1.Encrypt("super-secret-webhook-token")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := b1.Encrypt("super-secret-webhook-token")
	if err != nil {
		t.Fatal(err)
	}
	if c1 == c2 {
		t.Fatal("expected random nonces so identical plaintexts produce distinct ciphertexts")
	}

	// Reload from persisted .master.key in same dataDir
	b2, err := NewBox("", dir)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := b2.Decrypt(c1)
	if err != nil || plain != "super-secret-webhook-token" {
		t.Fatalf("decryption across reload failed: plain=%q err=%v", plain, err)
	}

	// Tampered ciphertext must fail authentication
	if _, err := b2.Decrypt(c1[:len(c1)-2] + "AA"); err == nil {
		t.Fatal("expected tampered GCM ciphertext to fail decryption")
	}
}
