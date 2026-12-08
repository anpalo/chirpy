package auth

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMakeAndValidateJWT(t *testing.T) {
	id := uuid.New()
	token, err := MakeJWT(id, "secret", time.Hour)
	if err != nil {
		t.Fatalf("MakeJWT error: %v", err)
	}
	got, err := ValidateJWT(token, "secret")
	if err != nil {
		t.Fatalf("ValidateJWT error: %v", err)
	}
	if got != id {
		t.Errorf("got %v, want %v", got, id)
	}
}

func TestExpiredJWT(t *testing.T) {
	token, _ := MakeJWT(uuid.New(), "secret", -time.Hour)
	if _, err := ValidateJWT(token, "secret"); err == nil {
		t.Error("expected error for expired token")
	}
}

func TestWrongSecretJWT(t *testing.T) {
	token, _ := MakeJWT(uuid.New(), "secret", time.Hour)
	if _, err := ValidateJWT(token, "wrong"); err == nil {
		t.Error("expected error for wrong secret")
	}
}
