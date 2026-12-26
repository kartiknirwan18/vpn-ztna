package identity_test

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/identity"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
)

func TestBuiltInMandatoryMFAReplayLockoutOriginAndMigration(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	var dataKey [32]byte
	_, _ = rand.Read(dataKey[:])

	var sentEmails []string
	svc, err := identity.NewBuiltInAuthService(st, clk, dataKey, "auth.acme.ztna", "https://auth.acme.ztna", func(to, subj, _ string) {
		sentEmails = append(sentEmails, to+":"+subj)
	})
	if err != nil {
		t.Fatal(err)
	}

	tid := uuid.New()
	if err := svc.SetTenantAuthMode(ctx, tid, "built-in"); err != nil {
		t.Fatal(err)
	}

	_, invTok, err := svc.CreateInvite(ctx, tid, "alice@acme.com", "admin", false)
	if err != nil {
		t.Fatal(err)
	}

	// Weak and breached passwords rejected.
	if _, err := svc.AcceptInvitePassword(ctx, tid, invTok, "short"); !errors.Is(err, identity.ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword, got %v", err)
	}
	if _, err := svc.AcceptInvitePassword(ctx, tid, invTok, "password1234"); !errors.Is(err, identity.ErrBreachedPassword) {
		t.Fatalf("expected ErrBreachedPassword, got %v", err)
	}

	uid, err := svc.AcceptInvitePassword(ctx, tid, invTok, "CorrectHorseBatteryStaple99!")
	if err != nil {
		t.Fatalf("AcceptInvitePassword: %v", err)
	}
	// Invite is single-use.
	if _, err := svc.AcceptInvitePassword(ctx, tid, invTok, "AnotherValidPass123!"); !errors.Is(err, identity.ErrInviteInvalid) {
		t.Fatalf("expected ErrInviteInvalid on reuse, got %v", err)
	}

	// No session issued without MFA factor enrolled.
	if _, err := svc.AuthenticatePasswordAndMFA(ctx, tid, "alice@acme.com", "CorrectHorseBatteryStaple99!", "", ""); !errors.Is(err, identity.ErrMFARequired) {
		t.Fatalf("expected ErrMFARequired before factor enrolled, got %v", err)
	}
	// SMS / email codes are never accepted.
	if err := svc.AuthenticateUnsupportedFactor("sms"); !errors.Is(err, identity.ErrMFARequired) {
		t.Fatalf("expected SMS rejected, got %v", err)
	}

	// Enrol TOTP (advance clock by 35s after confirm so next step allows verification).
	secret, _, err := svc.BeginTOTPEnrol(uid)
	if err != nil {
		t.Fatal(err)
	}
	code1, err := totp.GenerateCode(secret, clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	recoveryCodes, err := svc.ConfirmTOTPEnrol(ctx, uid, code1)
	if err != nil || len(recoveryCodes) != 10 {
		t.Fatalf("ConfirmTOTPEnrol failed: err=%v codes=%d", err, len(recoveryCodes))
	}

	clk.Advance(35 * time.Second)
	code2, err := totp.GenerateCode(secret, clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.AuthenticatePasswordAndMFA(ctx, tid, "alice@acme.com", "CorrectHorseBatteryStaple99!", code2, "")
	if err != nil || !res.SessionIssued || res.MFAMethod != "totp" {
		t.Fatalf("expected valid TOTP session, got res=%+v err=%v", res, err)
	}

	// Reused TOTP code in same step is refused.
	if _, err := svc.AuthenticatePasswordAndMFA(ctx, tid, "alice@acme.com", "CorrectHorseBatteryStaple99!", code2, ""); !errors.Is(err, identity.ErrTOTPReplay) {
		t.Fatalf("expected ErrTOTPReplay on reused TOTP code, got %v", err)
	}

	// Single-use recovery code works once, refused on reuse.
	resRC, err := svc.AuthenticatePasswordAndMFA(ctx, tid, "alice@acme.com", "CorrectHorseBatteryStaple99!", "", recoveryCodes[0])
	if err != nil || !resRC.SessionIssued {
		t.Fatalf("expected recovery code to work once, got err=%v", err)
	}
	if _, err := svc.AuthenticatePasswordAndMFA(ctx, tid, "alice@acme.com", "CorrectHorseBatteryStaple99!", "", recoveryCodes[0]); !errors.Is(err, identity.ErrRecoveryUsed) {
		t.Fatalf("expected ErrRecoveryUsed on reuse, got %v", err)
	}

	// Passkey registration & wrong-origin refusal.
	if err := svc.RegisterPasskeyCredential(ctx, uid, webauthn.Credential{ID: []byte("cred-1")}); err != nil {
		t.Fatal(err)
	}
	wrongOrigin := []byte(`{"type":"webauthn.get","origin":"https://evil.attacker.com"}`)
	if _, err := svc.AuthenticatePasskey(ctx, tid, uid, wrongOrigin, 1); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("expected wrong-origin passkey assertion refused, got %v", err)
	}
	goodOrigin := []byte(`{"type":"webauthn.get","origin":"https://auth.acme.ztna"}`)
	pkRes, err := svc.AuthenticatePasskey(ctx, tid, uid, goodOrigin, 2)
	if err != nil || !pkRes.SessionIssued || pkRes.MFAMethod != "passkey" {
		t.Fatalf("expected passkey session, got %+v err=%v", pkRes, err)
	}

	// 5 failed attempts trigger progressive delay on the 6th attempt.
	for i := 0; i < 5; i++ {
		_, _ = svc.AuthenticatePasswordAndMFA(ctx, tid, "alice@acme.com", "WrongPassword123!", "", "")
	}
	sixthRes, sixthErr := svc.AuthenticatePasswordAndMFA(ctx, tid, "alice@acme.com", "WrongPassword123!", "", "")
	if !errors.Is(sixthErr, identity.ErrAccountLocked) || sixthRes.LockoutDelay <= 0 {
		t.Fatalf("expected progressive lockout delay on 6th attempt, got res=%+v err=%v", sixthRes, sixthErr)
	}

	// Admin MFA reset emails user and clears factors.
	clk.Advance(time.Hour)
	if err := svc.AdminResetMFA(ctx, tid, uid, "sec-admin", nil); err != nil {
		t.Fatal(err)
	}
	if len(sentEmails) == 0 {
		t.Fatal("expected email notification on MFA reset")
	}

	// Switching tenant to external disables local credentials.
	if err := svc.SetTenantAuthMode(ctx, tid, "external"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthenticatePasswordAndMFA(ctx, tid, "alice@acme.com", "CorrectHorseBatteryStaple99!", "", ""); !errors.Is(err, identity.ErrBuiltInDisabled) {
		t.Fatalf("expected ErrBuiltInDisabled after switching to external mode, got %v", err)
	}
}
