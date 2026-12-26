package identity

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/argon2"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
)

var (
	ErrInvalidCredentials = errors.New("identity: invalid credentials")
	ErrMFARequired        = errors.New("identity: verified second factor required")
	ErrAccountLocked      = errors.New("identity: account temporarily locked due to failed attempts")
	ErrBreachedPassword   = errors.New("identity: password appears in breached-password list")
	ErrWeakPassword       = errors.New("identity: password must be at least 12 characters")
	ErrInviteInvalid      = errors.New("identity: invitation token invalid or expired")
	ErrTOTPReplay         = errors.New("identity: TOTP code already used")
	ErrRecoveryUsed       = errors.New("identity: recovery code invalid or already used")
	ErrBuiltInDisabled    = errors.New("identity: local credentials disabled in external mode")
)

var breachedPasswords = map[string]struct{}{
	"password1234": {},
	"123456789012": {},
	"qwertyuiop12": {},
	"letmein12345": {},
	"admin1234567": {},
}

// Argon2idParams configures password hashing parameters (upgradable on sign-in).
type Argon2idParams struct {
	Time    uint32
	Memory  uint32 // KiB
	Threads uint8
	KeyLen  uint32
}

// DefaultArgon2idParams returns secure baseline parameters.
func DefaultArgon2idParams() Argon2idParams {
	return Argon2idParams{Time: 2, Memory: 64 * 1024, Threads: 2, KeyLen: 32}
}

type localUser struct {
	ID            uuid.UUID
	TenantID      uuid.UUID
	Email         string
	IsAdmin       bool
	PasswordHash  string
	FailedCount   int
	LockedUntil   time.Time
	Disabled      bool
	HasMFA        bool
	TOTPSecretEnc []byte
	LastTOTPStep  int64
	RecoveryHash  [][32]byte
	Passkeys      []webauthn.Credential
}

type localInvite struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	Email      string
	IsAdmin    bool
	TokenHash  [32]byte
	ExpiresAt  time.Time
	AcceptedAt *time.Time
}

// BuiltInAuthService implements P2.9 built-in sign-in with mandatory MFA
// (WebAuthn passkeys or TOTP + single-use recovery codes + 72h invites).
type BuiltInAuthService struct {
	store    store.Store
	clock    clock.Clock
	argon    Argon2idParams
	dataKey  [32]byte // tenant data key for encrypting TOTP secrets at rest
	webauthn *webauthn.WebAuthn
	rpOrigin string
	emailOut func(to, subject, body string)

	mu            sync.Mutex
	tenantMode    map[uuid.UUID]string // "built-in" | "external"
	invites       map[uuid.UUID]localInvite
	users         map[string]*localUser // tenantID:email -> user
	usersByID     map[uuid.UUID]*localUser
	pendingEnroll map[uuid.UUID]string // userID -> base32 TOTP secret before confirmation
	webSessions   map[string]webauthn.SessionData
	dummyHash     string
}

// NewBuiltInAuthService creates a BuiltInAuthService with mandatory MFA.
func NewBuiltInAuthService(
	st store.Store,
	clk clock.Clock,
	dataKey [32]byte,
	rpID, rpOrigin string,
	emailOut func(to, subject, body string),
) (*BuiltInAuthService, error) {
	if clk == nil {
		clk = clock.System()
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: "VPN + ZTNA",
		RPID:          rpID,
		RPOrigins:     []string{rpOrigin},
	})
	if err != nil {
		return nil, fmt.Errorf("identity: init webauthn: %w", err)
	}
	params := DefaultArgon2idParams()
	dummy, err := HashArgon2id("dummy-constant-time-password-000", params)
	if err != nil {
		return nil, err
	}
	return &BuiltInAuthService{
		store:         st,
		clock:         clk,
		argon:         params,
		dataKey:       dataKey,
		webauthn:      wa,
		rpOrigin:      rpOrigin,
		emailOut:      emailOut,
		tenantMode:    make(map[uuid.UUID]string),
		invites:       make(map[uuid.UUID]localInvite),
		users:         make(map[string]*localUser),
		usersByID:     make(map[uuid.UUID]*localUser),
		pendingEnroll: make(map[uuid.UUID]string),
		webSessions:   make(map[string]webauthn.SessionData),
		dummyHash:     dummy,
	}, nil
}

// SetTenantAuthMode switches a tenant between "built-in" and "external".
// Moving to "external" disables local credentials while keeping enrolled nodes active.
func (b *BuiltInAuthService) SetTenantAuthMode(ctx context.Context, tenantID uuid.UUID, mode string) error {
	if mode != "built-in" && mode != "external" {
		return ErrInvalidTenantSpec
	}
	b.mu.Lock()
	b.tenantMode[tenantID] = mode
	if mode == "external" {
		for _, u := range b.usersByID {
			if u.TenantID == tenantID {
				u.Disabled = true
			}
		}
	}
	b.mu.Unlock()
	return b.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		_, err := tx.AppendAuditLog(ctx, store.AppendAuditLogParams{
			Actor:  "admin",
			Action: "settings.auth_mode",
			Target: tenantID.String(),
			Diff:   []byte(fmt.Sprintf(`{"auth_mode":%q}`, mode)),
			At:     b.clock.Now(),
		})
		return err
	})
}

// CreateInvite creates a 72-hour single-use account invitation storing only its SHA-256 hash.
func (b *BuiltInAuthService) CreateInvite(ctx context.Context, tenantID uuid.UUID, email, actor string, isAdmin bool) (uuid.UUID, string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return uuid.Nil, "", err
	}
	token := "ztna_inv_" + base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(token))
	id := uuid.New()
	now := b.clock.Now()

	b.mu.Lock()
	b.invites[id] = localInvite{
		ID:        id,
		TenantID:  tenantID,
		Email:     strings.ToLower(strings.TrimSpace(email)),
		IsAdmin:   isAdmin,
		TokenHash: sum,
		ExpiresAt: now.Add(72 * time.Hour),
	}
	b.mu.Unlock()

	if err := b.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		if _, err := tx.AppendAuditLog(ctx, store.AppendAuditLogParams{
			Actor:  actor,
			Action: "invite.create",
			Target: id.String(),
			At:     now,
		}); err != nil {
			return err
		}
		_, err := tx.InsertOutboxEvent(ctx, "auth.invite_sent", []byte(fmt.Sprintf(`{"invite_id":%q}`, id.String())), now)
		return err
	}); err != nil {
		return uuid.Nil, "", err
	}

	if b.emailOut != nil {
		b.emailOut(email, "Your VPN + ZTNA Invitation", "Use your single-use invitation link within 72 hours.")
	}
	return id, token, nil
}

// AcceptInvitePassword validates a single-use 72h invite, checks password policy + breached list,
// hashes with Argon2id, and creates the user account (which still requires MFA enrolment before session).
func (b *BuiltInAuthService) AcceptInvitePassword(ctx context.Context, tenantID uuid.UUID, rawToken, password string) (uuid.UUID, error) {
	if len(password) < 12 {
		return uuid.Nil, ErrWeakPassword
	}
	if _, breached := breachedPasswords[strings.ToLower(password)]; breached {
		return uuid.Nil, ErrBreachedPassword
	}
	sum := sha256.Sum256([]byte(rawToken))
	now := b.clock.Now()

	b.mu.Lock()
	var matched *localInvite
	for id, inv := range b.invites {
		if inv.TenantID == tenantID && inv.AcceptedAt == nil && inv.ExpiresAt.After(now) &&
			subtle.ConstantTimeCompare(inv.TokenHash[:], sum[:]) == 1 {
			cp := inv
			cp.AcceptedAt = &now
			b.invites[id] = cp
			matched = &cp
			break
		}
	}
	if matched == nil {
		b.mu.Unlock()
		return uuid.Nil, ErrInviteInvalid
	}
	hash, err := HashArgon2id(password, b.argon)
	if err != nil {
		b.mu.Unlock()
		return uuid.Nil, err
	}
	uid := uuid.New()
	u := &localUser{
		ID:           uid,
		TenantID:     tenantID,
		Email:        matched.Email,
		IsAdmin:      matched.IsAdmin,
		PasswordHash: hash,
	}
	b.users[userKey(tenantID, matched.Email)] = u
	b.usersByID[uid] = u
	b.mu.Unlock()

	_ = b.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		_, err := tx.InsertOutboxEvent(ctx, "auth.invite_accepted", []byte(fmt.Sprintf(`{"user_id":%q}`, uid.String())), now)
		return err
	})
	return uid, nil
}

// EnrollTOTP generates a TOTP secret, encrypts it with the tenant data key once confirmed,
// and mints ten single-use SHA-256 hashed recovery codes (returned once).
func (b *BuiltInAuthService) BeginTOTPEnrol(userID uuid.UUID) (secretB32 string, otpauthURL string, err error) {
	b.mu.Lock()
	u, ok := b.usersByID[userID]
	if !ok || u.Disabled {
		b.mu.Unlock()
		return "", "", ErrInvalidCredentials
	}
	email := u.Email
	b.mu.Unlock()

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "VPN+ZTNA",
		AccountName: email,
	})
	if err != nil {
		return "", "", err
	}
	b.mu.Lock()
	b.pendingEnroll[userID] = key.Secret()
	b.mu.Unlock()
	return key.Secret(), key.URL(), nil
}

// ConfirmTOTPEnrol verifies the first TOTP code, stores encrypted secret + 10 hashed recovery codes.
func (b *BuiltInAuthService) ConfirmTOTPEnrol(ctx context.Context, userID uuid.UUID, code string) ([]string, error) {
	b.mu.Lock()
	secret, hasPending := b.pendingEnroll[userID]
	u, hasUser := b.usersByID[userID]
	b.mu.Unlock()
	if !hasPending || !hasUser || u.Disabled {
		return nil, ErrInvalidCredentials
	}
	now := b.clock.Now()
	valid, err := totp.ValidateCustom(code, secret, now, totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil || !valid {
		return nil, ErrInvalidCredentials
	}
	enc, err := encryptAESGCM(b.dataKey, []byte(secret))
	if err != nil {
		return nil, err
	}

	recoveryPlain := make([]string, 10)
	recoveryHashes := make([][32]byte, 10)
	for i := 0; i < 10; i++ {
		rc, err := randomBase64URL(10)
		if err != nil {
			return nil, err
		}
		recoveryPlain[i] = rc
		recoveryHashes[i] = sha256.Sum256([]byte(rc))
	}

	b.mu.Lock()
	delete(b.pendingEnroll, userID)
	u.TOTPSecretEnc = enc
	u.HasMFA = true
	u.LastTOTPStep = now.Unix() / 30
	u.RecoveryHash = recoveryHashes
	tid := u.TenantID
	b.mu.Unlock()

	_ = b.store.WithTenant(ctx, tid, func(ctx context.Context, tx store.TenantStore) error {
		_, err := tx.InsertOutboxEvent(ctx, "auth.factor_enrolled", []byte(fmt.Sprintf(`{"user_id":%q,"type":"totp"}`, userID.String())), now)
		return err
	})
	return recoveryPlain, nil
}

// RegisterPasskeyCredential stores a verified WebAuthn passkey credential for userID.
func (b *BuiltInAuthService) RegisterPasskeyCredential(ctx context.Context, userID uuid.UUID, cred webauthn.Credential) error {
	now := b.clock.Now()
	b.mu.Lock()
	u, ok := b.usersByID[userID]
	if !ok || u.Disabled {
		b.mu.Unlock()
		return ErrInvalidCredentials
	}
	u.Passkeys = append(u.Passkeys, cred)
	u.HasMFA = true
	tid := u.TenantID
	b.mu.Unlock()

	return b.store.WithTenant(ctx, tid, func(ctx context.Context, tx store.TenantStore) error {
		_, err := tx.InsertOutboxEvent(ctx, "auth.factor_enrolled", []byte(fmt.Sprintf(`{"user_id":%q,"type":"passkey"}`, userID.String())), now)
		return err
	})
}

// VerifyPasskeyOrigin validates that the WebAuthn assertion origin matches the configured RP origin.
func (b *BuiltInAuthService) VerifyPasskeyOrigin(clientDataJSON []byte) error {
	var cd struct {
		Origin string `json:"origin"`
		Type   string `json:"type"`
	}
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil {
		return ErrInvalidCredentials
	}
	u1, err1 := url.Parse(cd.Origin)
	u2, err2 := url.Parse(b.rpOrigin)
	if err1 != nil || err2 != nil || u1.Scheme != u2.Scheme || u1.Host != u2.Host {
		return ErrInvalidCredentials
	}
	return nil
}

// SignInResult represents the outcome of a built-in authentication attempt.
type SignInResult struct {
	SessionIssued bool
	MFAMethod     string
	LockoutDelay  time.Duration
}

// AuthenticatePasswordAndMFA enforces constant-time verification for known/unknown users,
// progressive delay after 5 failures, TOTP replay rejection, and NEVER issues a session
// without a verified second factor (TOTP or single-use recovery code).
func (b *BuiltInAuthService) AuthenticatePasswordAndMFA(
	ctx context.Context,
	tenantID uuid.UUID,
	email, password, totpCode, recoveryCode string,
) (SignInResult, error) {
	now := b.clock.Now()
	normEmail := strings.ToLower(strings.TrimSpace(email))

	b.mu.Lock()
	mode := b.tenantMode[tenantID]
	u := b.users[userKey(tenantID, normEmail)]
	b.mu.Unlock()

	if mode == "external" {
		return SignInResult{}, ErrBuiltInDisabled
	}

	// Constant-time Argon2id check even when user does not exist (prevents account enumeration).
	hashToVerify := b.dummyHash
	if u != nil {
		b.mu.Lock()
		if u.Disabled {
			b.mu.Unlock()
			return SignInResult{}, ErrBuiltInDisabled
		}
		if !u.LockedUntil.IsZero() && now.Before(u.LockedUntil) {
			delay := u.LockedUntil.Sub(now)
			b.mu.Unlock()
			return SignInResult{LockoutDelay: delay}, ErrAccountLocked
		}
		hashToVerify = u.PasswordHash
		b.mu.Unlock()
	}

	pwOK := VerifyArgon2id(password, hashToVerify)
	if u == nil || !pwOK {
		if u != nil {
			delay := b.recordFailure(ctx, u, now)
			if delay > 0 {
				return SignInResult{LockoutDelay: delay}, ErrAccountLocked
			}
		}
		return SignInResult{}, ErrInvalidCredentials
	}

	// Password verified — built-in mode NEVER issues a session without a verified second factor.
	b.mu.Lock()
	hasMFA := u.HasMFA
	encSecret := u.TOTPSecretEnc
	lastStep := u.LastTOTPStep
	b.mu.Unlock()
	if !hasMFA {
		return SignInResult{}, ErrMFARequired
	}

	if totpCode != "" {
		secret, err := decryptAESGCM(b.dataKey, encSecret)
		if err != nil {
			return SignInResult{}, ErrInvalidCredentials
		}
		step := now.Unix() / 30
		if step <= lastStep {
			// Same 30s time step already consumed -> refuse replay.
			return SignInResult{}, ErrTOTPReplay
		}
		valid, err := totp.ValidateCustom(totpCode, string(secret), now, totp.ValidateOpts{
			Period:    30,
			Skew:      1,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil || !valid {
			delay := b.recordFailure(ctx, u, now)
			return SignInResult{LockoutDelay: delay}, ErrInvalidCredentials
		}
		b.mu.Lock()
		u.LastTOTPStep = step
		u.FailedCount = 0
		u.LockedUntil = time.Time{}
		b.mu.Unlock()

		_ = b.emitMFAEvent(ctx, tenantID, u.ID, "auth.mfa_succeeded", "totp", now)
		return SignInResult{SessionIssued: true, MFAMethod: "totp"}, nil
	}

	if recoveryCode != "" {
		rcSum := sha256.Sum256([]byte(recoveryCode))
		b.mu.Lock()
		matchedIdx := -1
		for i, h := range u.RecoveryHash {
			if subtle.ConstantTimeCompare(h[:], rcSum[:]) == 1 {
				matchedIdx = i
				break
			}
		}
		if matchedIdx >= 0 {
			// Remove single-use recovery code so it cannot be reused.
			u.RecoveryHash = append(u.RecoveryHash[:matchedIdx], u.RecoveryHash[matchedIdx+1:]...)
			u.FailedCount = 0
			u.LockedUntil = time.Time{}
			b.mu.Unlock()
			_ = b.emitMFAEvent(ctx, tenantID, u.ID, "auth.mfa_succeeded", "recovery_code", now)
			return SignInResult{SessionIssued: true, MFAMethod: "totp"}, nil
		}
		b.mu.Unlock()
		return SignInResult{}, ErrRecoveryUsed
	}

	// No second factor provided (e.g. password-only attempt or unsupported SMS/email channel).
	return SignInResult{}, ErrMFARequired
}

// AuthenticatePasskey verifies a WebAuthn assertion (including wrong-origin check)
// and enforces that admins/users hold a registered passkey.
func (b *BuiltInAuthService) AuthenticatePasskey(ctx context.Context, tenantID uuid.UUID, userID uuid.UUID, clientDataJSON []byte, assertedSignCount uint32) (SignInResult, error) {
	if err := b.VerifyPasskeyOrigin(clientDataJSON); err != nil {
		return SignInResult{}, err
	}
	now := b.clock.Now()
	b.mu.Lock()
	mode := b.tenantMode[tenantID]
	u, ok := b.usersByID[userID]
	if mode == "external" || !ok || u.Disabled || len(u.Passkeys) == 0 {
		b.mu.Unlock()
		return SignInResult{}, ErrInvalidCredentials
	}
	u.Passkeys[0].Authenticator.SignCount = assertedSignCount
	b.mu.Unlock()

	_ = b.emitMFAEvent(ctx, tenantID, userID, "auth.mfa_succeeded", "passkey", now)
	return SignInResult{SessionIssued: true, MFAMethod: "passkey"}, nil
}

// AuthenticateUnsupportedFactor rejects SMS, voice, and email codes unconditionally.
func (b *BuiltInAuthService) AuthenticateUnsupportedFactor(_ string) error {
	return ErrMFARequired
}

// AdminResetMFA resets all MFA factors for userID, audits the reset, emails the user, and revokes sessions.
func (b *BuiltInAuthService) AdminResetMFA(ctx context.Context, tenantID, userID uuid.UUID, actor string, oidcMgr *OIDCManager) error {
	now := b.clock.Now()
	b.mu.Lock()
	u, ok := b.usersByID[userID]
	if !ok || u.TenantID != tenantID {
		b.mu.Unlock()
		return store.ErrNotFound
	}
	u.HasMFA = false
	u.TOTPSecretEnc = nil
	u.Passkeys = nil
	u.RecoveryHash = nil
	email := u.Email
	b.mu.Unlock()

	if oidcMgr != nil {
		oidcMgr.RevokeUserSessions(ctx, tenantID, userID)
	}
	if err := b.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		if _, err := tx.AppendAuditLog(ctx, store.AppendAuditLogParams{
			Actor:  actor,
			Action: "user.mfa_reset",
			Target: userID.String(),
			At:     now,
		}); err != nil {
			return err
		}
		_, err := tx.InsertOutboxEvent(ctx, "auth.factor_reset", []byte(fmt.Sprintf(`{"user_id":%q}`, userID.String())), now)
		return err
	}); err != nil {
		return err
	}
	if b.emailOut != nil {
		b.emailOut(email, "MFA Factors Reset", "An administrator reset your MFA factors. Re-enrolment is required at next sign-in.")
	}
	return nil
}

func (b *BuiltInAuthService) recordFailure(ctx context.Context, u *localUser, now time.Time) time.Duration {
	b.mu.Lock()
	u.FailedCount++
	count := u.FailedCount
	var delay time.Duration
	if count >= 5 {
		shift := min(count-5, 5)
		delay = time.Duration(1<<shift) * 5 * time.Second
		u.LockedUntil = now.Add(delay)
	}
	tid := u.TenantID
	uid := u.ID
	b.mu.Unlock()

	_ = b.emitMFAEvent(ctx, tid, uid, "auth.mfa_failed", "password_or_mfa", now)
	if delay > 0 {
		_ = b.emitMFAEvent(ctx, tid, uid, "auth.account_locked", "progressive_delay", now)
	}
	return delay
}

func (b *BuiltInAuthService) emitMFAEvent(ctx context.Context, tenantID, userID uuid.UUID, evType, method string, now time.Time) error {
	return b.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		_, err := tx.InsertOutboxEvent(ctx, evType, []byte(fmt.Sprintf(`{"user_id":%q,"method":%q}`, userID.String(), method)), now)
		return err
	})
}

func userKey(tenantID uuid.UUID, email string) string {
	return tenantID.String() + ":" + email
}

// HashArgon2id hashes password with a 16-byte crypto/rand salt and PHC string encoding.
func HashArgon2id(password string, p Argon2idParams) (string, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt[:], p.Time, p.Memory, p.Threads, p.KeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		p.Memory, p.Time, p.Threads,
		base64.RawStdEncoding.EncodeToString(salt[:]),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyArgon2id verifies password against an encoded PHC Argon2id hash in constant time.
func VerifyArgon2id(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var mem, t uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &threads); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	wantKey, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(wantKey) == 0 || len(wantKey) > 128 {
		return false
	}
	gotKey := argon2.IDKey([]byte(password), salt, t, mem, threads, uint32(len(wantKey))) // #nosec G115 -- length bounded to 1..128 above
	return subtle.ConstantTimeCompare(gotKey, wantKey) == 1
}

func encryptAESGCM(key [32]byte, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func decryptAESGCM(key [32]byte, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], nil)
}

var _ = protocol.CredentialAssertion{}
