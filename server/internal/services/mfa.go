// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"log"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

const (
	totpIssuer    = "Bor"
	backupCodeNum = 8
	// backupCodeBcryptCost is the bcrypt work factor of new backup codes.
	// Codes hashed with a lower cost by earlier releases still verify.
	backupCodeBcryptCost = 12

	// qrImageSize is the edge length in pixels of the rendered QR code and
	// qrQuietZone the white margin around it. The UI shows it at 200px, so
	// this renders sharp on high-DPI screens.
	qrImageSize = 400
	qrQuietZone = 32
)

// MFAService handles TOTP setup, verification, and settings.
type MFAService struct {
	mfaRepo      mfaStore
	settingsRepo *database.SettingsRepository
	aesKey       []byte
	// previousAESKeys read secrets encrypted by earlier releases: the
	// HKDF-SHA256 key and the pre-HKDF key. Such a secret is re-encrypted
	// when it is read.
	previousAESKeys [][]byte
	// keyring is the server's key-encryption key. With it, TOTP secrets
	// no longer depend on the JWT secret, which can then be rotated
	// without losing every enrolment.
	keyring TOTPKeyring
}

// TOTPKeyring encrypts with the server's key-encryption key
// (*escrow.Service implements it).
type TOTPKeyring interface {
	Configured() bool
	KEKID() string
	Seal(plaintext []byte, volumeID, luksUUID, escrowID string) (wrappedDEK, ciphertext []byte, kekID string, err error)
	Open(wrappedDEK, ciphertext []byte, kekID, volumeID, luksUUID, escrowID string) ([]byte, error)
}

// WithKeyring makes the service protect TOTP secrets with the server's
// key-encryption key. Secrets stored before are re-encrypted when they
// are next used.
func (s *MFAService) WithKeyring(k TOTPKeyring) *MFAService {
	s.keyring = k
	return s
}

const (
	// totpKeyringPrefix marks a TOTP secret protected by the keyring:
	// prefix, key id, wrapped data key and ciphertext.
	totpKeyringPrefix = "kek1:"
	// totpAAD binds a ciphertext to its purpose; the user id completes
	// it, so a row cannot be copied onto another user.
	totpAAD = "bor-totp-v1"
)

func (s *MFAService) keyringReady() bool { return s.keyring != nil && s.keyring.Configured() }

// encryptSecret protects a TOTP secret for storage.
func (s *MFAService) encryptSecret(userID string, secret []byte) (string, error) {
	if !s.keyringReady() {
		return aesEncrypt(s.aesKey, secret)
	}
	wrapped, ct, kekID, err := s.keyring.Seal(secret, totpAAD, userID, "")
	if err != nil {
		return "", err
	}
	if strings.Contains(kekID, ":") {
		return "", fmt.Errorf("the id of the key-encryption key must not contain a colon")
	}
	enc := base64.RawStdEncoding
	return totpKeyringPrefix + kekID + ":" + enc.EncodeToString(wrapped) + ":" + enc.EncodeToString(ct), nil
}

// openKeyringSecret reads a secret protected by the keyring and returns
// the id of the key that protects it.
func (s *MFAService) openKeyringSecret(userID, stored string) (secret []byte, kekID string, err error) {
	if !s.keyringReady() {
		return nil, "", fmt.Errorf("the TOTP secret is protected by the key-encryption key, which is not configured")
	}
	parts := strings.Split(strings.TrimPrefix(stored, totpKeyringPrefix), ":")
	if len(parts) != 3 {
		return nil, "", fmt.Errorf("malformed TOTP secret")
	}
	enc := base64.RawStdEncoding
	wrapped, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, "", fmt.Errorf("malformed TOTP secret")
	}
	ct, err := enc.DecodeString(parts[2])
	if err != nil {
		return nil, "", fmt.Errorf("malformed TOTP secret")
	}
	secret, err = s.keyring.Open(wrapped, ct, parts[0], totpAAD, userID, "")
	if err != nil {
		return nil, "", err
	}
	return secret, parts[0], nil
}

// reprotect stores the secret again under the current protection.
// Failures are not fatal: the secret is still readable as it is, and
// the next use tries again.
func (s *MFAService) reprotect(ctx context.Context, row *database.UserMFARow, secret []byte) {
	if s.mfaRepo == nil {
		return
	}
	enc, err := s.encryptSecret(row.UserID, secret)
	if err != nil {
		log.Printf("mfa: re-encrypting TOTP secret for user %s failed: %v", row.UserID, err)
		return
	}
	if err = s.mfaRepo.UpdateSecret(ctx, row.UserID, enc); err != nil {
		log.Printf("mfa: re-encrypting TOTP secret for user %s failed: %v", row.UserID, err)
		return
	}
	row.TOTPSecret = enc
	log.Printf("mfa: TOTP secret for user %s re-encrypted with current key", row.UserID)
}

// mfaStore is where the second factor of each user is kept.
type mfaStore interface {
	GetByUserID(ctx context.Context, userID string) (*database.UserMFARow, error)
	Upsert(ctx context.Context, row *database.UserMFARow) error
	UpdateSecret(ctx context.Context, userID, encSecret string) error
	Delete(ctx context.Context, userID string) error
	SetEnabled(ctx context.Context, userID string, enabled bool, backupCodes []string) error
	ClaimTOTPStep(ctx context.Context, userID string, step int64) (bool, error)
}

// ErrTOTPCodeUsed is returned for an authenticator code that was accepted
// before.
var ErrTOTPCodeUsed = errors.New("this code was used already: wait for the next one")

// totpPeriod is the length of a time step in seconds.
const totpPeriod = 30

// totpStep returns the time step code belongs to, among the current one and
// its two neighbours.
func totpStep(code, secret string, algorithm otp.Algorithm, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	current := now.Unix() / totpPeriod
	for _, step := range []int64{current, current - 1, current + 1} {
		want, err := totp.GenerateCodeCustom(secret, time.Unix(step*totpPeriod, 0), totp.ValidateOpts{
			Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: algorithm,
		})
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// ErrTOTPAlreadyEnabled is returned when a setup is started for a user whose
// authenticator app is active.
var ErrTOTPAlreadyEnabled = errors.New("an authenticator app is already set up: disable it first")

// NewMFAService creates a new MFAService.
func NewMFAService(mfaRepo *database.MFARepository, settingsRepo *database.SettingsRepository, jwtSecret string) *MFAService {
	secret := os.Getenv("BOR_MFA_SECRET")
	if secret == "" {
		secret = jwtSecret
	}
	s := &MFAService{
		settingsRepo:    settingsRepo,
		aesKey:          deriveAESKey(secret),
		previousAESKeys: [][]byte{deriveSHA256AESKey(secret), deriveLegacyAESKey(secret)},
	}
	// A nil repository must stay a nil interface.
	if mfaRepo != nil {
		s.mfaRepo = mfaRepo
	}
	return s
}

// GetStatus returns the MFA status for the given user, including the global
// enforcement flag so the frontend can display the setup gate when required.
func (s *MFAService) GetStatus(ctx context.Context, userID string) (*models.MFAStatusResponse, error) {
	required, err := s.IsMFARequired(ctx)
	if err != nil {
		return nil, err
	}
	row, err := s.mfaRepo.GetByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if row == nil || !row.TOTPEnabled {
		return &models.MFAStatusResponse{Enabled: false, MFARequired: required}, nil
	}
	return &models.MFAStatusResponse{Enabled: true, Algorithm: row.TOTPAlgorithm, MFARequired: required}, nil
}

// BeginSetup generates a new TOTP secret for the user (not yet enabled).
//
// An active authenticator app is not replaced: a new setup would switch it
// off and drop the backup codes before anything proved who asks. It has to
// be disabled first, which asks for the password.
func (s *MFAService) BeginSetup(ctx context.Context, userID, username string) (*models.MFASetupBeginResponse, error) {
	existing, err := s.mfaRepo.GetByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if existing != nil && existing.TOTPEnabled {
		return nil, ErrTOTPAlreadyEnabled
	}

	algorithm := s.getTOTPAlgorithm(ctx)

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      totpIssuer,
		AccountName: username,
		Algorithm:   algorithm,
		Digits:      otp.DigitsSix,
		Period:      30,
	})
	if err != nil {
		return nil, fmt.Errorf("generate totp key: %w", err)
	}

	encSecret, err := s.encryptSecret(userID, []byte(key.Secret()))
	if err != nil {
		return nil, fmt.Errorf("encrypt totp secret: %w", err)
	}

	algStr := otpAlgorithmToString(algorithm)
	if err := s.mfaRepo.Upsert(ctx, &database.UserMFARow{
		UserID:        userID,
		TOTPSecret:    encSecret,
		TOTPAlgorithm: algStr,
		TOTPEnabled:   false,
		BackupCodes:   []string{},
	}); err != nil {
		return nil, fmt.Errorf("store totp secret: %w", err)
	}

	return &models.MFASetupBeginResponse{
		Secret:    key.Secret(),
		Algorithm: algStr,
	}, nil
}

// GenerateSetupQR returns a PNG image of the QR code for a pending (not yet
// enabled) TOTP setup. The QR encodes the otpauth:// URI that authenticator
// apps scan. Generating the QR server-side avoids sending the TOTP secret to
// any third-party service.
func (s *MFAService) GenerateSetupQR(ctx context.Context, userID, username string) ([]byte, error) {
	row, err := s.mfaRepo.GetByUserID(ctx, userID)
	if err != nil || row == nil {
		return nil, fmt.Errorf("no pending MFA setup found")
	}
	if row.TOTPEnabled {
		return nil, fmt.Errorf("MFA is already enabled")
	}

	secret, err := s.decryptSecret(ctx, row)
	if err != nil {
		return nil, err
	}

	algStr := strings.ToUpper(row.TOTPAlgorithm)
	if algStr == "" {
		algStr = "SHA256"
	}

	return renderTOTPQR(username, algStr, secret)
}

// renderTOTPQR renders the otpauth:// URI for a base32 TOTP secret as a PNG
// QR code with a white quiet zone.
func renderTOTPQR(username, algStr, secret string) ([]byte, error) {
	// Build the otpauth:// URI directly. The secret from the DB is already
	// base32-encoded, so we embed it as-is (totp.Generate would double-encode).
	params := url.Values{}
	params.Set("algorithm", algStr)
	params.Set("digits", "6")
	params.Set("issuer", totpIssuer)
	params.Set("period", "30")
	params.Set("secret", secret)
	otpauthURL := url.URL{
		Scheme:   "otpauth",
		Host:     "totp",
		Path:     "/" + totpIssuer + ":" + username,
		RawQuery: params.Encode(),
	}

	key, err := otp.NewKeyFromURL(otpauthURL.String())
	if err != nil {
		return nil, fmt.Errorf("parse otpauth uri: %w", err)
	}

	code, err := key.Image(qrImageSize, qrImageSize)
	if err != nil {
		return nil, fmt.Errorf("create qr code: %w", err)
	}
	return frameQR(code)
}

// RenderTextQR renders text as a PNG QR code with a white quiet zone.
func RenderTextQR(text string) ([]byte, error) {
	code, err := qr.Encode(text, qr.M, qr.Auto)
	if err != nil {
		return nil, fmt.Errorf("create qr code: %w", err)
	}
	scaled, err := barcode.Scale(code, qrImageSize, qrImageSize)
	if err != nil {
		return nil, fmt.Errorf("scale qr code: %w", err)
	}
	return frameQR(scaled)
}

// frameQR encodes a QR code that is drawn edge to edge as a PNG with a
// white quiet zone, so scanners find the code on any page background,
// including dark themes.
func frameQR(code image.Image) ([]byte, error) {
	full := qrImageSize + 2*qrQuietZone
	img := image.NewGray(image.Rect(0, 0, full, full))
	draw.Draw(img, img.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.Draw(img, code.Bounds().Add(image.Pt(qrQuietZone, qrQuietZone)), code, code.Bounds().Min, draw.Src)

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, fmt.Errorf("render qr code: %w", err)
	}

	return buf.Bytes(), nil
}

// FinishSetup verifies the first TOTP code and enables MFA.
func (s *MFAService) FinishSetup(ctx context.Context, userID, code string) (*models.MFASetupFinishResponse, error) {
	row, err := s.mfaRepo.GetByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, fmt.Errorf("mfa setup not started")
	}

	secret, err := s.decryptSecret(ctx, row)
	if err != nil {
		return nil, err
	}

	algorithm := stringToOTPAlgorithm(row.TOTPAlgorithm)
	valid, err := totp.ValidateCustom(code, secret, time.Now(), totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: algorithm,
	})
	if err != nil || !valid {
		return nil, fmt.Errorf("invalid TOTP code")
	}

	backupPlain, backupHashed, err := generateBackupCodes()
	if err != nil {
		return nil, err
	}

	if err := s.mfaRepo.SetEnabled(ctx, userID, true, backupHashed); err != nil {
		return nil, fmt.Errorf("enable mfa: %w", err)
	}

	return &models.MFASetupFinishResponse{BackupCodes: backupPlain}, nil
}

// Disable removes MFA for the user.
func (s *MFAService) Disable(ctx context.Context, userID string) error {
	return s.mfaRepo.Delete(ctx, userID)
}

// IsMFARequired returns whether MFA is globally enforced.
func (s *MFAService) IsMFARequired(ctx context.Context) (bool, error) {
	val, err := s.settingsRepo.Get(ctx, "mfa_required")
	if err != nil {
		return false, err
	}
	return val == "true", nil
}

// IsMFAEnabled returns whether the given user has MFA enabled.
func (s *MFAService) IsMFAEnabled(ctx context.Context, userID string) (bool, error) {
	row, err := s.mfaRepo.GetByUserID(ctx, userID)
	if err != nil {
		return false, err
	}
	return row != nil && row.TOTPEnabled, nil
}

// VerifyCode verifies a TOTP code or backup code for a user.
func (s *MFAService) VerifyCode(ctx context.Context, userID, code string) error {
	row, err := s.mfaRepo.GetByUserID(ctx, userID)
	if err != nil {
		return err
	}
	if row == nil || !row.TOTPEnabled {
		return fmt.Errorf("mfa not enabled")
	}

	secret, err := s.decryptSecret(ctx, row)
	if err != nil {
		return err
	}

	if step, ok := totpStep(code, secret, stringToOTPAlgorithm(row.TOTPAlgorithm), time.Now()); ok {
		// A code is good for three time steps. Used once, it and every
		// older one are over: somebody who saw it typed, or caught it on
		// the way, cannot sign in with it.
		first, claimErr := s.mfaRepo.ClaimTOTPStep(ctx, userID, step)
		if claimErr != nil {
			return claimErr
		}
		if !first {
			return ErrTOTPCodeUsed
		}
		return nil
	}

	// Try backup codes
	normalised := strings.ToUpper(strings.ReplaceAll(code, "-", ""))
	for i, hashed := range row.BackupCodes {
		if !verifyBackupCode(normalised, hashed) {
			continue
		}
		remaining := make([]string, 0, len(row.BackupCodes)-1)
		remaining = append(remaining, row.BackupCodes[:i]...)
		remaining = append(remaining, row.BackupCodes[i+1:]...)
		_ = s.mfaRepo.SetEnabled(ctx, userID, true, remaining)
		return nil
	}

	return fmt.Errorf("invalid TOTP code")
}

// GetMFASettings returns the global MFA settings.
func (s *MFAService) GetMFASettings(ctx context.Context) (*models.MFASettings, error) {
	required, err := s.settingsRepo.Get(ctx, "mfa_required")
	if err != nil {
		return nil, err
	}
	alg, err := s.settingsRepo.Get(ctx, "totp_algorithm")
	if err != nil {
		return nil, err
	}
	if alg == "" {
		alg = "SHA256"
	}
	selfEnroll, err := s.SelfEnrollmentAllowed(ctx)
	if err != nil {
		return nil, err
	}
	return &models.MFASettings{
		MFARequired:         required == "true",
		TOTPAlgorithm:       alg,
		AllowSelfEnrollment: &selfEnroll,
	}, nil
}

// SelfEnrollmentAllowed reports whether users without a second factor may
// set one up while signing in when MFA is required (the default).
func (s *MFAService) SelfEnrollmentAllowed(ctx context.Context) (bool, error) {
	v, err := s.settingsRepo.Get(ctx, "mfa_self_enrollment")
	if err != nil {
		return false, err
	}
	return v != "false", nil
}

// UpdateMFASettings persists global MFA settings.
func (s *MFAService) UpdateMFASettings(ctx context.Context, settings *models.MFASettings) error {
	required := "false"
	if settings.MFARequired {
		required = "true"
	}
	alg := settings.TOTPAlgorithm
	if alg != "SHA256" && alg != "SHA512" {
		alg = "SHA256"
	}
	if err := s.settingsRepo.Set(ctx, "mfa_required", required); err != nil {
		return err
	}
	if settings.AllowSelfEnrollment != nil {
		if err := s.settingsRepo.Set(ctx, "mfa_self_enrollment", fmt.Sprint(*settings.AllowSelfEnrollment)); err != nil {
			return err
		}
	}
	return s.settingsRepo.Set(ctx, "totp_algorithm", alg)
}

// decryptSecret decrypts a stored TOTP secret. A secret that is not
// under the current protection (the key-encryption key when there is
// one, the key derived from the JWT secret otherwise) is re-encrypted
// on the way.
func (s *MFAService) decryptSecret(ctx context.Context, row *database.UserMFARow) (string, error) {
	if strings.HasPrefix(row.TOTPSecret, totpKeyringPrefix) {
		b, kekID, err := s.openKeyringSecret(row.UserID, row.TOTPSecret)
		if err != nil {
			return "", fmt.Errorf("decrypt totp secret: %w", err)
		}
		if kekID != s.keyring.KEKID() {
			// Protected by a previous key-encryption key.
			s.reprotect(ctx, row, b)
		}
		return string(b), nil
	}
	// Try the current HKDF-derived key first.
	b, err := aesDecrypt(s.aesKey, row.TOTPSecret)
	if err == nil {
		if s.keyringReady() {
			s.reprotect(ctx, row, b)
		}
		return string(b), nil
	}
	// Fall back to the keys of earlier releases.
	for _, key := range s.previousAESKeys {
		b, prevErr := aesDecrypt(key, row.TOTPSecret)
		if prevErr != nil {
			continue
		}
		s.reprotect(ctx, row, b)
		return string(b), nil
	}
	return "", fmt.Errorf("decrypt totp secret: %w", err)
}

func (s *MFAService) getTOTPAlgorithm(ctx context.Context) otp.Algorithm {
	algStr := "SHA256"
	if s.settingsRepo != nil {
		if stored, err := s.settingsRepo.Get(ctx, "totp_algorithm"); err == nil && stored != "" {
			algStr = stored
		}
	}
	return stringToOTPAlgorithm(algStr)
}

func stringToOTPAlgorithm(s string) otp.Algorithm {
	if strings.EqualFold(s, "SHA512") {
		return otp.AlgorithmSHA512
	}
	return otp.AlgorithmSHA256
}

func otpAlgorithmToString(a otp.Algorithm) string {
	if a == otp.AlgorithmSHA512 {
		return "SHA512"
	}
	return "SHA256"
}

func generateBackupCodes() (plain, hashed []string, err error) {
	for range backupCodeNum {
		b := make([]byte, 5)
		if _, err = rand.Read(b); err != nil {
			return nil, nil, fmt.Errorf("backup code rand: %w", err)
		}
		code := strings.ToUpper(hex.EncodeToString(b))
		plain = append(plain, code[:5]+"-"+code[5:])
		hash, bcryptErr := bcrypt.GenerateFromPassword([]byte(code), backupCodeBcryptCost)
		if bcryptErr != nil {
			return nil, nil, fmt.Errorf("backup code hash: %w", bcryptErr)
		}
		hashed = append(hashed, string(hash))
	}
	return plain, hashed, nil
}

func verifyBackupCode(plain, hashed string) bool {
	// bcrypt hashes start with "$2". Support legacy unsalted SHA-256
	// (hex-encoded, 64 chars) for a transition period.
	if !strings.HasPrefix(hashed, "$2") {
		h := sha256.Sum256([]byte(plain))
		candidate := hex.EncodeToString(h[:])
		if len(candidate) != len(hashed) {
			return false
		}
		var diff byte
		for i := range candidate {
			diff |= candidate[i] ^ hashed[i]
		}
		return diff == 0
	}
	return bcrypt.CompareHashAndPassword([]byte(hashed), []byte(plain)) == nil
}
