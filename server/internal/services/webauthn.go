// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// webAuthnUser implements the webauthn.User interface.
type webAuthnUser struct {
	id          []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u *webAuthnUser) WebAuthnID() []byte                         { return u.id }
func (u *webAuthnUser) WebAuthnName() string                       { return u.name }
func (u *webAuthnUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// WebAuthnStore persists security-key credentials and the state of ceremonies
// in flight. *database.WebAuthnRepository implements it; tests use an
// in-memory store.
type WebAuthnStore interface {
	ListByUserID(ctx context.Context, userID string) ([]*database.WebAuthnCredentialRow, error)
	GetByCredentialID(ctx context.Context, credentialID string) (*database.WebAuthnCredentialRow, error)
	Create(ctx context.Context, row *database.WebAuthnCredentialRow) error
	UpdateAfterLogin(ctx context.Context, credentialID string, signCount uint32, backupState bool) error
	Rename(ctx context.Context, id, userID, name string) error
	Delete(ctx context.Context, id, userID string) error
	CreateSession(ctx context.Context, row *database.WebAuthnSessionRow) error
	GetSession(ctx context.Context, userID, sessionType string) (*database.WebAuthnSessionRow, error)
	DeleteSession(ctx context.Context, userID, sessionType string) error
}

var _ WebAuthnStore = (*database.WebAuthnRepository)(nil)

// WebAuthnService handles WebAuthn registration and authentication.
type WebAuthnService struct {
	repo WebAuthnStore
	wa   *webauthn.WebAuthn
}

// NewWebAuthnService creates a WebAuthnService. Returns an error if RPID is empty.
func NewWebAuthnService(repo WebAuthnStore, rpid, displayName string, origins []string) (*WebAuthnService, error) {
	if rpid == "" {
		return nil, fmt.Errorf("WebAuthn RPID must not be empty")
	}
	if len(origins) == 0 {
		// go-webauthn/webauthn v0.11+ requires at least one origin. Derive a
		// sensible default so operators only need to set BOR_WEBAUTHN_RPID.
		// Set BOR_WEBAUTHN_ORIGINS explicitly when running on a non-standard port.
		origins = []string{"https://" + rpid}
		log.Printf("WARNING: BOR_WEBAUTHN_ORIGINS not set — defaulting to %q; set BOR_WEBAUTHN_ORIGINS explicitly if the server is on a non-standard port", origins[0])
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpid,
		RPDisplayName: displayName,
		RPOrigins:     origins,
	})
	if err != nil {
		return nil, fmt.Errorf("create webauthn instance: %w", err)
	}
	return &WebAuthnService{repo: repo, wa: wa}, nil
}

// buildUser loads a user's credentials from DB and returns a webAuthnUser.
func (s *WebAuthnService) buildUser(ctx context.Context, userID, username string) (*webAuthnUser, error) {
	rows, err := s.repo.ListByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		rawID, err := base64.RawURLEncoding.DecodeString(row.CredentialID)
		if err != nil {
			continue
		}
		transports := make([]protocol.AuthenticatorTransport, len(row.Transports))
		for i, t := range row.Transports {
			transports[i] = protocol.AuthenticatorTransport(t)
		}
		creds = append(creds, webauthn.Credential{
			ID:        rawID,
			PublicKey: row.PublicKey,
			Flags: webauthn.CredentialFlags{
				BackupEligible: row.BackupEligible,
				BackupState:    row.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:    []byte(row.AAGUID),
				SignCount: row.SignCount,
			},
			Transport: transports,
		})
	}
	return &webAuthnUser{
		id:          []byte(userID),
		name:        username,
		displayName: username,
		credentials: creds,
	}, nil
}

// BeginRegistration starts the WebAuthn registration ceremony.
// Returns JSON-encoded PublicKeyCredentialCreationOptions.
func (s *WebAuthnService) BeginRegistration(ctx context.Context, userID, username string) ([]byte, error) {
	user, err := s.buildUser(ctx, userID, username)
	if err != nil {
		return nil, fmt.Errorf("build webauthn user: %w", err)
	}

	options, sessionData, err := s.wa.BeginRegistration(user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationPreferred,
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("begin webauthn registration: %w", err)
	}

	sessionJSON, err := json.Marshal(sessionData)
	if err != nil {
		return nil, fmt.Errorf("marshal webauthn session: %w", err)
	}

	err = s.repo.CreateSession(ctx, &database.WebAuthnSessionRow{
		UserID:      userID,
		SessionType: "registration",
		SessionData: string(sessionJSON),
		ExpiresAt:   time.Now().Add(5 * time.Minute),
	})
	if err != nil {
		return nil, fmt.Errorf("store webauthn session: %w", err)
	}

	optionsJSON, err := json.Marshal(options)
	if err != nil {
		return nil, fmt.Errorf("marshal webauthn options: %w", err)
	}
	return optionsJSON, nil
}

// FinishRegistration completes the WebAuthn registration ceremony.
func (s *WebAuthnService) FinishRegistration(ctx context.Context, userID, username, credentialName string, responseJSON []byte) (*models.WebAuthnCredential, error) {
	sessionRow, err := s.repo.GetSession(ctx, userID, "registration")
	if err != nil {
		return nil, fmt.Errorf("get webauthn session: %w", err)
	}
	if sessionRow == nil {
		return nil, fmt.Errorf("no active registration session")
	}

	var sessionData webauthn.SessionData
	err = json.Unmarshal([]byte(sessionRow.SessionData), &sessionData)
	if err != nil {
		return nil, fmt.Errorf("unmarshal webauthn session data: %w", err)
	}

	user, err := s.buildUser(ctx, userID, username)
	if err != nil {
		return nil, fmt.Errorf("build webauthn user: %w", err)
	}

	parsedResponse, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(responseJSON))
	if err != nil {
		return nil, fmt.Errorf("parse credential creation response: %w", err)
	}

	credential, err := s.wa.CreateCredential(user, sessionData, parsedResponse)
	if err != nil {
		return nil, fmt.Errorf("finish webauthn registration: %w", err)
	}

	// Delete the used session.
	_ = s.repo.DeleteSession(ctx, userID, "registration")

	// Extract AAGUID as hex string.
	aaguid := base64.RawURLEncoding.EncodeToString(credential.Authenticator.AAGUID)

	// Extract transports.
	transports := make([]string, len(credential.Transport))
	for i, t := range credential.Transport {
		transports[i] = string(t)
	}

	name := credentialName
	if name == "" {
		name = "Security Key"
	}

	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)

	row := &database.WebAuthnCredentialRow{
		UserID:         userID,
		CredentialID:   credentialID,
		PublicKey:      credential.PublicKey,
		AAGUID:         aaguid,
		SignCount:      credential.Authenticator.SignCount,
		Name:           name,
		Transports:     transports,
		BackupEligible: credential.Flags.BackupEligible,
		BackupState:    credential.Flags.BackupState,
	}
	err = s.repo.Create(ctx, row)
	if err != nil {
		return nil, fmt.Errorf("store webauthn credential: %w", err)
	}

	// Fetch the saved credential to get the DB-generated ID and timestamps.
	saved, err := s.repo.GetByCredentialID(ctx, credentialID)
	if err != nil || saved == nil {
		return nil, fmt.Errorf("retrieve saved credential: %w", err)
	}

	return &models.WebAuthnCredential{
		ID:         saved.ID,
		Name:       saved.Name,
		AAGUID:     saved.AAGUID,
		Transports: saved.Transports,
		CreatedAt:  saved.CreatedAt,
	}, nil
}

// sessionAuthentication is the ceremony state of a login.
const sessionAuthentication = "authentication"

// stepUpSession names the ceremony state of a step-up for purpose. The
// purpose is part of the name, so a challenge issued for one purpose
// cannot complete a step-up for another.
func stepUpSession(purpose string) string { return "step-up:" + purpose }

// ErrWebAuthnNoCredentials is returned when a ceremony is started for a
// user without a registered credential.
var ErrWebAuthnNoCredentials = errors.New("no WebAuthn credentials registered")

// BeginAuthentication starts the WebAuthn authentication ceremony.
// Returns JSON-encoded PublicKeyCredentialRequestOptions.
func (s *WebAuthnService) BeginAuthentication(ctx context.Context, userID string) ([]byte, error) {
	return s.beginAssertion(ctx, userID, sessionAuthentication, false)
}

// FinishAuthentication completes the WebAuthn authentication ceremony.
func (s *WebAuthnService) FinishAuthentication(ctx context.Context, userID string, responseJSON []byte) error {
	_, err := s.finishAssertion(ctx, userID, sessionAuthentication, responseJSON, false)
	return err
}

// FinishSignIn is FinishAuthentication, which also reports whether the
// authenticator verified the user (PIN or biometrics). Only then is the
// assertion two factors; without, it proves that somebody holds the key.
func (s *WebAuthnService) FinishSignIn(ctx context.Context, userID string, responseJSON []byte) (userVerified bool, err error) {
	return s.finishAssertion(ctx, userID, sessionAuthentication, responseJSON, false)
}

// BeginStepUp starts an assertion ceremony that re-authenticates a signed-in
// user for purpose. With requireUserVerification the authenticator has to
// verify the user (PIN or biometrics), which makes the assertion two
// factors; a key that cannot do that is refused when the ceremony finishes.
func (s *WebAuthnService) BeginStepUp(ctx context.Context, userID, purpose string, requireUserVerification bool) ([]byte, error) {
	return s.beginAssertion(ctx, userID, stepUpSession(purpose), requireUserVerification)
}

// FinishStepUp completes the ceremony BeginStepUp started for purpose. The
// challenge is consumed: the same assertion does not verify twice.
func (s *WebAuthnService) FinishStepUp(ctx context.Context, userID, purpose string, responseJSON []byte) error {
	_, err := s.finishAssertion(ctx, userID, stepUpSession(purpose), responseJSON, true)
	return err
}

// assertionUser loads the user with the credentials an assertion may use.
func (s *WebAuthnService) assertionUser(ctx context.Context, userID string) (*webAuthnUser, error) {
	rows, err := s.repo.ListByUserID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list webauthn credentials: %w", err)
	}
	user := &webAuthnUser{
		id:          []byte(userID),
		name:        userID,
		displayName: userID,
	}
	for _, row := range rows {
		rawID, decodeErr := base64.RawURLEncoding.DecodeString(row.CredentialID)
		if decodeErr != nil {
			continue
		}
		transports := make([]protocol.AuthenticatorTransport, len(row.Transports))
		for i, t := range row.Transports {
			transports[i] = protocol.AuthenticatorTransport(t)
		}
		user.credentials = append(user.credentials, webauthn.Credential{
			ID:        rawID,
			PublicKey: row.PublicKey,
			Flags: webauthn.CredentialFlags{
				BackupEligible: row.BackupEligible,
				BackupState:    row.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:    []byte(row.AAGUID),
				SignCount: row.SignCount,
			},
			Transport: transports,
		})
	}
	return user, nil
}

// beginAssertion starts an assertion ceremony and stores its state under
// sessionType. It returns JSON-encoded PublicKeyCredentialRequestOptions.
func (s *WebAuthnService) beginAssertion(ctx context.Context, userID, sessionType string, requireUserVerification bool) ([]byte, error) {
	user, err := s.assertionUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if len(user.credentials) == 0 {
		return nil, ErrWebAuthnNoCredentials
	}

	var opts []webauthn.LoginOption
	if requireUserVerification {
		opts = append(opts, webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	options, sessionData, err := s.wa.BeginLogin(user, opts...)
	if err != nil {
		return nil, fmt.Errorf("begin webauthn login: %w", err)
	}

	sessionJSON, err := json.Marshal(sessionData)
	if err != nil {
		return nil, fmt.Errorf("marshal webauthn session: %w", err)
	}

	err = s.repo.CreateSession(ctx, &database.WebAuthnSessionRow{
		UserID:      userID,
		SessionType: sessionType,
		SessionData: string(sessionJSON),
		ExpiresAt:   time.Now().Add(5 * time.Minute),
	})
	if err != nil {
		return nil, fmt.Errorf("store webauthn session: %w", err)
	}

	optionsJSON, err := json.Marshal(options)
	if err != nil {
		return nil, fmt.Errorf("marshal webauthn options: %w", err)
	}
	return optionsJSON, nil
}

// finishAssertion completes the assertion ceremony stored under sessionType.
// With consumeFirst the challenge is spent before the response is checked,
// so every attempt needs a fresh challenge.
func (s *WebAuthnService) finishAssertion(ctx context.Context, userID, sessionType string, responseJSON []byte, consumeFirst bool) (userVerified bool, err error) {
	sessionRow, err := s.repo.GetSession(ctx, userID, sessionType)
	if err != nil {
		return false, fmt.Errorf("get webauthn session: %w", err)
	}
	if sessionRow == nil {
		return false, fmt.Errorf("no active authentication session")
	}

	if consumeFirst {
		if delErr := s.repo.DeleteSession(ctx, userID, sessionType); delErr != nil {
			return false, fmt.Errorf("consume webauthn session: %w", delErr)
		}
	}

	var sessionData webauthn.SessionData
	err = json.Unmarshal([]byte(sessionRow.SessionData), &sessionData)
	if err != nil {
		return false, fmt.Errorf("unmarshal webauthn session data: %w", err)
	}

	user, err := s.assertionUser(ctx, userID)
	if err != nil {
		return false, err
	}

	parsedResponse, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(responseJSON))
	if err != nil {
		return false, fmt.Errorf("parse credential request response: %w", err)
	}

	credential, err := s.wa.ValidateLogin(user, sessionData, parsedResponse)
	if err != nil {
		return false, fmt.Errorf("finish webauthn login: %w", err)
	}

	// Delete the used session.
	_ = s.repo.DeleteSession(ctx, userID, sessionType)

	// Update sign count and backup state in DB.
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	if err = s.repo.UpdateAfterLogin(ctx, credentialID, credential.Authenticator.SignCount, credential.Flags.BackupState); err != nil {
		return false, fmt.Errorf("update credential after login: %w", err)
	}

	// The flags are part of what the key signed, and the signature was
	// verified above.
	return parsedResponse.Response.AuthenticatorData.Flags.HasUserVerified(), nil
}

// ListCredentials returns the WebAuthn credentials for a user.
func (s *WebAuthnService) ListCredentials(ctx context.Context, userID string) ([]*models.WebAuthnCredential, error) {
	rows, err := s.repo.ListByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	result := make([]*models.WebAuthnCredential, 0, len(rows))
	for _, row := range rows {
		cred := &models.WebAuthnCredential{
			ID:         row.ID,
			Name:       row.Name,
			AAGUID:     row.AAGUID,
			Transports: row.Transports,
			CreatedAt:  row.CreatedAt,
			LastUsedAt: row.LastUsedAt,
		}
		result = append(result, cred)
	}
	return result, nil
}

// RenameCredential renames a credential for a user.
func (s *WebAuthnService) RenameCredential(ctx context.Context, id, userID, name string) error {
	return s.repo.Rename(ctx, id, userID, name)
}

// DeleteCredential deletes a credential for a user.
func (s *WebAuthnService) DeleteCredential(ctx context.Context, id, userID string) error {
	return s.repo.Delete(ctx, id, userID)
}

// HasCredentials returns true if the user has at least one registered credential.
func (s *WebAuthnService) HasCredentials(ctx context.Context, userID string) (bool, error) {
	rows, err := s.repo.ListByUserID(ctx, userID)
	if err != nil {
		return false, err
	}
	return len(rows) > 0, nil
}
