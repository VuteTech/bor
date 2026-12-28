// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/golang-jwt/jwt/v5"
)

// FIPS 140-3 compliant password hashing using PBKDF2-SHA512. The work
// factor follows the OWASP recommendation for PBKDF2-HMAC-SHA512. Hashes
// made with PBKDF2-SHA256 by earlier releases still verify and are replaced
// at the next successful login.
const (
	pbkdf2Hash       = "sha512"
	pbkdf2Iterations = 210_000
	pbkdf2KeyLen     = 64 // 512 bits, one block of the hash
	pbkdf2SaltLen    = 16 // 128 bits

	// minPasswordLength is the minimum length for local-account passwords,
	// aligned with BSI/NIS2 authentication-strength expectations.
	minPasswordLength = 12
)

// pbkdf2HashFunc returns the hash function a stored password hash names.
func pbkdf2HashFunc(name string) func() hash.Hash {
	switch name {
	case "sha512":
		return sha512.New
	case "sha256":
		return sha256.New
	default:
		return nil
	}
}

// validatePasswordStrength enforces a minimum-strength policy on a new local
// password. It is intentionally simple (length only) to avoid composition rules
// that harm usability, per current NIST guidance.
func validatePasswordStrength(password string) error {
	if len([]rune(password)) < minPasswordLength {
		return fmt.Errorf("password must be at least %d characters long", minPasswordLength)
	}
	return nil
}

// hashPassword hashes a plaintext password with PBKDF2-SHA512 and returns
// the encoded string: $pbkdf2$sha512$<iterations>$<base64-salt>$<base64-key>
func hashPassword(password string) (string, error) {
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate salt: %w", err)
	}
	key, err := pbkdf2.Key(pbkdf2HashFunc(pbkdf2Hash), password, salt, pbkdf2Iterations, pbkdf2KeyLen)
	if err != nil {
		return "", fmt.Errorf("failed to derive key: %w", err)
	}
	return fmt.Sprintf("$pbkdf2$%s$%d$%s$%s",
		pbkdf2Hash,
		pbkdf2Iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// passwordHashOutdated reports whether a stored hash was not made with the
// current hash function and work factor.
func passwordHashOutdated(stored string) bool {
	return !strings.HasPrefix(stored, fmt.Sprintf("$pbkdf2$%s$%d$", pbkdf2Hash, pbkdf2Iterations))
}

// verifyPassword checks a plaintext password against a stored PBKDF2 hash
// (SHA-512, or SHA-256 from earlier releases).
func verifyPassword(stored, password string) error {
	parts := strings.Split(stored, "$")
	// Expected: ["", "pbkdf2", "<hash>", "<iter>", "<salt>", "<key>"]
	if len(parts) != 6 || parts[1] != "pbkdf2" {
		return fmt.Errorf("unsupported password hash format")
	}
	hashFunc := pbkdf2HashFunc(parts[2])
	if hashFunc == nil {
		return fmt.Errorf("unsupported password hash format")
	}
	var iter int
	if _, err := fmt.Sscanf(parts[3], "%d", &iter); err != nil {
		return fmt.Errorf("invalid iteration count in hash")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return fmt.Errorf("invalid salt in hash")
	}
	storedKey, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return fmt.Errorf("invalid key in hash")
	}
	candidate, err := pbkdf2.Key(hashFunc, password, salt, iter, len(storedKey))
	if err != nil {
		return fmt.Errorf("failed to derive key: %w", err)
	}
	if subtle.ConstantTimeCompare(candidate, storedKey) != 1 {
		return fmt.Errorf("invalid username or password")
	}
	return nil
}

// AuthService handles authentication and authorization
type AuthService struct {
	userRepo        *database.UserRepository
	roleRepo        *database.RoleRepository
	bindingRepo     *database.UserRoleBindingRepository
	jwtSecret       string
	tokenLifetime   time.Duration
	refreshLifetime time.Duration
	ldapSvc         *LDAPService
	mfaSvc          *MFAService
	webauthnSvc     *WebAuthnService
	adminPassword   string // initial admin password; used once when no users exist
	nodeGroupRepo   *database.NodeGroupRepository
	nodeGroupScopes func() bool
	userGroupRepo   *database.UserGroupRepository
	identityRepo    *database.ExternalIdentityRepository
	memberRepo      *database.UserGroupMemberRepository
	// externalLogin resolves where a federated account signs in (see
	// WithExternalLogins); nil when no extension owns federated accounts.
	externalLogin func(federationProvider, username string) (string, bool)
	// guard closes an account after too many wrong passwords or codes;
	// nil when that is switched off.
	guard *LoginGuard
}

// WithLoginGuard closes an account for a while after too many wrong
// passwords or codes. A nil guard switches that off.
func (s *AuthService) WithLoginGuard(guard *LoginGuard) *AuthService {
	s.guard = guard
	return s
}

func init() {
	// Issue times with sub-second precision, so a session started right
	// after a revocation (tokens_valid_after) compares as later, and one
	// started just before it as earlier.
	jwt.TimePrecision = time.Microsecond
}

// ErrFederatedAccount is returned when a password is offered for an account
// that signs in only through an external identity provider.
var ErrFederatedAccount = errors.New("this account signs in through its identity provider")

// WithExternalLogins lets server extensions own federated accounts: resolve
// returns the URL that starts the login for an account of the given
// federation provider, or false when no extension (currently) handles it.
func (s *AuthService) WithExternalLogins(resolve func(federationProvider, username string) (string, bool)) *AuthService {
	s.externalLogin = resolve
	return s
}

// WithDirectoryIdentities records which entry of the directory an LDAP
// account belongs to, so that servers with the same directory can tell that
// two accounts are the same person.
func (s *AuthService) WithDirectoryIdentities(repo *database.ExternalIdentityRepository) *AuthService {
	s.identityRepo = repo
	return s
}

// linkDirectoryIdentity records the directory entry of an LDAP account. It
// returns database.ErrIdentityDisabled when the entry belongs to an account
// that was disabled: a new name in the directory does not open it again.
func (s *AuthService) linkDirectoryIdentity(ctx context.Context, userID, entryID string) error {
	if s.identityRepo == nil || entryID == "" {
		return nil
	}
	return s.identityRepo.LinkDirectory(ctx, entryID, userID)
}

// WithNodeGroupScopes enables node-group-scoped role bindings while enabled
// reports true (checked at use time): they then count towards the user's
// permissions, and LDAP mappings of the form "Role@Node Group" are applied.
// Without it, or while enabled reports false, only global bindings count and
// scoped LDAP mappings are skipped.
func (s *AuthService) WithNodeGroupScopes(repo *database.NodeGroupRepository, enabled func() bool) *AuthService {
	s.nodeGroupRepo = repo
	s.nodeGroupScopes = enabled
	return s
}

// WithDirectoryGroups makes LDAP users join the user groups that name one of
// their directory groups, where the LDAP configuration allows it.
func (s *AuthService) WithDirectoryGroups(groups *database.UserGroupRepository, members *database.UserGroupMemberRepository) *AuthService {
	s.userGroupRepo, s.memberRepo = groups, members
	return s
}

// upgradePasswordHash replaces a password hash made by an earlier release
// once the password has been verified. A failure leaves the old hash in
// place; it is tried again at the next login.
func (s *AuthService) upgradePasswordHash(ctx context.Context, user *models.User, password string) {
	if s.userRepo == nil || !passwordHashOutdated(user.PasswordHash) {
		return
	}
	upgraded, err := hashPassword(password)
	if err != nil {
		log.Printf("auth: rehashing the password of user %s failed: %v", user.ID, err)
		return
	}
	if err = s.userRepo.UpdatePassword(ctx, user.ID, upgraded); err != nil {
		log.Printf("auth: rehashing the password of user %s failed: %v", user.ID, err)
		return
	}
	user.PasswordHash = upgraded
}

func (s *AuthService) nodeGroupScopesEnabled() bool {
	return s.nodeGroupRepo != nil && s.nodeGroupScopes != nil && s.nodeGroupScopes()
}

// WithAdminPassword sets the initial admin password used by EnsureDefaultAdmin.
// When non-empty this takes precedence over a generated password.
func (s *AuthService) WithAdminPassword(password string) *AuthService {
	s.adminPassword = password
	return s
}

// NewAuthService creates a new AuthService
func NewAuthService(userRepo *database.UserRepository, roleRepo *database.RoleRepository, bindingRepo *database.UserRoleBindingRepository, jwtSecret string, tokenLifetime, refreshLifetime time.Duration, ldapSvc *LDAPService) *AuthService {
	return &AuthService{
		userRepo:        userRepo,
		roleRepo:        roleRepo,
		bindingRepo:     bindingRepo,
		jwtSecret:       jwtSecret,
		tokenLifetime:   tokenLifetime,
		refreshLifetime: refreshLifetime,
		ldapSvc:         ldapSvc,
	}
}

// NewAuthServiceWithMFA creates a new AuthService with MFA support.
func NewAuthServiceWithMFA(userRepo *database.UserRepository, roleRepo *database.RoleRepository, bindingRepo *database.UserRoleBindingRepository, jwtSecret string, tokenLifetime, refreshLifetime time.Duration, ldapSvc *LDAPService, mfaSvc *MFAService) *AuthService {
	return &AuthService{
		userRepo:        userRepo,
		roleRepo:        roleRepo,
		bindingRepo:     bindingRepo,
		jwtSecret:       jwtSecret,
		tokenLifetime:   tokenLifetime,
		refreshLifetime: refreshLifetime,
		ldapSvc:         ldapSvc,
		mfaSvc:          mfaSvc,
	}
}

// NewAuthServiceWithMFAAndWebAuthn creates a new AuthService with MFA and WebAuthn support.
func NewAuthServiceWithMFAAndWebAuthn(userRepo *database.UserRepository, roleRepo *database.RoleRepository, bindingRepo *database.UserRoleBindingRepository, jwtSecret string, tokenLifetime, refreshLifetime time.Duration, ldapSvc *LDAPService, mfaSvc *MFAService, webauthnSvc *WebAuthnService) *AuthService {
	return &AuthService{
		userRepo:        userRepo,
		roleRepo:        roleRepo,
		bindingRepo:     bindingRepo,
		jwtSecret:       jwtSecret,
		tokenLifetime:   tokenLifetime,
		refreshLifetime: refreshLifetime,
		ldapSvc:         ldapSvc,
		mfaSvc:          mfaSvc,
		webauthnSvc:     webauthnSvc,
	}
}

// Claims represents JWT claims
type Claims struct {
	UserID   string `json:"user_id"`
	Username string `json:"username"`
	jwt.RegisteredClaims
}

// AuthSessionClaims is a short-lived JWT used during the multi-step auth flow.
type AuthSessionClaims struct {
	UserID      string `json:"user_id"`
	Username    string `json:"username"`
	Source      string `json:"source"` // "local", "ldap" or "federated"
	TOTPDone    bool   `json:"totp_done"`
	SessionType string `json:"session_type"` // always "auth_session"
	// Method and Connection are set for federated sign-ins, which reach the
	// step flow only after their identity provider login.
	Method     string `json:"method,omitempty"`
	Connection string `json:"connection,omitempty"`
	jwt.RegisteredClaims
}

// errMFARequiredUseStepFlow is returned by the single-shot Login path when a
// second factor applies. Clients must use the /auth/begin + /auth/step flow so
// the second factor can be enforced.
var errMFARequiredUseStepFlow = fmt.Errorf("multi-factor authentication required: use the step authentication flow")

// VerifyPassword authenticates a user's password without issuing a session
// token. It is used where only credential verification is needed (e.g. before
// disabling MFA) and must not be used to grant a session, because it does not
// enforce the second factor.
func (s *AuthService) VerifyPassword(ctx context.Context, username, password string) (*models.User, error) {
	if username == "" || password == "" {
		return nil, fmt.Errorf("username and password are required")
	}
	if err := s.guard.Check(ctx, username); err != nil {
		return nil, err
	}
	user, err := s.userRepo.GetByUsername(ctx, username)
	if err != nil {
		return nil, fmt.Errorf("failed to look up user: %w", err)
	}
	if user != nil && user.Source == models.SourceFederated {
		return nil, ErrFederatedAccount
	}
	if user != nil && user.Source == models.SourceLocal {
		if !user.Enabled {
			return nil, fmt.Errorf("user account is disabled")
		}
		if err := verifyPassword(user.PasswordHash, password); err != nil {
			s.guard.Failed(ctx, username)
			return nil, fmt.Errorf("invalid username or password")
		}
		s.upgradePasswordHash(ctx, user, password)
		return user, nil
	}
	if s.ldapSvc != nil && s.ldapSvc.IsEnabled() {
		if _, err := s.ldapSvc.Authenticate(username, password); err != nil {
			s.guard.Failed(ctx, username)
			return nil, fmt.Errorf("invalid username or password")
		}
		return user, nil
	}
	s.guard.Failed(ctx, username)
	return nil, fmt.Errorf("invalid username or password")
}

// userHasMFA reports whether the user has any second factor configured (TOTP or
// a WebAuthn credential).
func (s *AuthService) userHasMFA(ctx context.Context, userID string) (bool, error) {
	if userID == "" {
		return false, nil
	}
	if s.mfaSvc != nil {
		enabled, err := s.mfaSvc.IsMFAEnabled(ctx, userID)
		if err != nil {
			return false, fmt.Errorf("failed to check user MFA: %w", err)
		}
		if enabled {
			return true, nil
		}
	}
	if s.webauthnSvc != nil {
		hasCreds, err := s.webauthnSvc.HasCredentials(ctx, userID)
		if err != nil {
			return false, fmt.Errorf("failed to check WebAuthn credentials: %w", err)
		}
		if hasCreds {
			return true, nil
		}
	}
	return false, nil
}

// UserMFAMethods returns the second factors the user has set up, in the
// order the login page offers them ("webauthn" before "totp").
func (s *AuthService) UserMFAMethods(ctx context.Context, userID string) ([]string, error) {
	var methods []string
	if s.webauthnSvc != nil {
		hasCreds, err := s.webauthnSvc.HasCredentials(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("failed to check user WebAuthn credentials: %w", err)
		}
		if hasCreds {
			methods = append(methods, "webauthn")
		}
	}
	if s.mfaSvc != nil {
		enabled, err := s.mfaSvc.IsMFAEnabled(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("failed to check user MFA: %w", err)
		}
		if enabled {
			methods = append(methods, "totp")
		}
	}
	return methods, nil
}

// FederatedSessionToken starts the step flow for a federated user who has
// signed in at their identity provider and must still pass a Bor second
// factor. Only the extension host calls it, after verifying the identity
// provider's response; the step flow then accepts the second factor alone.
func (s *AuthService) FederatedSessionToken(user *models.User, method, connection string) (string, error) {
	if user == nil || user.Source != models.SourceFederated {
		return "", ErrFederatedAccount
	}
	claims := &AuthSessionClaims{
		UserID:      user.ID,
		Username:    user.Username,
		Source:      models.SourceFederated,
		SessionType: "auth_session",
		Method:      method,
		Connection:  connection,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   user.ID,
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS384, claims).SignedString([]byte(s.jwtSecret))
}

// ResumeFederated continues a federated sign-in held by
// FederatedSessionToken: it returns the session token and the second
// factors the login page should ask for.
func (s *AuthService) ResumeFederated(ctx context.Context, sessionToken string) (*models.AuthBeginResponse, error) {
	claims, err := s.validateSessionToken(sessionToken)
	if err != nil {
		return nil, err
	}
	if claims.Source != models.SourceFederated {
		return nil, errors.New("not a federated sign-in")
	}
	user, err := s.federatedLoginUser(ctx, claims.UserID)
	if err != nil {
		return nil, err
	}
	methods, err := s.UserMFAMethods(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if len(methods) == 0 {
		// The identity provider login succeeded and MFA is required: the
		// user sets up a Bor second factor now (exthost only holds such a
		// sign-in when self-enrollment is allowed).
		enroll, err := s.needsEnrollment(ctx, user.ID)
		if err != nil {
			return nil, err
		}
		if !enroll || !s.selfEnrollmentAllowed(ctx) {
			return nil, errors.New("no second factor is set up")
		}
		token, err := s.enrollmentToken(user, claims.Method, claims.Connection)
		if err != nil {
			return nil, err
		}
		return &models.AuthBeginResponse{SessionToken: token, Next: "mfa_setup", Username: user.Username}, nil
	}
	return &models.AuthBeginResponse{SessionToken: sessionToken, Next: "mfa", MFAMethods: methods, Username: user.Username}, nil
}

// federatedLoginUser loads an enabled federated account for the step flow.
func (s *AuthService) federatedLoginUser(ctx context.Context, userID string) (*models.User, error) {
	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil || user == nil || user.Source != models.SourceFederated {
		return nil, errors.New("invalid federated sign-in")
	}
	if !user.Enabled {
		return nil, errors.New("user account is disabled")
	}
	return user, nil
}

// LoginAuditDetail describes a step-flow login for the audit log. Federated
// sign-ins record their connection and the Bor second factor used.
func LoginAuditDetail(claims *AuthSessionClaims, factor string) string {
	if claims == nil || claims.Source != models.SourceFederated {
		return "via=step"
	}
	detail, _ := json.Marshal(map[string]string{
		"method": claims.Method, "connection": claims.Connection,
		"mfa": "true", "second_factor": "bor-" + factor,
	})
	return string(detail)
}

// MFARequiredByPolicy reports whether the administrator requires MFA for
// every sign-in.
func (s *AuthService) MFARequiredByPolicy(ctx context.Context) bool {
	return s.globalMFARequired(ctx)
}

// globalMFARequired reports whether MFA is required for all accounts by policy.
func (s *AuthService) globalMFARequired(ctx context.Context) bool {
	if s.mfaSvc == nil {
		return false
	}
	required, err := s.mfaSvc.IsMFARequired(ctx)
	return err == nil && required
}

// enforceMFACompleted ensures that, when a user has a second factor configured
// (or MFA is required by policy), the factor was satisfied earlier in this
// multi-step auth flow before a final token is issued.
func (s *AuthService) enforceMFACompleted(ctx context.Context, userID string, sc *AuthSessionClaims) error {
	configured, err := s.userHasMFA(ctx, userID)
	if err != nil {
		return err
	}
	if configured {
		if sc == nil || !sc.TOTPDone {
			return errMFARequiredUseStepFlow
		}
		return nil
	}
	if s.globalMFARequired(ctx) {
		return errMFASetupRequired
	}
	return nil
}

// errMFASetupRequired means MFA is required but the user has no second
// factor; with self-enrollment allowed, the sign-in continues with
// enrollment instead.
var errMFASetupRequired = errors.New("multi-factor authentication setup is required for this account; contact your administrator")

// ErrMFASetupRequired is returned, after the password was verified, when
// MFA is required, the account has no second factor and self-enrollment is
// off.
var ErrMFASetupRequired = errMFASetupRequired

// enrollmentSessionType marks a token that only permits setting up a second
// factor (it is never a session).
const enrollmentSessionType = "mfa_enrollment"

// enrollmentLifetime bounds how long a user has to set up a second factor.
const enrollmentLifetime = 10 * time.Minute

// selfEnrollmentAllowed reports the administrator's setting.
func (s *AuthService) selfEnrollmentAllowed(ctx context.Context) bool {
	if s.mfaSvc == nil {
		return false
	}
	ok, err := s.mfaSvc.SelfEnrollmentAllowed(ctx)
	return err == nil && ok
}

// MFAEnrollmentPossible reports whether a user who must set up a second
// factor may do it while signing in.
func (s *AuthService) MFAEnrollmentPossible(ctx context.Context) bool {
	return s.selfEnrollmentAllowed(ctx)
}

// needsEnrollment reports that MFA is required and the user has no factor.
func (s *AuthService) needsEnrollment(ctx context.Context, userID string) (bool, error) {
	if !s.globalMFARequired(ctx) {
		return false, nil
	}
	has, err := s.userHasMFA(ctx, userID)
	return !has, err
}

// enrollmentToken lets a user who has proven their first factor set up a
// second one; only the enrollment endpoints accept it.
func (s *AuthService) enrollmentToken(user *models.User, method, connection string) (string, error) {
	claims := &AuthSessionClaims{
		UserID:      user.ID,
		Username:    user.Username,
		Source:      user.Source,
		SessionType: enrollmentSessionType,
		Method:      method,
		Connection:  connection,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(enrollmentLifetime)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   user.ID,
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS384, claims).SignedString([]byte(s.jwtSecret))
}

// enrollmentStep answers a sign-in whose first factor succeeded but whose
// second factor must first be set up.
func (s *AuthService) enrollmentStep(user *models.User, method, connection string) (*models.AuthStepResponse, error) {
	token, err := s.enrollmentToken(user, method, connection)
	if err != nil {
		return nil, fmt.Errorf("failed to generate enrollment token: %w", err)
	}
	return &models.AuthStepResponse{SessionToken: token, Next: "mfa_setup"}, nil
}

// EnrollmentUser validates an enrollment token and returns its user, who
// must still be enabled and still lack a second factor (a token cannot
// replace a factor that is already set up).
func (s *AuthService) EnrollmentUser(ctx context.Context, token string) (*models.User, *AuthSessionClaims, error) {
	parsed, err := jwt.ParseWithClaims(token, &AuthSessionClaims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return []byte(s.jwtSecret), nil
	}, jwt.WithExpirationRequired())
	if err != nil {
		return nil, nil, errors.New("invalid enrollment token")
	}
	claims, ok := parsed.Claims.(*AuthSessionClaims)
	if !ok || !parsed.Valid || claims.SessionType != enrollmentSessionType || claims.UserID == "" {
		return nil, nil, errors.New("invalid enrollment token")
	}
	user, err := s.userRepo.GetByID(ctx, claims.UserID)
	if err != nil || user == nil || !user.Enabled {
		return nil, nil, errors.New("invalid enrollment token")
	}
	has, err := s.userHasMFA(ctx, user.ID)
	if err != nil {
		return nil, nil, err
	}
	if has {
		return nil, nil, errors.New("a second factor is already set up; sign in again")
	}
	return user, claims, nil
}

// EnrollmentAuditDetail describes a login completed by enrolling a factor.
func EnrollmentAuditDetail(claims *AuthSessionClaims, factor string) string {
	detail := map[string]string{"via": "mfa_enrollment", "mfa": "true", "second_factor": "bor-" + factor}
	if claims.Method != "" {
		detail["method"], detail["connection"] = claims.Method, claims.Connection
	}
	out, _ := json.Marshal(detail)
	return string(out)
}

// Login authenticates a user and returns a JWT token.
// This single-shot path does not run the second-factor step, so it refuses to
// issue a token when a second factor applies; such clients must use AuthBegin/
// AuthStep instead.
func (s *AuthService) Login(ctx context.Context, req *models.LoginRequest) (*models.LoginResponse, error) {
	if req.Username == "" || req.Password == "" {
		return nil, fmt.Errorf("username and password are required")
	}
	if err := s.guard.Check(ctx, req.Username); err != nil {
		return nil, err
	}
	resp, err := s.login(ctx, req)
	if err == nil {
		s.guard.Succeeded(ctx, req.Username)
	}
	return resp, err
}

func (s *AuthService) login(ctx context.Context, req *models.LoginRequest) (*models.LoginResponse, error) {

	// Try local authentication first
	user, err := s.userRepo.GetByUsername(ctx, req.Username)
	if err != nil {
		return nil, fmt.Errorf("failed to look up user: %w", err)
	}

	if user != nil && user.Source == models.SourceFederated {
		return nil, ErrFederatedAccount
	}
	if user != nil && user.Source == models.SourceLocal {
		if mfaErr := s.requireSingleShotMFAAllowed(ctx, user.ID); mfaErr != nil {
			return nil, mfaErr
		}
		return s.authenticateLocal(ctx, user, req.Password)
	}

	// Try LDAP authentication if configured
	if s.ldapSvc != nil && s.ldapSvc.IsEnabled() {
		// A local record exists only after first LDAP login; if it does and a
		// second factor is configured, block the single-shot path. For
		// not-yet-provisioned users, enforce only the global policy.
		if user != nil {
			if mfaErr := s.requireSingleShotMFAAllowed(ctx, user.ID); mfaErr != nil {
				return nil, mfaErr
			}
		} else if s.globalMFARequired(ctx) {
			return nil, errMFARequiredUseStepFlow
		}
		return s.authenticateLDAP(ctx, req.Username, req.Password)
	}

	// No such account: counted like a wrong password of one that exists.
	s.guard.Failed(ctx, req.Username)
	return nil, fmt.Errorf("invalid username or password")
}

// requireSingleShotMFAAllowed returns an error when the single-shot Login path
// must not issue a token because a second factor applies to the user.
func (s *AuthService) requireSingleShotMFAAllowed(ctx context.Context, userID string) error {
	configured, err := s.userHasMFA(ctx, userID)
	if err != nil {
		return err
	}
	if configured || s.globalMFARequired(ctx) {
		return errMFARequiredUseStepFlow
	}
	return nil
}

// authenticateLocal verifies credentials against local database
func (s *AuthService) authenticateLocal(ctx context.Context, user *models.User, password string) (*models.LoginResponse, error) {
	if !user.Enabled {
		return nil, fmt.Errorf("user account is disabled")
	}

	if err := verifyPassword(user.PasswordHash, password); err != nil {
		s.guard.Failed(ctx, user.Username)
		return nil, fmt.Errorf("invalid username or password")
	}
	s.upgradePasswordHash(context.WithoutCancel(ctx), user, password)

	token, err := s.generateToken(user)
	if err != nil {
		return nil, fmt.Errorf("failed to generate token: %w", err)
	}

	return &models.LoginResponse{
		Token: token,
		User:  *user,
	}, nil
}

// authenticateLDAP verifies credentials against LDAP server
func (s *AuthService) authenticateLDAP(ctx context.Context, username, password string) (*models.LoginResponse, error) {
	ldapUser, err := s.ldapSvc.Authenticate(username, password)
	if err != nil {
		log.Printf("LDAP authentication failed for user %s: %v", username, err)
		s.guard.Failed(ctx, username)
		return nil, fmt.Errorf("invalid username or password")
	}

	// Check if user exists in local DB, create/update if needed
	user, err := s.userRepo.GetByUsername(ctx, username)
	if err != nil {
		return nil, fmt.Errorf("failed to look up user: %w", err)
	}

	if user == nil {
		// Create LDAP user in local database
		user = &models.User{
			Username: ldapUser.Username,
			Email:    ldapUser.Email,
			FullName: ldapUser.FullName,
			Source:   models.SourceLDAP,
			Enabled:  true,
		}
		err = s.userRepo.Create(ctx, user)
		if err != nil {
			return nil, fmt.Errorf("failed to create LDAP user: %w", err)
		}
	} else {
		// An existing account that is not an LDAP account must never be
		// signed into with an LDAP password: a federated or local account
		// with the same username belongs to someone else.
		if user.Source != models.SourceLDAP {
			return nil, fmt.Errorf("invalid username or password")
		}
		if !user.Enabled {
			return nil, fmt.Errorf("user account is disabled")
		}
		// Update user info from LDAP
		email := ldapUser.Email
		fullName := ldapUser.FullName
		err = s.userRepo.Update(ctx, user.ID, &models.UpdateUserRequest{
			Email:    &email,
			FullName: &fullName,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to update LDAP user: %w", err)
		}
		user.Email = email
		user.FullName = fullName
	}

	if linkErr := s.linkDirectoryIdentity(ctx, user.ID, ldapUser.ID); linkErr != nil {
		if errors.Is(linkErr, database.ErrIdentityDisabled) {
			return nil, fmt.Errorf("user account is disabled")
		}
		return nil, linkErr
	}
	blocked, err := s.userRepo.IsBlocked(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if blocked {
		return nil, fmt.Errorf("user account is disabled")
	}

	// Sync role bindings based on LDAP group membership.
	if len(s.ldapSvc.config.GroupRoleMap) > 0 {
		s.syncLDAPRoles(ctx, user.ID, ldapUser.Groups, s.ldapSvc.config.GroupRoleMap)
	}

	if s.ldapSvc.config.SyncUserGroups && s.userGroupRepo != nil {
		if syncErr := s.syncLDAPUserGroups(ctx, user.ID, ldapUser.Groups); syncErr != nil {
			// Somebody who left a group could still have its roles.
			return nil, fmt.Errorf("failed to update the user groups: %w", syncErr)
		}
	}

	token, err := s.generateToken(user)
	if err != nil {
		return nil, fmt.Errorf("failed to generate token: %w", err)
	}

	return &models.LoginResponse{
		Token: token,
		User:  *user,
	}, nil
}

// syncLDAPUserGroups makes the user a member of exactly those user groups
// with directory groups that name one of theirs. Other user groups are left
// alone.
func (s *AuthService) syncLDAPUserGroups(ctx context.Context, userID string, ldapGroups []string) error {
	groups, err := s.userGroupRepo.ListAll(ctx)
	if err != nil {
		return err
	}
	memberships, err := s.memberRepo.ListByUserID(ctx, userID)
	if err != nil {
		return err
	}
	current := make(map[string]string, len(memberships))
	for _, m := range memberships {
		current[m.GroupID] = m.ID
	}
	for _, g := range groups {
		if len(g.DirectoryGroups) == 0 || g.ManagedBy != nil {
			continue
		}
		member := slices.ContainsFunc(g.DirectoryGroups, func(name string) bool { return slices.Contains(ldapGroups, name) })
		switch id, has := current[g.ID]; {
		case member && !has:
			if err := s.memberRepo.Create(ctx, &models.UserGroupMember{GroupID: g.ID, UserID: userID}); err != nil {
				return err
			}
			log.Printf("LDAP: user %s joined the user group %q", userID, g.Name)
		case !member && has:
			if err := s.memberRepo.Delete(ctx, id); err != nil {
				return err
			}
			log.Printf("LDAP: user %s left the user group %q", userID, g.Name)
		}
	}
	return nil
}

// ParseLDAPRoleTarget splits a group-role-map value into a role name and an
// optional node group name: "Org Admin" grants the role globally,
// "Org Admin@Berlin Office" grants it scoped to the node group named
// "Berlin Office".
func ParseLDAPRoleTarget(value string) (roleName, nodeGroupName string) {
	role, group, _ := strings.Cut(value, "@")
	return strings.TrimSpace(role), strings.TrimSpace(group)
}

// ldapBindingKey identifies one role binding by role and scope.
type ldapBindingKey struct {
	roleID    string
	scopeType string
	scopeID   string
}

// planLDAPRoleSync decides which bindings to create and which binding IDs to
// delete. Only keys in managed are ever touched: a binding whose (role,
// scope) is not produced by the LDAP map was made by an administrator and is
// left alone.
func planLDAPRoleSync(wanted, managed map[ldapBindingKey]bool, current map[ldapBindingKey]string) (create []ldapBindingKey, remove []string) {
	for key := range managed {
		bindingID, has := current[key]
		switch {
		case wanted[key] && !has:
			create = append(create, key)
		case !wanted[key] && has:
			remove = append(remove, bindingID)
		}
	}
	sort.Slice(create, func(i, j int) bool {
		if create[i].roleID != create[j].roleID {
			return create[i].roleID < create[j].roleID
		}
		return create[i].scopeID < create[j].scopeID
	})
	sort.Strings(remove)
	return create, remove
}

// dropUncreatableScopedKeys is applied while node-group-scoped RBAC is off:
// scoped mappings must not create bindings, so wanted scoped keys that do
// not exist yet are dropped. Existing scoped bindings stay wanted while the
// user is still in the LDAP group and are removed once they leave, so a stale
// grant cannot come back to life when the feature is enabled again.
func dropUncreatableScopedKeys(wanted map[ldapBindingKey]bool, current map[ldapBindingKey]string) {
	for key := range wanted {
		if _, has := current[key]; key.scopeType == models.ScopeNodeGroup && !has {
			delete(wanted, key)
		}
	}
}

// syncLDAPRoles grants or revokes the role bindings produced by groupRoleMap
// based on the user's current LDAP group memberships. Map values are role
// names, optionally scoped to a node group ("Role@Node Group"). Only
// (role, scope) pairs that appear in the map are touched; role bindings
// created by an administrator are left intact.
func (s *AuthService) syncLDAPRoles(ctx context.Context, userID string, ldapGroups []string, groupRoleMap map[string]string) {
	memberOf := make(map[string]bool, len(ldapGroups))
	for _, grp := range ldapGroups {
		memberOf[grp] = true
	}

	var groupIDsByName map[string]string // loaded on first scoped mapping
	resolve := func(value string) (ldapBindingKey, bool) {
		roleName, groupName := ParseLDAPRoleTarget(value)
		role, err := s.roleRepo.GetByName(ctx, roleName)
		if err != nil || role == nil {
			log.Printf("syncLDAPRoles: role %q not found in DB, skipping", roleName)
			return ldapBindingKey{}, false
		}
		if groupName == "" {
			return ldapBindingKey{roleID: role.ID, scopeType: models.ScopeGlobal}, true
		}
		if s.nodeGroupRepo == nil {
			log.Printf("syncLDAPRoles: node-group mapping %q unavailable, skipping", value)
			return ldapBindingKey{}, false
		}
		if groupIDsByName == nil {
			groups, err := s.nodeGroupRepo.ListAll(ctx)
			if err != nil {
				log.Printf("syncLDAPRoles: list node groups: %v", err)
				return ldapBindingKey{}, false
			}
			groupIDsByName = make(map[string]string, len(groups))
			for _, g := range groups {
				groupIDsByName[g.Name] = g.ID
			}
		}
		groupID, ok := groupIDsByName[groupName]
		if !ok {
			log.Printf("syncLDAPRoles: node group %q not found, skipping mapping %q", groupName, value)
			return ldapBindingKey{}, false
		}
		return ldapBindingKey{roleID: role.ID, scopeType: models.ScopeNodeGroup, scopeID: groupID}, true
	}

	wanted := make(map[ldapBindingKey]bool)
	managed := make(map[ldapBindingKey]bool)
	resolved := make(map[string]ldapBindingKey)
	for ldapGroup, value := range groupRoleMap {
		key, seen := resolved[value]
		if !seen {
			var ok bool
			if key, ok = resolve(value); !ok {
				continue
			}
			resolved[value] = key
		}
		managed[key] = true
		if memberOf[ldapGroup] {
			wanted[key] = true
		}
	}

	bindings, err := s.bindingRepo.ListByUserID(ctx, userID)
	if err != nil {
		log.Printf("syncLDAPRoles: list bindings for user %s: %v", userID, err)
		return
	}
	current := make(map[ldapBindingKey]string, len(bindings))
	for _, b := range bindings {
		key := ldapBindingKey{roleID: b.RoleID, scopeType: b.ScopeType}
		if b.ScopeID != nil {
			key.scopeID = *b.ScopeID
		}
		current[key] = b.ID
	}

	if !s.nodeGroupScopesEnabled() {
		dropUncreatableScopedKeys(wanted, current)
	}

	create, remove := planLDAPRoleSync(wanted, managed, current)
	for _, key := range create {
		binding := &models.UserRoleBinding{UserID: userID, RoleID: key.roleID, ScopeType: key.scopeType}
		if key.scopeID != "" {
			scopeID := key.scopeID
			binding.ScopeID = &scopeID
		}
		if createErr := s.bindingRepo.Create(ctx, binding); createErr != nil {
			log.Printf("syncLDAPRoles: grant role %s (%s %s) to user %s: %v", key.roleID, key.scopeType, key.scopeID, userID, createErr)
		} else {
			log.Printf("syncLDAPRoles: granted role %s (%s %s) to LDAP user %s", key.roleID, key.scopeType, key.scopeID, userID)
		}
	}
	for _, bindingID := range remove {
		if delErr := s.bindingRepo.Delete(ctx, bindingID); delErr != nil {
			log.Printf("syncLDAPRoles: revoke binding %s from user %s: %v", bindingID, userID, delErr)
		} else {
			log.Printf("syncLDAPRoles: revoked binding %s from LDAP user %s", bindingID, userID)
		}
	}
}

// generateToken creates a JWT token for the given user
func (s *AuthService) generateToken(user *models.User) (string, error) {
	claims := &Claims{
		UserID:   user.ID,
		Username: user.Username,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(s.tokenLifetime)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   user.ID,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS384, claims)
	return token.SignedString([]byte(s.jwtSecret))
}

// RefreshClaims represents JWT claims for a refresh token.
type RefreshClaims struct {
	UserID    string `json:"user_id"`
	Username  string `json:"username"`
	TokenType string `json:"token_type"` // always "refresh"
	jwt.RegisteredClaims
}

// GenerateRefreshToken creates a refresh JWT for the given user.
func (s *AuthService) GenerateRefreshToken(user *models.User) (string, error) {
	claims := &RefreshClaims{
		UserID:    user.ID,
		Username:  user.Username,
		TokenType: "refresh",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(s.refreshLifetime)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   user.ID,
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS384, claims)
	return token.SignedString([]byte(s.jwtSecret))
}

// ValidateRefreshToken validates a refresh JWT and returns its claims.
// It also rejects refresh tokens revoked server-side (issued before the user's
// tokens_valid_after cut-off).
func (s *AuthService) ValidateRefreshToken(ctx context.Context, tokenString string) (*RefreshClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &RefreshClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(s.jwtSecret), nil
	})
	if err != nil {
		return nil, fmt.Errorf("invalid refresh token: %w", err)
	}

	claims, ok := token.Claims.(*RefreshClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid refresh token claims")
	}
	if claims.TokenType != "refresh" {
		return nil, fmt.Errorf("invalid token: not a refresh token")
	}
	if err := s.checkTokenNotRevoked(ctx, claims.UserID, claims.IssuedAt); err != nil {
		return nil, err
	}
	return claims, nil
}

// TokenLifetime returns the configured access token lifetime in seconds.
func (s *AuthService) TokenLifetime() int {
	return int(s.tokenLifetime.Seconds())
}

// RefreshLifetimeSeconds returns the configured refresh token lifetime in seconds.
func (s *AuthService) RefreshLifetimeSeconds() int {
	return int(s.refreshLifetime.Seconds())
}

// ValidateToken validates a JWT token and returns the claims.
// It rejects auth session tokens (session_type == "auth_session") so they
// cannot be used as regular bearer tokens, and rejects tokens that have been
// revoked server-side (issued before the user's tokens_valid_after cut-off).
func (s *AuthService) ValidateToken(ctx context.Context, tokenString string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(s.jwtSecret), nil
	})
	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}

	// Only login session tokens are bearer tokens. Every other token signed
	// with the same key carries a type (step-flow and enrollment sessions:
	// session_type; refresh tokens: token_type; step-up tokens: purpose and
	// an audience) and is refused here.
	mapToken, _, err := jwt.NewParser().ParseUnverified(tokenString, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}
	mc, _ := mapToken.Claims.(jwt.MapClaims)
	for _, typed := range []string{"session_type", "token_type", "purpose", "aud"} {
		if _, present := mc[typed]; present {
			return nil, fmt.Errorf("invalid token: not a login session")
		}
	}
	if claims.UserID == "" {
		return nil, fmt.Errorf("invalid token claims")
	}

	// Server-side revocation: reject tokens issued before the user's cut-off.
	if err := s.checkTokenNotRevoked(ctx, claims.UserID, claims.IssuedAt); err != nil {
		return nil, err
	}

	return claims, nil
}

// checkTokenNotRevoked rejects a token whose issued-at time predates the user's
// tokens_valid_after cut-off. A nil userRepo or zero cut-off is a no-op.
func (s *AuthService) checkTokenNotRevoked(ctx context.Context, userID string, issuedAt *jwt.NumericDate) error {
	if s.userRepo == nil || userID == "" {
		return nil
	}
	validAfter, err := s.userRepo.GetTokensValidAfter(ctx, userID)
	if err != nil {
		// Fail closed: if we cannot determine revocation state, reject.
		return fmt.Errorf("failed to verify token validity: %w", err)
	}
	if validAfter.IsZero() {
		return nil
	}
	if issuedAt == nil || issuedAt.Before(validAfter) {
		return fmt.Errorf("token has been revoked")
	}
	return nil
}

// InvalidateUserTokens revokes all outstanding tokens for a user by advancing
// their tokens_valid_after cut-off to now. Used on logout, disable, password
// change, and deletion.
func (s *AuthService) InvalidateUserTokens(ctx context.Context, userID string) error {
	if s.userRepo == nil || userID == "" {
		return nil
	}
	return s.userRepo.InvalidateTokens(ctx, userID)
}

// GenerateSessionToken creates a short-lived (5 min) JWT for the auth flow.
// It is exported so that WebAuthn handlers can re-issue a session token with
// MFA done after a successful WebAuthn assertion.
func (s *AuthService) GenerateSessionToken(userID, username, source string, totpDone bool) (string, error) {
	return s.generateSessionToken(userID, username, source, totpDone)
}

// generateSessionToken creates a short-lived (5 min) JWT for the auth flow.
func (s *AuthService) generateSessionToken(userID, username, source string, totpDone bool) (string, error) {
	claims := &AuthSessionClaims{
		UserID:      userID,
		Username:    username,
		Source:      source,
		TOTPDone:    totpDone,
		SessionType: "auth_session",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   userID,
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS384, claims)
	return token.SignedString([]byte(s.jwtSecret))
}

// ValidateSessionToken parses and validates an AuthSessionClaims token.
// Exported so WebAuthn handlers can verify the session token.
func (s *AuthService) ValidateSessionToken(tokenString string) (*AuthSessionClaims, error) {
	return s.validateSessionToken(tokenString)
}

// validateSessionToken parses and validates an AuthSessionClaims token.
func (s *AuthService) validateSessionToken(tokenString string) (*AuthSessionClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &AuthSessionClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(s.jwtSecret), nil
	})
	if err != nil {
		return nil, fmt.Errorf("invalid session token: %w", err)
	}

	claims, ok := token.Claims.(*AuthSessionClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid session token claims")
	}
	if claims.SessionType != "auth_session" {
		return nil, fmt.Errorf("invalid session token: wrong session_type")
	}
	return claims, nil
}

// AuthBegin starts the multi-step authentication flow.
// Returns a short-lived session token and the next required step.
func (s *AuthService) AuthBegin(ctx context.Context, req *models.AuthBeginRequest) (*models.AuthBeginResponse, error) {
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if err := s.guard.Check(ctx, req.Username); err != nil {
		return nil, err
	}

	user, err := s.userRepo.GetByUsername(ctx, req.Username)
	if err != nil {
		return nil, fmt.Errorf("failed to look up user: %w", err)
	}

	// If the user does not exist locally but LDAP is enabled, let the full
	// authentication step handle it — LDAP users are created on first login.
	if user == nil {
		if s.ldapSvc != nil && s.ldapSvc.IsEnabled() {
			// Issue a session token without a real user ID; the password step
			// will authenticate against LDAP and create the user record.
			sessionToken, tokenErr := s.generateSessionToken("", req.Username, models.SourceLDAP, false)
			if tokenErr != nil {
				return nil, fmt.Errorf("failed to generate session token: %w", tokenErr)
			}
			return &models.AuthBeginResponse{
				SessionToken: sessionToken,
				Next:         "password",
			}, nil
		}
		return nil, fmt.Errorf("invalid username or password")
	}
	if !user.Enabled {
		return nil, fmt.Errorf("user account is disabled")
	}

	// Federated accounts never use a password: send the browser to the
	// identity provider that owns the account.
	if user.Source == models.SourceFederated {
		provider := ""
		if user.FederationProvider != nil {
			provider = *user.FederationProvider
		}
		if s.externalLogin != nil {
			if url, ok := s.externalLogin(provider, user.Username); ok {
				return &models.AuthBeginResponse{Next: "redirect", RedirectURL: url}, nil
			}
		}
		return nil, fmt.Errorf("this account signs in through an identity provider that is not available")
	}

	source := user.Source

	// Check whether MFA is needed. Applies to all user sources (local and LDAP).
	mfaMethods, err := s.UserMFAMethods(ctx, user.ID)
	if err != nil {
		return nil, err
	}

	sessionToken, err := s.generateSessionToken(user.ID, user.Username, source, false)
	if err != nil {
		return nil, fmt.Errorf("failed to generate session token: %w", err)
	}

	next := "password"
	if len(mfaMethods) > 0 {
		next = "mfa"
	}

	return &models.AuthBeginResponse{
		SessionToken: sessionToken,
		Next:         next,
		MFAMethods:   mfaMethods,
	}, nil
}

// PasswordStepAfterSecondFactor returns the session token for the password
// step of a sign-in whose second factor is done. A security key that did
// not verify its user proves possession only, and the account of a
// directory is checked there with the password: for both the sign-in goes
// on with the password instead of ending with the key.
func (s *AuthService) PasswordStepAfterSecondFactor(claims *AuthSessionClaims) (string, error) {
	return s.generateSessionToken(claims.UserID, claims.Username, claims.Source, true)
}

// AuthStep advances the multi-step authentication flow.
func (s *AuthService) AuthStep(ctx context.Context, req *models.AuthStepRequest) (*models.AuthStepResponse, error) {
	sessionClaims, err := s.validateSessionToken(req.SessionToken)
	if err != nil {
		return nil, fmt.Errorf("invalid session: %w", err)
	}
	if lockErr := s.guard.Check(ctx, sessionClaims.Username); lockErr != nil {
		return nil, lockErr
	}
	resp, err := s.authStep(ctx, req, sessionClaims)
	// The sign-in is complete when the session is issued.
	if err == nil && resp.Token != "" && resp.User != nil {
		s.guard.Succeeded(ctx, sessionClaims.Username)
	}
	return resp, err
}

func (s *AuthService) authStep(ctx context.Context, req *models.AuthStepRequest, sessionClaims *AuthSessionClaims) (*models.AuthStepResponse, error) {
	switch req.Type {
	case "totp":
		if s.mfaSvc == nil {
			return nil, fmt.Errorf("MFA not configured")
		}
		if err := s.mfaSvc.VerifyCode(ctx, sessionClaims.UserID, req.Credential); err != nil {
			s.guard.Failed(ctx, sessionClaims.Username)
			return nil, fmt.Errorf("invalid TOTP code")
		}
		// A federated user has already signed in at their identity
		// provider: the code completes the login.
		if sessionClaims.Source == models.SourceFederated {
			user, err := s.federatedLoginUser(ctx, sessionClaims.UserID)
			if err != nil {
				return nil, err
			}
			loginResp, err := s.IssueTokenByUserID(ctx, user.ID)
			if err != nil {
				return nil, err
			}
			return &models.AuthStepResponse{
				Token: loginResp.Token, User: &loginResp.User,
				AuditDetail: LoginAuditDetail(sessionClaims, "totp"),
			}, nil
		}
		// Issue new session token with totp_done=true.
		newToken, err := s.generateSessionToken(sessionClaims.UserID, sessionClaims.Username, sessionClaims.Source, true)
		if err != nil {
			return nil, fmt.Errorf("failed to generate session token: %w", err)
		}
		return &models.AuthStepResponse{
			SessionToken: newToken,
			Next:         "password",
		}, nil

	case "password":
		if sessionClaims.Source == models.SourceFederated {
			return nil, ErrFederatedAccount
		}
		// UserID is empty for first-time LDAP users (not yet in local DB).
		// In that case, skip MFA checks (no local record) and go straight to LDAP.
		if sessionClaims.UserID == "" && sessionClaims.Source == models.SourceLDAP {
			loginResp, err := s.authenticateLDAP(ctx, sessionClaims.Username, req.Credential)
			if err != nil {
				return nil, err
			}
			// A first LDAP login is subject to the MFA policy too.
			enroll, err := s.needsEnrollment(ctx, loginResp.User.ID)
			if err != nil {
				return nil, err
			}
			if enroll {
				if !s.selfEnrollmentAllowed(ctx) {
					return nil, ErrMFASetupRequired
				}
				return s.enrollmentStep(&loginResp.User, "", "")
			}
			return &models.AuthStepResponse{Next: "done", Token: loginResp.Token, User: &loginResp.User}, nil
		}

		user, err := s.userRepo.GetByID(ctx, sessionClaims.UserID)
		if err != nil || user == nil {
			return nil, fmt.Errorf("invalid username or password")
		}
		if !user.Enabled {
			return nil, fmt.Errorf("user account is disabled")
		}
		if user.Source == models.SourceFederated {
			return nil, ErrFederatedAccount
		}

		// Enforce the second factor: if the user has MFA configured (or MFA is
		// required by policy) it must have been completed earlier in this flow.
		// A missing second factor is reported only after the password has
		// been verified below, so the answer reveals nothing to someone who
		// only knows the username.
		setupNeeded := false
		if mfaErr := s.enforceMFACompleted(ctx, user.ID, sessionClaims); mfaErr != nil {
			if !errors.Is(mfaErr, errMFASetupRequired) {
				return nil, mfaErr
			}
			setupNeeded = true
		}

		var loginResp *models.LoginResponse
		if sessionClaims.Source == models.SourceLDAP {
			loginResp, err = s.authenticateLDAP(ctx, user.Username, req.Credential)
		} else {
			loginResp, err = s.authenticateLocal(ctx, user, req.Credential)
		}
		if err != nil {
			return nil, err
		}
		if setupNeeded {
			if !s.selfEnrollmentAllowed(ctx) {
				return nil, ErrMFASetupRequired
			}
			return s.enrollmentStep(user, "", "")
		}

		return &models.AuthStepResponse{
			Token: loginResp.Token,
			User:  &loginResp.User,
		}, nil

	default:
		return nil, fmt.Errorf("unknown step type: %s", req.Type)
	}
}

// CreateUser creates a new local user
func (s *AuthService) CreateUser(ctx context.Context, req *models.CreateUserRequest) (*models.User, error) {
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if req.Password == "" {
		return nil, fmt.Errorf("password is required")
	}
	if err := validatePasswordStrength(req.Password); err != nil {
		return nil, err
	}

	// Check if user already exists
	existing, err := s.userRepo.GetByUsername(ctx, req.Username)
	if err != nil {
		return nil, fmt.Errorf("failed to check existing user: %w", err)
	}
	if existing != nil {
		return nil, fmt.Errorf("username already exists")
	}

	hashedPassword, err := hashPassword(req.Password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	user := &models.User{
		Username:     req.Username,
		PasswordHash: hashedPassword,
		Email:        req.Email,
		FullName:     req.FullName,
		Source:       models.SourceLocal,
		Enabled:      true,
	}

	if err := s.userRepo.Create(ctx, user); err != nil {
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	// Assign role binding if a role name is provided.
	// Note: If role assignment fails, the user exists without roles (no permissions).
	// This is safe since the user simply cannot perform any authorized operations.
	if req.RoleName != "" {
		if err := s.assignRoleToUser(ctx, user.ID, req.RoleName); err != nil {
			return nil, fmt.Errorf("failed to assign role: %w", err)
		}
	}

	return user, nil
}

// EnsureCallerCanAssignRole verifies that the caller holds, globally, every
// permission granted by roleName. The user-creation path binds the role
// globally, so a permission the caller holds only for some node groups is not
// enough (privilege-escalation guard for the user-creation path).
func (s *AuthService) EnsureCallerCanAssignRole(ctx context.Context, callerUserID, roleName string) error {
	if roleName == "" {
		return nil
	}
	role, err := s.roleRepo.GetByName(ctx, roleName)
	if err != nil {
		return fmt.Errorf("failed to look up role: %w", err)
	}
	if role == nil {
		return fmt.Errorf("role not found: %s", roleName)
	}
	grants, err := s.GetUserGrants(ctx, callerUserID)
	if err != nil {
		return fmt.Errorf("failed to load caller permissions: %w", err)
	}
	rolePerms, err := s.roleRepo.GetPermissionsByRoleID(ctx, role.ID)
	if err != nil {
		return fmt.Errorf("failed to load role permissions: %w", err)
	}
	if ok, _ := grants.CanDelegate(rolePerms, authz.BindingTarget{ScopeType: models.ScopeGlobal}); !ok {
		return fmt.Errorf("cannot assign a role that grants permissions you do not hold")
	}
	return nil
}

// assignRoleToUser creates a global role binding for a user by role name
func (s *AuthService) assignRoleToUser(ctx context.Context, userID, roleName string) error {
	role, err := s.roleRepo.GetByName(ctx, roleName)
	if err != nil {
		return fmt.Errorf("failed to look up role: %w", err)
	}
	if role == nil {
		return fmt.Errorf("role not found: %s", roleName)
	}

	binding := &models.UserRoleBinding{
		UserID:    userID,
		RoleID:    role.ID,
		ScopeType: models.ScopeGlobal,
	}
	return s.bindingRepo.Create(ctx, binding)
}

// GetUser retrieves a user by ID
func (s *AuthService) GetUser(ctx context.Context, id string) (*models.User, error) {
	return s.userRepo.GetByID(ctx, id)
}

// GetUserGrants returns the user's permissions with the scope each is held
// at, from direct role bindings plus roles inherited through user-group
// membership. It uses the same computation as the request authorizer, so
// what the frontend shows always matches what the backend enforces.
func (s *AuthService) GetUserGrants(ctx context.Context, userID string) (authz.Grants, error) {
	return authz.ComputeGrants(ctx, s.bindingRepo, s.roleRepo, userID,
		authz.GrantOptions{NodeGroupScopes: s.nodeGroupScopesEnabled()})
}

// logoutAudience marks logout tickets (never a session).
const logoutAudience = "bor-logout"

// LogoutTicket proves, for two minutes, that userID has just logged out of
// Bor in this browser; single logout modules require it before ending the
// identity provider session.
func (s *AuthService) LogoutTicket(userID string) (string, error) {
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS384, &jwt.RegisteredClaims{
		Subject:   userID,
		Audience:  jwt.ClaimStrings{logoutAudience},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Minute)),
	}).SignedString([]byte(s.jwtSecret))
}

// ValidateLogoutTicket returns the user of a logout ticket.
func (s *AuthService) ValidateLogoutTicket(ticket string) (string, error) {
	claims := &jwt.RegisteredClaims{}
	t, err := jwt.ParseWithClaims(ticket, claims, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return []byte(s.jwtSecret), nil
	}, jwt.WithAudience(logoutAudience), jwt.WithExpirationRequired())
	if err != nil || !t.Valid || claims.Subject == "" {
		return "", errors.New("invalid logout ticket")
	}
	return claims.Subject, nil
}

// administrativePermissions let their holder change who may do what; an
// account holding any of them, anywhere, is an administrator.
var administrativePermissions = [][2]string{
	{"role", "create"}, {"role", "edit"}, {"role", "delete"}, {"role", "manage"},
	{"user", "create"}, {"user", "edit"}, {"user", "delete"}, {"user", "manage"},
	{"user_group", "create"}, {"user_group", "edit"}, {"settings", "manage"},
}

// IsAdministrator reports whether the user holds an administrative
// permission (directly or through a user group, globally or for a node
// group).
func (s *AuthService) IsAdministrator(ctx context.Context, userID string) (bool, error) {
	grants, err := s.GetUserGrants(ctx, userID)
	if err != nil {
		return false, err
	}
	for _, p := range administrativePermissions {
		if !grants.Scope(p[0], p[1]).IsEmpty() {
			return true, nil
		}
	}
	return false, nil
}

// GetUserPermissions returns the sorted "resource:action" permissions the
// user holds anywhere (globally or for at least one node group).
func (s *AuthService) GetUserPermissions(ctx context.Context, userID string) ([]string, error) {
	grants, err := s.GetUserGrants(ctx, userID)
	if err != nil {
		return nil, err
	}
	return grants.Keys(), nil
}

// ListUsers returns all users
func (s *AuthService) ListUsers(ctx context.Context, limit, offset int) ([]*models.User, error) {
	if limit <= 0 {
		limit = 50
	}
	return s.userRepo.List(ctx, limit, offset)
}

// identifyDisabled looks up the directory entry of an LDAP account that was
// disabled, for one that has not signed in since entries are recorded.
func (s *AuthService) identifyDisabled(ctx context.Context, id string) {
	if s.ldapSvc == nil || s.identityRepo == nil || !s.ldapSvc.IsEnabled() {
		return
	}
	user, err := s.userRepo.GetByID(ctx, id)
	if err != nil || user == nil || user.Source != models.SourceLDAP {
		return
	}
	entry, err := s.ldapSvc.LookupID(user.Username)
	if err == nil {
		err = s.linkDirectoryIdentity(ctx, id, entry)
	}
	if err != nil && !errors.Is(err, database.ErrIdentityDisabled) {
		log.Printf("LDAP: the directory entry of the disabled account %s was not found, so other servers may not disable it: %v", user.Username, err)
	}
}

// UpdateUser updates a user
func (s *AuthService) UpdateUser(ctx context.Context, id string, req *models.UpdateUserRequest) error {
	// Refuse to disable the last Super Admin — that would lock the system out.
	if req.Enabled != nil && !*req.Enabled {
		last, err := s.isLastSuperAdmin(ctx, id)
		if err != nil {
			return err
		}
		if last {
			return ErrLastSuperAdmin
		}
	}
	if req.Enabled != nil && *req.Enabled {
		blocked, err := s.userRepo.IsBlocked(ctx, id)
		if err != nil {
			return err
		}
		if blocked {
			return ErrDisabledCentrally
		}
	}
	if err := s.userRepo.Update(ctx, id, req); err != nil {
		return err
	}
	// Revoke outstanding sessions when an account is disabled.
	if req.Enabled != nil && !*req.Enabled {
		s.identifyDisabled(ctx, id)
		return s.userRepo.InvalidateTokens(ctx, id)
	}
	return nil
}

// ErrDisabledCentrally refuses to enable an account that is disabled at the
// central server.
var ErrDisabledCentrally = errors.New("the account is disabled at the central server")

// ErrMorePermissions refuses to take over an account that may do more than
// the one who asks for it.
var ErrMorePermissions = errors.New("the account has permissions you do not hold")

// EnsureCallerCanTakeOver verifies that the caller may do everything the
// account may. Who sets the password or the email address of an account can
// sign in as its owner, so without this a user administrator could become a
// Super Admin.
func (s *AuthService) EnsureCallerCanTakeOver(ctx context.Context, callerID, userID string) error {
	if callerID == userID {
		return nil
	}
	caller, err := s.GetUserGrants(ctx, callerID)
	if err != nil {
		return fmt.Errorf("failed to load caller permissions: %w", err)
	}
	account, err := s.GetUserGrants(ctx, userID)
	if err != nil {
		return fmt.Errorf("failed to load the permissions of the account: %w", err)
	}
	if ok, missing := caller.Covers(account); !ok {
		return fmt.Errorf("%w: %s", ErrMorePermissions, missing)
	}
	return nil
}

// IsLocalSuperAdmin reports whether the user is a Super Admin without the
// help of another server.
func (s *AuthService) IsLocalSuperAdmin(ctx context.Context, userID string) (bool, error) {
	role, err := s.roleRepo.GetByName(ctx, models.RoleSuperAdmin)
	if err != nil || role == nil {
		return false, err
	}
	bindings, err := s.bindingRepo.ListEffectiveBindings(ctx, userID)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(bindings, func(b models.EffectiveBinding) bool {
		return b.RoleID == role.ID && b.ScopeType == models.ScopeGlobal && !b.Central
	}), nil
}

// ErrLastSuperAdmin is returned when an operation (delete, disable, or role
// removal) would remove the only remaining Super Admin from the system.
var ErrLastSuperAdmin = errors.New("operation would remove the last Super Admin from the system")

// DeleteUser deletes a user. After deletion, token validation fails closed
// (the user lookup returns not-found), so outstanding tokens stop working.
func (s *AuthService) DeleteUser(ctx context.Context, id string) error {
	// Refuse to delete the last Super Admin, or the system could be locked out.
	last, err := s.isLastSuperAdmin(ctx, id)
	if err != nil {
		return err
	}
	if last {
		return ErrLastSuperAdmin
	}
	return s.userRepo.Delete(ctx, id)
}

// isLastSuperAdmin reports whether the user holds the Super Admin role and is
// the only user who does — i.e. removing their admin access (delete, disable,
// or unassigning the role) would leave the system with no administrator.
func (s *AuthService) isLastSuperAdmin(ctx context.Context, id string) (bool, error) {
	role, err := s.roleRepo.GetByName(ctx, models.RoleSuperAdmin)
	if err != nil || role == nil {
		// No Super Admin role defined — nothing to guard.
		return false, nil
	}
	bindings, err := s.bindingRepo.ListByUserID(ctx, id)
	if err != nil {
		return false, fmt.Errorf("failed to check user roles: %w", err)
	}
	isSuperAdmin := false
	for _, b := range bindings {
		// Only a global Super Admin binding makes someone a Super Admin.
		if b.RoleID == role.ID && b.ScopeType == models.ScopeGlobal {
			isSuperAdmin = true
			break
		}
	}
	if !isSuperAdmin {
		return false, nil
	}
	count, err := s.bindingRepo.CountUsersWithGlobalRole(ctx, role.ID)
	if err != nil {
		return false, fmt.Errorf("failed to count super admins: %w", err)
	}
	return count <= 1, nil
}

// IssueTokenByUserID issues a final JWT for a user by ID without password verification.
// Used by WebAuthn authentication after a successful assertion.
func (s *AuthService) IssueTokenByUserID(ctx context.Context, userID string) (*models.LoginResponse, error) {
	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil || user == nil {
		return nil, fmt.Errorf("user not found")
	}
	if !user.Enabled {
		return nil, fmt.Errorf("user account is disabled")
	}
	token, err := s.generateToken(user)
	if err != nil {
		return nil, fmt.Errorf("failed to generate token: %w", err)
	}
	return &models.LoginResponse{Token: token, User: *user}, nil
}

// EnsureDefaultAdmin creates a default admin user if no admin exists
func (s *AuthService) EnsureDefaultAdmin(ctx context.Context) error {
	users, err := s.userRepo.List(ctx, 1, 0)
	if err != nil {
		return fmt.Errorf("failed to check for existing users: %w", err)
	}

	if len(users) > 0 {
		return nil
	}

	adminPassword := s.adminPassword
	if adminPassword == "" {
		generated, genErr := generateRandomPassword(20)
		if genErr != nil {
			return fmt.Errorf("failed to generate admin password: %w", genErr)
		}
		adminPassword = generated
		// Never log the password (it would land in journald/centralized logs).
		// Persist it to a root-only file the operator can read once, then delete.
		// If that write fails we abort rather than fall back to logging the
		// secret — the operator must fix the path or pre-set BOR_ADMIN_PASSWORD.
		if writeErr := writeInitialAdminPassword(adminPassword); writeErr != nil {
			return fmt.Errorf("could not persist the generated initial admin password to %s (%w); "+
				"fix the path permissions or set BOR_ADMIN_PASSWORD / security.admin_password and restart",
				initialAdminPasswordPath, writeErr)
		}
		log.Println("======================================================")
		log.Printf("  Initial admin password written to %s (mode 0600).", initialAdminPasswordPath)
		log.Println("  Username: admin")
		log.Println("  Read it, log in, change the password, then delete the file.")
		log.Println("  Or pre-set BOR_ADMIN_PASSWORD / security.admin_password.")
		log.Println("======================================================")
	}

	_, err = s.CreateUser(ctx, &models.CreateUserRequest{
		Username: "admin",
		Password: adminPassword,
		Email:    "admin@bor.local",
		FullName: "Administrator",
		RoleName: models.RoleSuperAdmin,
	})
	if err != nil {
		return fmt.Errorf("failed to create default admin: %w", err)
	}

	return nil
}

// ChangePassword verifies currentPassword then replaces it with newPassword.
// Returns an error for LDAP accounts or if the current password is wrong.
func (s *AuthService) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	if newPassword == "" {
		return fmt.Errorf("new password must not be empty")
	}
	if err := validatePasswordStrength(newPassword); err != nil {
		return err
	}
	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("failed to look up user: %w", err)
	}
	if user == nil {
		return fmt.Errorf("user not found")
	}
	if user.Source != models.SourceLocal {
		return fmt.Errorf("password change is not available for LDAP accounts")
	}
	if err = verifyPassword(user.PasswordHash, currentPassword); err != nil {
		return fmt.Errorf("current password is incorrect")
	}
	newHash, err := hashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}
	if err := s.userRepo.UpdatePassword(ctx, userID, newHash); err != nil {
		return err
	}
	// Revoke all outstanding sessions after a password change.
	return s.userRepo.InvalidateTokens(ctx, userID)
}

// AdminSetPassword sets a new password for a local user without requiring the
// current password. Returns an error for LDAP accounts.
func (s *AuthService) AdminSetPassword(ctx context.Context, userID, newPassword string) error {
	if newPassword == "" {
		return fmt.Errorf("new password must not be empty")
	}
	if err := validatePasswordStrength(newPassword); err != nil {
		return err
	}
	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("failed to look up user: %w", err)
	}
	if user == nil {
		return fmt.Errorf("user not found")
	}
	if user.Source != models.SourceLocal {
		return fmt.Errorf("password change is not available for LDAP accounts")
	}
	newHash, err := hashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}
	if err := s.userRepo.UpdatePassword(ctx, userID, newHash); err != nil {
		return err
	}
	// Revoke all outstanding sessions after an administrative password reset.
	return s.userRepo.InvalidateTokens(ctx, userID)
}

// initialAdminPasswordPath is the root-only file the generated bootstrap admin
// password is written to (instead of being logged).
const initialAdminPasswordPath = "/var/lib/bor/initial_admin_password" //nolint:gosec // G101: this is a file path, not a credential

// writeInitialAdminPassword writes the generated bootstrap password to a
// root-only (0600) file so it never appears in logs.
func writeInitialAdminPassword(password string) error {
	if err := os.MkdirAll(filepath.Dir(initialAdminPasswordPath), 0o700); err != nil {
		return fmt.Errorf("create dir: %w", err)
	}
	if err := os.WriteFile(initialAdminPasswordPath, []byte(password+"\n"), 0o600); err != nil {
		return fmt.Errorf("write file: %w", err)
	}
	return nil
}

// generateRandomPassword creates a cryptographically random password of the
// given length using alphanumeric characters and a small set of symbols.
func generateRandomPassword(length int) (string, error) {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%&*"
	out := make([]byte, length)
	// Rejection sampling to avoid modulo bias: discard bytes in the final
	// partial block of the 0-255 range so every character is equiprobable.
	maxByte := byte(256 - (256 % len(charset)))
	buf := make([]byte, 1)
	for i := 0; i < length; {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		if buf[0] >= maxByte {
			continue
		}
		out[i] = charset[int(buf[0])%len(charset)]
		i++
	}
	return string(out), nil
}
