// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/VuteTech/Bor/server/internal/models"
)

// RemoteShellRepository stores remote shell sessions.
type RemoteShellRepository struct {
	db *DB
	// serverID tells this server from others on the database, "" when it
	// runs alone.
	serverID string
}

// NewRemoteShellRepository creates a RemoteShellRepository.
func NewRemoteShellRepository(db *DB) *RemoteShellRepository {
	return &RemoteShellRepository{db: db}
}

// SetServerID makes the repository record which of several servers relays
// a session. Call it before sessions are created.
func (r *RemoteShellRepository) SetServerID(id string) { r.serverID = id }

// ServerOf returns which server relays a session, "" for one that is
// unknown or has ended.
func (r *RemoteShellRepository) ServerOf(ctx context.Context, sessionID string) (string, error) {
	var id string
	err := r.db.QueryRowContext(ctx, `SELECT server_id FROM remote_shell_sessions WHERE id = $1 AND state <> $2`,
		sessionID, models.RemoteShellStateEnded).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("remote shell: server of session: %w", err)
	}
	return id, nil
}

const remoteShellColumns = `id, request_id, COALESCE(node_id::text, ''), node_name, COALESCE(user_id::text, ''), username,
	reason, consent, applied_consent, state, end_reason, end_message, shell, bytes_in, bytes_out,
	created_at, started_at, ended_at, recorded, kind, control,
	EXISTS (SELECT 1 FROM remote_shell_recordings rec WHERE rec.session_id = remote_shell_sessions.id)`

func scanRemoteShellSession(row interface{ Scan(dest ...any) error }) (*models.RemoteShellSession, error) {
	s := &models.RemoteShellSession{}
	var started, ended sql.NullTime
	if err := row.Scan(&s.ID, &s.RequestID, &s.NodeID, &s.NodeName, &s.UserID, &s.Username, &s.Reason, &s.Consent,
		&s.AppliedConsent, &s.State, &s.EndReason, &s.EndMessage, &s.Shell, &s.BytesIn, &s.BytesOut,
		&s.CreatedAt, &started, &ended, &s.Recorded, &s.Kind, &s.Control, &s.HasRecording); err != nil {
		return nil, err
	}
	if started.Valid {
		s.StartedAt = &started.Time
	}
	if ended.Valid {
		s.EndedAt = &ended.Time
	}
	return s, nil
}

// Create records a requested session in the starting state.
func (r *RemoteShellRepository) Create(ctx context.Context, s *models.RemoteShellSession) error {
	var userID any
	if s.UserID != "" {
		userID = s.UserID
	}
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO remote_shell_sessions (id, node_id, node_name, user_id, username, reason, consent, state, request_id, recorded, kind, server_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING created_at`,
		s.ID, s.NodeID, s.NodeName, userID, s.Username, s.Reason, s.Consent, models.RemoteShellStateStarting, s.RequestID, s.Recorded,
		remoteAccessKind(s.Kind), r.serverID,
	).Scan(&s.CreatedAt)
	if err != nil {
		return fmt.Errorf("remote shell: create session: %w", err)
	}
	s.State = models.RemoteShellStateStarting
	return nil
}

// Get returns a session, or nil when there is none with that id.
func (r *RemoteShellRepository) Get(ctx context.Context, id string) (*models.RemoteShellSession, error) {
	s, err := scanRemoteShellSession(r.db.QueryRowContext(ctx,
		`SELECT `+remoteShellColumns+` FROM remote_shell_sessions WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("remote shell: get session: %w", err)
	}
	return s, nil
}

// MarkActive records that the node started the shell.
func (r *RemoteShellRepository) MarkActive(ctx context.Context, id, appliedConsent, shell string) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE remote_shell_sessions SET state = $2, applied_consent = $3, shell = $4, started_at = $5
		WHERE id = $1 AND state = $6`,
		id, models.RemoteShellStateActive, appliedConsent, shell, time.Now(), models.RemoteShellStateStarting); err != nil {
		return fmt.Errorf("remote shell: mark session active: %w", err)
	}
	return nil
}

// MarkControl records that the user of the node gave the operator of a
// desktop session the pointer and the keyboard.
func (r *RemoteShellRepository) MarkControl(ctx context.Context, id string) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE remote_shell_sessions SET control = TRUE WHERE id = $1`, id); err != nil {
		return fmt.Errorf("remote shell: mark session controlled: %w", err)
	}
	return nil
}

// End closes a session that is not ended yet.
func (r *RemoteShellRepository) End(ctx context.Context, id, reason, message string, bytesIn, bytesOut int64) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE remote_shell_sessions SET state = $2, end_reason = $3, end_message = $4,
		  bytes_in = $5, bytes_out = $6, ended_at = $7
		WHERE id = $1 AND state <> $2`,
		id, models.RemoteShellStateEnded, reason, message, bytesIn, bytesOut, time.Now()); err != nil {
		return fmt.Errorf("remote shell: end session: %w", err)
	}
	return nil
}

// EndOpen closes the sessions that are not ended, and returns them as
// they were: a session does not survive the process that relays it.
// Without running it closes all of them, for a starting server that is
// alone. Otherwise it spares those of the servers with these ids, and
// those younger than a minute, whose server may have started after the
// list was made. No session is returned to two servers.
func (r *RemoteShellRepository) EndOpen(ctx context.Context, reason string, running []string) ([]*models.RemoteShellSession, error) {
	where, args := `WHERE state <> $1`, []any{models.RemoteShellStateEnded}
	if len(running) > 0 {
		where += ` AND server_id <> ALL($2) AND created_at < NOW() - INTERVAL '1 minute'`
		args = append(args, pq.Array(running))
	}
	open, err := r.list(ctx, where+` ORDER BY created_at`, args...)
	if err != nil {
		return nil, err
	}
	var ended []*models.RemoteShellSession
	for _, s := range open {
		res, err := r.db.ExecContext(ctx, `
			UPDATE remote_shell_sessions SET state = $2, end_reason = $3, ended_at = $4 WHERE id = $1 AND state <> $2`,
			s.ID, models.RemoteShellStateEnded, reason, time.Now())
		if err != nil {
			return ended, fmt.Errorf("remote shell: end open sessions: %w", err)
		}
		if n, err := res.RowsAffected(); err == nil && n > 0 {
			ended = append(ended, s)
		}
	}
	return ended, nil
}

// remoteAccessKind is the stored kind: a session or request without one
// is a shell.
func remoteAccessKind(kind string) string {
	if kind == "" {
		return models.RemoteAccessShell
	}
	return kind
}

// OpenForNode returns the session of the given kind on a node that is
// not ended, or nil.
func (r *RemoteShellRepository) OpenForNode(ctx context.Context, nodeID, kind string) (*models.RemoteShellSession, error) {
	list, err := r.list(ctx, `WHERE node_id = $1 AND state <> $2 AND kind = $3 ORDER BY created_at DESC LIMIT 1`,
		nodeID, models.RemoteShellStateEnded, remoteAccessKind(kind))
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return list[0], nil
}

// CountOpen returns how many sessions are not ended.
func (r *RemoteShellRepository) CountOpen(ctx context.Context) (int, error) {
	var n int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM remote_shell_sessions WHERE state <> $1`,
		models.RemoteShellStateEnded).Scan(&n); err != nil {
		return 0, fmt.Errorf("remote shell: count open sessions: %w", err)
	}
	return n, nil
}

// ListForNode returns the latest sessions of the given kind on a node,
// newest first. A non-empty userID keeps only that operator's sessions.
func (r *RemoteShellRepository) ListForNode(ctx context.Context, nodeID, userID, kind string, limit int) ([]*models.RemoteShellSession, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	kind = remoteAccessKind(kind)
	if userID != "" {
		return r.list(ctx, `WHERE node_id = $1 AND kind = $2 AND user_id = $3 ORDER BY created_at DESC LIMIT $4`, nodeID, kind, userID, limit)
	}
	return r.list(ctx, `WHERE node_id = $1 AND kind = $2 ORDER BY created_at DESC LIMIT $3`, nodeID, kind, limit)
}

func (r *RemoteShellRepository) list(ctx context.Context, where string, args ...any) ([]*models.RemoteShellSession, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+remoteShellColumns+` FROM remote_shell_sessions `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("remote shell: list sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*models.RemoteShellSession
	for rows.Next() {
		s, err := scanRemoteShellSession(rows)
		if err != nil {
			return nil, fmt.Errorf("remote shell: scan session: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ── Access requests ─────────────────────────────────────────────────────

const remoteShellRequestColumns = `id, COALESCE(node_id::text, ''), node_name, COALESCE(user_id::text, ''), username,
	reason, consent, state, approver, waiting, waiting_user, created_at, expires_at, decided_at, grant_until,
	admin_state, admin_approver, admin_note, admin_decided_at, kind, control`

func scanRemoteShellRequest(row interface{ Scan(dest ...any) error }) (*models.RemoteShellRequest, error) {
	r := &models.RemoteShellRequest{}
	var decided, grant, adminDecided sql.NullTime
	if err := row.Scan(&r.ID, &r.NodeID, &r.NodeName, &r.UserID, &r.Username, &r.Reason, &r.Consent, &r.State,
		&r.Approver, &r.Waiting, &r.WaitingUser, &r.CreatedAt, &r.ExpiresAt, &decided, &grant,
		&r.AdminState, &r.AdminApprover, &r.AdminNote, &adminDecided, &r.Kind, &r.Control); err != nil {
		return nil, err
	}
	if adminDecided.Valid {
		r.AdminDecidedAt = &adminDecided.Time
	}
	if decided.Valid {
		r.DecidedAt = &decided.Time
	}
	if grant.Valid {
		r.GrantUntil = &grant.Time
	}
	return r, nil
}

// CreateRequest records a pending access request.
func (r *RemoteShellRepository) CreateRequest(ctx context.Context, req *models.RemoteShellRequest) error {
	var userID any
	if req.UserID != "" {
		userID = req.UserID
	}
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO remote_shell_requests (id, node_id, node_name, user_id, username, reason, consent, state, expires_at, admin_state, kind, control)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING created_at`,
		req.ID, req.NodeID, req.NodeName, userID, req.Username, req.Reason, req.Consent,
		models.RemoteShellRequestPending, req.ExpiresAt, req.AdminState, remoteAccessKind(req.Kind), req.Control,
	).Scan(&req.CreatedAt)
	if err != nil {
		return fmt.Errorf("remote shell: create request: %w", err)
	}
	req.State = models.RemoteShellRequestPending
	return nil
}

// GetRequest returns a request, or nil when there is none with that id.
func (r *RemoteShellRepository) GetRequest(ctx context.Context, id string) (*models.RemoteShellRequest, error) {
	req, err := scanRemoteShellRequest(r.db.QueryRowContext(ctx,
		`SELECT `+remoteShellRequestColumns+` FROM remote_shell_requests WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("remote shell: get request: %w", err)
	}
	return req, nil
}

// DecideRequest moves a request from one of the states in from to state
// and reports whether it did. approver is kept when empty; grantUntil is
// set when not nil.
func (r *RemoteShellRepository) DecideRequest(ctx context.Context, id string, from []string, state, approver string, grantUntil *time.Time) (bool, error) {
	args := []any{id, state, approver, time.Now(), grantUntil}
	marks := make([]string, 0, len(from))
	for _, f := range from {
		args = append(args, f)
		marks = append(marks, fmt.Sprintf("$%d", len(args)))
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE remote_shell_requests SET state = $2, decided_at = $4, waiting = '', waiting_user = '',
		  approver = CASE WHEN $3 = '' THEN approver ELSE $3 END,
		  grant_until = COALESCE($5, grant_until)
		WHERE id = $1 AND state IN (`+joinMarks(marks)+`)`, args...) //nolint:gosec // placeholders only
	if err != nil {
		return false, fmt.Errorf("remote shell: decide request: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("remote shell: decide request: %w", err)
	}
	return n > 0, nil
}

func joinMarks(marks []string) string {
	out := ""
	for i, m := range marks {
		if i > 0 {
			out += ", "
		}
		out += m
	}
	return out
}

// ReopenRequest puts an approved request back to pending: the node no
// longer remembers the approval and asks its user again.
func (r *RemoteShellRepository) ReopenRequest(ctx context.Context, id string) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE remote_shell_requests SET state = $2, approver = '', decided_at = NULL, grant_until = NULL
		WHERE id = $1 AND state = $3 AND expires_at > $4`,
		id, models.RemoteShellRequestPending, models.RemoteShellRequestApproved, time.Now()); err != nil {
		return fmt.Errorf("remote shell: reopen request: %w", err)
	}
	return nil
}

// SetRequestWaiting records why a pending request has no answer yet.
func (r *RemoteShellRepository) SetRequestWaiting(ctx context.Context, id, waiting, user string) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE remote_shell_requests SET waiting = $2, waiting_user = $3 WHERE id = $1 AND state = $4`,
		id, waiting, user, models.RemoteShellRequestPending); err != nil {
		return fmt.Errorf("remote shell: set request waiting: %w", err)
	}
	return nil
}

// OpenRequestsForNode returns the pending and approved requests of a
// node, oldest first.
func (r *RemoteShellRepository) OpenRequestsForNode(ctx context.Context, nodeID string) ([]*models.RemoteShellRequest, error) {
	return r.listRequests(ctx, `WHERE node_id = $1 AND state IN ($2, $3) ORDER BY created_at`,
		nodeID, models.RemoteShellRequestPending, models.RemoteShellRequestApproved)
}

// LatestRequest returns the newest request of the given kind an operator
// filed for a node, or nil.
func (r *RemoteShellRepository) LatestRequest(ctx context.Context, nodeID, userID, kind string) (*models.RemoteShellRequest, error) {
	list, err := r.listRequests(ctx, `WHERE node_id = $1 AND user_id = $2 AND kind = $3 ORDER BY created_at DESC LIMIT 1`,
		nodeID, userID, remoteAccessKind(kind))
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return list[0], nil
}

// RequestsOfUser returns an operator's requests that are open or were
// created after since, newest first.
func (r *RemoteShellRepository) RequestsOfUser(ctx context.Context, userID string, since time.Time) ([]*models.RemoteShellRequest, error) {
	return r.listRequests(ctx, `WHERE user_id = $1 AND (state IN ($2, $3) OR created_at > $4)
		ORDER BY created_at DESC LIMIT 50`,
		userID, models.RemoteShellRequestPending, models.RemoteShellRequestApproved, since)
}

// LapsedRequests returns the open requests whose time is up at now:
// pending ones past their lifetime and approved ones past their grant.
func (r *RemoteShellRepository) LapsedRequests(ctx context.Context, now time.Time) ([]*models.RemoteShellRequest, error) {
	return r.listRequests(ctx, `WHERE (state = $1 AND expires_at <= $3) OR (state = $2 AND grant_until <= $3)
		ORDER BY created_at LIMIT 200`,
		models.RemoteShellRequestPending, models.RemoteShellRequestApproved, now)
}

func (r *RemoteShellRepository) listRequests(ctx context.Context, where string, args ...any) ([]*models.RemoteShellRequest, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+remoteShellRequestColumns+` FROM remote_shell_requests `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("remote shell: list requests: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*models.RemoteShellRequest
	for rows.Next() {
		req, err := scanRemoteShellRequest(rows)
		if err != nil {
			return nil, fmt.Errorf("remote shell: scan request: %w", err)
		}
		out = append(out, req)
	}
	return out, rows.Err()
}

// ── Node group modes ────────────────────────────────────────────────────

// GroupConsent returns the node groups that have a mode of their own.
func (r *RemoteShellRepository) GroupConsent(ctx context.Context) ([]models.RemoteShellGroupConsent, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT c.node_group_id::text, g.name, c.consent
		FROM remote_shell_group_consent c JOIN node_groups g ON g.id = c.node_group_id
		ORDER BY g.name`)
	if err != nil {
		return nil, fmt.Errorf("remote shell: list group modes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []models.RemoteShellGroupConsent{}
	for rows.Next() {
		var c models.RemoteShellGroupConsent
		if err := rows.Scan(&c.NodeGroupID, &c.NodeGroupName, &c.Consent); err != nil {
			return nil, fmt.Errorf("remote shell: scan group mode: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetGroupConsent replaces the modes of all node groups.
func (r *RemoteShellRepository) SetGroupConsent(ctx context.Context, list []models.RemoteShellGroupConsent) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("remote shell: set group modes: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM remote_shell_group_consent`); err != nil {
		return fmt.Errorf("remote shell: set group modes: %w", err)
	}
	for _, c := range list {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO remote_shell_group_consent (node_group_id, consent) VALUES ($1, $2)`,
			c.NodeGroupID, c.Consent); err != nil {
			return fmt.Errorf("remote shell: set group modes: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("remote shell: set group modes: %w", err)
	}
	return nil
}

// ── Second-administrator approval ───────────────────────────────────────

// DecideAdmin records the decision of a second administrator on a
// request that waits for one, and reports whether it did.
func (r *RemoteShellRepository) DecideAdmin(ctx context.Context, id, adminState, approver, note string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE remote_shell_requests
		SET admin_state = $2, admin_approver = $3, admin_note = $4, admin_decided_at = $5
		WHERE id = $1 AND state = $6 AND admin_state = $7`,
		id, adminState, approver, note, time.Now(), models.RemoteShellRequestPending, models.RemoteShellAdminPending)
	if err != nil {
		return false, fmt.Errorf("remote shell: decide request: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("remote shell: decide request: %w", err)
	}
	return n > 0, nil
}

// ── Fleet view ──────────────────────────────────────────────────────────

// RecentSessions returns the open sessions and those created after
// since, of every node, newest first.
func (r *RemoteShellRepository) RecentSessions(ctx context.Context, since time.Time, limit int) ([]*models.RemoteShellSession, error) {
	return r.list(ctx, `WHERE state <> $1 OR created_at > $2 ORDER BY created_at DESC LIMIT $3`,
		models.RemoteShellStateEnded, since, limit)
}

// RecentRequests returns the open requests and those created after
// since, of every operator, newest first.
func (r *RemoteShellRepository) RecentRequests(ctx context.Context, since time.Time, limit int) ([]*models.RemoteShellRequest, error) {
	return r.listRequests(ctx, `WHERE state IN ($1, $2) OR created_at > $3 ORDER BY created_at DESC LIMIT $4`,
		models.RemoteShellRequestPending, models.RemoteShellRequestApproved, since, limit)
}

// ── Recordings ──────────────────────────────────────────────────────────

// RemoteShellRecording is the encrypted terminal output of a session.
type RemoteShellRecording struct {
	WrappedDEK []byte
	Ciphertext []byte
	KEKID      string
	Bytes      int64
	Truncated  bool
}

// SaveRecording stores the recording of a session.
func (r *RemoteShellRepository) SaveRecording(ctx context.Context, sessionID string, rec *RemoteShellRecording) error {
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO remote_shell_recordings (session_id, wrapped_dek, ciphertext, kek_id, bytes, truncated)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (session_id) DO NOTHING`,
		sessionID, rec.WrappedDEK, rec.Ciphertext, rec.KEKID, rec.Bytes, rec.Truncated); err != nil {
		return fmt.Errorf("remote shell: save recording: %w", err)
	}
	return nil
}

// GetRecording returns the recording of a session, or nil when there is
// none.
func (r *RemoteShellRepository) GetRecording(ctx context.Context, sessionID string) (*RemoteShellRecording, error) {
	rec := &RemoteShellRecording{}
	err := r.db.QueryRowContext(ctx, `
		SELECT wrapped_dek, ciphertext, kek_id, bytes, truncated FROM remote_shell_recordings WHERE session_id = $1`,
		sessionID).Scan(&rec.WrappedDEK, &rec.Ciphertext, &rec.KEKID, &rec.Bytes, &rec.Truncated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("remote shell: get recording: %w", err)
	}
	return rec, nil
}

// PurgeRecordings deletes the recordings made before the given time and
// returns how many.
func (r *RemoteShellRepository) PurgeRecordings(ctx context.Context, before time.Time) (int64, error) {
	res, err := r.db.ExecContext(ctx, `DELETE FROM remote_shell_recordings WHERE created_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("remote shell: purge recordings: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("remote shell: purge recordings: %w", err)
	}
	return n, nil
}
