// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package secrets

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/VuteTech/Bor/server/internal/database"
)

// Errors of the store. None of them carries a value.
var (
	ErrNotFound   = errors.New("the secret does not exist")
	ErrForbidden  = errors.New("the secret is outside your node groups")
	ErrNameTaken  = errors.New("another secret already has this name")
	ErrExternal   = errors.New("the value of this secret is maintained in the external secret store and cannot be set here")
	ErrNotForNode = errors.New("the secret is not available to the node groups of this node")
)

// InUseError is returned when a secret that policies refer to is deleted.
type InUseError struct {
	Policies []string
}

func (e *InUseError) Error() string {
	return "the secret is used by: " + strings.Join(e.Policies, ", ")
}

// ValidationError is a problem with the input that the caller can fix.
type ValidationError struct {
	Msg string
}

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// Access says for which node groups the caller may act. It comes from
// the caller's role bindings.
type Access struct {
	// Global: every secret.
	Global bool
	// Groups: the node groups the caller administers.
	Groups []string
	// User is recorded as the author of a change.
	User string
	// Origin completes the audit record of a change. Nil for work the
	// server does on its own.
	Origin *Origin
}

// Origin is where a request came from.
type Origin struct {
	UserID   string
	SourceIP string
}

// System is the access of the server itself.
func System(user string) Access { return Access{Global: true, User: user} }

func (a Access) has(group string) bool {
	for _, g := range a.Groups {
		if g == group {
			return true
		}
	}
	return false
}

// canView: a caller sees the secrets of at least one of their groups.
func (a Access) canView(s *database.SecretRow) bool {
	if a.Global {
		return true
	}
	if !s.Scoped {
		return false
	}
	for _, g := range s.GroupIDs {
		if a.has(g) {
			return true
		}
	}
	return false
}

// canManage: a caller changes a secret only when all of its groups are
// theirs, since a change reaches the nodes of every group.
func (a Access) canManage(s *database.SecretRow) bool {
	if a.Global {
		return true
	}
	if !s.Scoped || len(s.GroupIDs) == 0 {
		return false
	}
	for _, g := range s.GroupIDs {
		if !a.has(g) {
			return false
		}
	}
	return true
}

// Repo is the persistence of the store (database.SecretRepository).
type Repo interface {
	Get(ctx context.Context, id string) (*database.SecretRow, error)
	List(ctx context.Context) ([]*database.SecretRow, error)
	Create(ctx context.Context, s *database.SecretRow) error
	UpdateMeta(ctx context.Context, s *database.SecretRow) error
	ReplaceValue(ctx context.Context, s *database.SecretRow, fromVersion int) error
	Rewrapped(ctx context.Context, s *database.SecretRow) error
	Delete(ctx context.Context, id string) error
	Touch(ctx context.Context, id string)
	PoliciesWithReferences(ctx context.Context, prefix string) ([]database.SecretUser, error)
	PolicyGroups(ctx context.Context, policyID string) ([]string, error)
}

// Event is what the store reports to the audit log. It never holds a
// value.
type Event struct {
	Action  string // secret.create, secret.replace, secret.update, secret.delete, secret.rewrap
	ID      string
	Name    string
	Actor   string
	ActorID string
	SrcIP   string
	Detail  string
	Success bool
}

// Store is the secrets manager.
type Store struct {
	repo     Repo
	backends map[string]Backend
	def      string
	// audit records a change; changed is called after the value of a
	// secret was replaced, with the node groups whose nodes use it.
	audit   func(ctx context.Context, e *Event)
	changed func(groupIDs []string)
	// users are the uses of secrets outside policy content.
	users []func(ctx context.Context) ([]Use, error)
	// validate runs the checks of a policy type on content.
	validate func(policyType, content string) error
}

// NewStore creates a store that protects new values with the backend
// named def.
func NewStore(repo Repo, def string, backends ...Backend) (*Store, error) {
	s := &Store{repo: repo, backends: map[string]Backend{}, def: def}
	for _, b := range backends {
		s.backends[b.Name()] = b
	}
	if _, ok := s.backends[def]; !ok {
		return nil, fmt.Errorf("secrets: the backend %q is not configured", def)
	}
	return s, nil
}

// OnAudit sets the audit hook.
func (s *Store) OnAudit(f func(ctx context.Context, e *Event)) { s.audit = f }

// OnChanged sets the hook that makes nodes fetch their policies again.
func (s *Store) OnChanged(f func(groupIDs []string)) { s.changed = f }

// OnValidate installs the checks of the policy types. With them the
// store refuses a value that a policy using the secret could not hold
// as text, before a node is affected.
func (s *Store) OnValidate(f func(policyType, content string) error) { s.validate = f }

// passesWithValues reports whether content that passes the checks of
// its type with references in place also passes them with the values
// that lookup returns. It is true when that cannot be told: without
// checks, for content that fails them already, or when a value cannot
// be read. The reason of a failure can quote a value and is dropped.
func (s *Store) passesWithValues(policyType, content string, lookup Lookup) bool {
	if s.validate == nil || s.validate(policyType, content) != nil {
		return true
	}
	resolved, err := ResolveJSON(content, lookup)
	if err != nil {
		return true
	}
	return s.validate(policyType, resolved) == nil
}

// peek reads the value of a secret for a check. It does not count as a
// use of the secret.
func (s *Store) peek(ctx context.Context, id string) (Value, error) {
	rec, err := s.repo.Get(ctx, id)
	if err != nil {
		return Value{}, err
	}
	b, ok := s.backends[rec.Backend]
	if !ok {
		return Value{}, fmt.Errorf("the backend %q of the secret is not configured on this server", rec.Backend)
	}
	return b.Get(ctx, rec)
}

// CheckContentValues verifies that the content of a policy passes the
// checks of its type with the values of its secrets filled in. Nodes
// would not get such a policy; the author learns it here instead.
func (s *Store) CheckContentValues(ctx context.Context, policyType, content string) error {
	if len(FindRefs(content)) == 0 {
		return nil
	}
	if !s.passesWithValues(policyType, content, func(id string) (Value, error) { return s.peek(ctx, id) }) {
		return invalid("with the values of its secrets filled in, the policy does not pass the checks of its type: " +
			"a secret holds a value that the setting referring to it does not accept, such as an address that is not http or https")
	}
	return nil
}

// checkUsers refuses a new value for a secret when a policy that uses
// the secret would no longer pass the checks of its type with it.
func (s *Store) checkUsers(ctx context.Context, rec *database.SecretRow, v Value) error {
	if s.validate == nil {
		return nil
	}
	users, err := s.repo.PoliciesWithReferences(ctx, Ref(rec.ID))
	if err != nil {
		return err
	}
	for _, u := range users {
		ok := s.passesWithValues(u.Type, u.Content, func(id string) (Value, error) {
			if id == rec.ID {
				return v, nil
			}
			return s.peek(ctx, id)
		})
		if !ok {
			return invalid("the policy %q (%s) uses this secret in a setting that does not accept this value; nothing was changed", u.Name, u.Type)
		}
	}
	return nil
}

// DefaultBackend names the backend of new secrets.
func (s *Store) DefaultBackend() string { return s.def }

// Backends lists the configured backends.
func (s *Store) Backends() []string {
	out := make([]string, 0, len(s.backends))
	for n := range s.backends {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Health reports the state of every backend: "" when usable. The
// backends are asked at the same time, so a store that does not answer
// costs one time limit, not one per backend.
func (s *Store) Health(ctx context.Context) map[string]string {
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out = make(map[string]string, len(s.backends))
	)
	for n, b := range s.backends {
		wg.Add(1)
		go func() {
			defer wg.Done()
			state := ""
			if err := b.Health(ctx); err != nil {
				state = err.Error()
			}
			mu.Lock()
			out[n] = state
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func (s *Store) emit(ctx context.Context, acc Access, e *Event) {
	e.Actor = acc.User
	if acc.Origin != nil {
		e.ActorID, e.SrcIP = acc.Origin.UserID, acc.Origin.SourceIP
	}
	if s.audit != nil {
		s.audit(ctx, e)
	}
}

// Kinds a secret can have. The kind is a label for administrators.
var Kinds = []string{"password", "passphrase", "key", "token", "generic"}

const (
	maxNameLen  = 128
	maxDescLen  = 1024
	maxValueLen = 64 * 1024
	maxGroups   = 256
)

func checkName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", invalid("give the secret a name")
	}
	if len(name) > maxNameLen {
		return "", invalid("the name is longer than %d characters", maxNameLen)
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return "", invalid("the name contains a character that cannot be shown")
		}
	}
	return name, nil
}

func checkKind(kind string) (string, error) {
	if kind == "" {
		return "generic", nil
	}
	for _, k := range Kinds {
		if k == kind {
			return kind, nil
		}
	}
	return "", invalid("unknown kind of secret")
}

func checkValue(v Value) error {
	if v.IsEmpty() {
		return invalid("enter the value of the secret")
	}
	if v.Len() > maxValueLen {
		return invalid("the value is larger than %d KiB", maxValueLen/1024)
	}
	for _, c := range v.Reveal() {
		if c == 0 {
			return invalid("the value contains a NUL byte")
		}
	}
	return nil
}

// checkScope validates the node groups of a secret against the access
// of the caller and returns them without duplicates.
func checkScope(acc Access, scoped bool, groups []string) ([]string, error) {
	if !scoped {
		if len(groups) > 0 {
			return nil, invalid("a secret for all node groups cannot name node groups")
		}
		if !acc.Global {
			return nil, invalid("choose the node groups the secret is for; a secret for all node groups needs a global role")
		}
		return nil, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, g := range groups {
		if g == "" || seen[g] {
			continue
		}
		if !acc.Global && !acc.has(g) {
			return nil, ErrForbidden
		}
		seen[g] = true
		out = append(out, g)
	}
	if len(out) == 0 {
		return nil, invalid("choose at least one node group")
	}
	if len(out) > maxGroups {
		return nil, invalid("too many node groups")
	}
	sort.Strings(out)
	return out, nil
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func repoError(err error) error {
	switch {
	case errors.Is(err, database.ErrSecretNotFound):
		return ErrNotFound
	case errors.Is(err, database.ErrSecretNameTaken):
		return ErrNameTaken
	default:
		return err
	}
}

// CreateInput describes a new secret.
type CreateInput struct {
	// ID is the id a policy refers to the secret by already, because the
	// policy comes from another server. Empty for a new one.
	ID          string
	Name        string
	Kind        string
	Description string
	Scoped      bool
	GroupIDs    []string
	// Value is the secret; empty when ExternalRef is set.
	Value Value
	// ExternalRef is the path of a value that is maintained in the
	// external secret store ("folder/name" or "folder/name#field").
	ExternalRef string
}

// Create stores a new secret and returns its record, without the value.
func (s *Store) Create(ctx context.Context, acc Access, in *CreateInput) (*database.SecretRow, error) {
	name, err := checkName(in.Name)
	if err != nil {
		return nil, err
	}
	kind, err := checkKind(in.Kind)
	if err != nil {
		return nil, err
	}
	if len(in.Description) > maxDescLen {
		return nil, invalid("the description is too long")
	}
	groups, err := checkScope(acc, in.Scoped, in.GroupIDs)
	if err != nil {
		return nil, err
	}
	id := in.ID
	if id == "" {
		if id, err = newID(); err != nil {
			return nil, fmt.Errorf("secrets: %w", err)
		}
	}
	rec := &database.SecretRow{
		ID: id, Name: name, Kind: kind, Description: strings.TrimSpace(in.Description),
		Version: 1, Scoped: in.Scoped, GroupIDs: groups, CreatedBy: acc.User, UpdatedBy: acc.User,
	}
	if in.ExternalRef != "" {
		if !in.Value.IsEmpty() {
			return nil, invalid("enter a value or a path in the external secret store, not both")
		}
		if !acc.Global {
			// A path names any entry the server can read in the
			// external store, far beyond one node group.
			return nil, invalid("a secret from the external secret store needs a global role")
		}
		b, ok := s.backends[BackendVaultKV]
		if !ok {
			return nil, invalid("the server has no external secret store configured")
		}
		if _, _, perr := ParseExternalRef(in.ExternalRef); perr != nil {
			return nil, invalid("%s", perr.Error())
		}
		rec.Backend, rec.External, rec.ExternalRef = b.Name(), true, in.ExternalRef
		// Reading it once tells the administrator at once when the path is wrong.
		v, gerr := b.Get(ctx, rec)
		if gerr != nil {
			return nil, invalid("%s", gerr.Error())
		}
		v.Wipe()
	} else {
		if verr := checkValue(in.Value); verr != nil {
			return nil, verr
		}
		if in.ID != "" {
			if uerr := s.checkUsers(ctx, rec, in.Value); uerr != nil {
				return nil, uerr
			}
		}
		b := s.backends[s.def]
		rec.Backend = b.Name()
		if perr := b.Put(ctx, rec, in.Value); perr != nil {
			return nil, perr
		}
	}
	if err = s.repo.Create(ctx, rec); err != nil {
		if rec.Backend == BackendVaultKV && !rec.External {
			_ = s.backends[rec.Backend].Delete(ctx, rec)
		}
		return nil, repoError(err)
	}
	s.emit(ctx, acc, &Event{Action: "secret.create", ID: rec.ID, Name: rec.Name, Success: true, Detail: scopeDetail(rec)})
	if in.ID != "" {
		s.notifyUsers(ctx, rec.ID)
	}
	return rec, nil
}

func scopeDetail(rec *database.SecretRow) string {
	if !rec.Scoped {
		return "backend " + rec.Backend + ", all node groups"
	}
	return fmt.Sprintf("backend %s, %d node group(s)", rec.Backend, len(rec.GroupIDs))
}

// List returns the secrets the caller may see, without values.
func (s *Store) List(ctx context.Context, acc Access) ([]*database.SecretRow, error) {
	all, err := s.repo.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*database.SecretRow, 0, len(all))
	for _, rec := range all {
		if acc.canView(rec) {
			out = append(out, visibleTo(acc, rec))
		}
	}
	return out, nil
}

// visibleTo hides the node groups of a shared secret that are not the
// caller's.
func visibleTo(acc Access, rec *database.SecretRow) *database.SecretRow {
	if acc.Global {
		return rec
	}
	cp := *rec
	cp.GroupIDs = nil
	for _, g := range rec.GroupIDs {
		if acc.has(g) {
			cp.GroupIDs = append(cp.GroupIDs, g)
		}
	}
	cp.ExternalRef = ""
	return &cp
}

// Get returns one secret the caller may see, without its value.
func (s *Store) Get(ctx context.Context, acc Access, id string) (*database.SecretRow, error) {
	rec, err := s.repo.Get(ctx, id)
	if err != nil {
		return nil, repoError(err)
	}
	if !acc.canView(rec) {
		// Not telling a scoped caller that the id exists.
		return nil, ErrNotFound
	}
	return visibleTo(acc, rec), nil
}

// Item is a secret as one caller sees it.
type Item struct {
	*database.SecretRow
	// CanManage: the caller may replace, change and delete it.
	CanManage bool
}

// Items returns the secrets a caller may see. view is the access in
// which the caller may look at secrets, manage the one in which they
// may change them.
func (s *Store) Items(ctx context.Context, view, manage Access) ([]Item, error) {
	all, err := s.repo.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Item, 0, len(all))
	for _, rec := range all {
		if view.canView(rec) {
			// Decided on the whole record, before the node groups of
			// others are hidden.
			out = append(out, Item{CanManage: manage.canManage(rec), SecretRow: visibleTo(view, rec)})
		}
	}
	return out, nil
}

// Item returns one secret a caller may see.
func (s *Store) Item(ctx context.Context, view, manage Access, id string) (Item, error) {
	rec, err := s.repo.Get(ctx, id)
	if err != nil {
		return Item{}, repoError(err)
	}
	if !view.canView(rec) {
		return Item{}, ErrNotFound
	}
	return Item{CanManage: manage.canManage(rec), SecretRow: visibleTo(view, rec)}, nil
}

// CanManage reports whether the caller may change the secret.
func (s *Store) CanManage(acc Access, rec *database.SecretRow) bool { return acc.canManage(rec) }

func (s *Store) manageable(ctx context.Context, acc Access, id string) (*database.SecretRow, error) {
	rec, err := s.repo.Get(ctx, id)
	if err != nil {
		return nil, repoError(err)
	}
	if !acc.canView(rec) {
		return nil, ErrNotFound
	}
	if !acc.canManage(rec) {
		return nil, ErrForbidden
	}
	return rec, nil
}

// UpdateInput changes what describes a secret. Nil fields stay.
type UpdateInput struct {
	Name        *string
	Kind        *string
	Description *string
	Scoped      *bool
	GroupIDs    *[]string
}

// Update changes the name, kind, description and node groups.
func (s *Store) Update(ctx context.Context, acc Access, id string, in UpdateInput) (*database.SecretRow, error) {
	rec, err := s.manageable(ctx, acc, id)
	if err != nil {
		return nil, err
	}
	if in.Name != nil {
		if rec.Name, err = checkName(*in.Name); err != nil {
			return nil, err
		}
	}
	if in.Kind != nil {
		if rec.Kind, err = checkKind(*in.Kind); err != nil {
			return nil, err
		}
	}
	if in.Description != nil {
		if len(*in.Description) > maxDescLen {
			return nil, invalid("the description is too long")
		}
		rec.Description = strings.TrimSpace(*in.Description)
	}
	scopeChanged := false
	if in.Scoped != nil || in.GroupIDs != nil {
		scoped, groups := rec.Scoped, rec.GroupIDs
		if in.Scoped != nil {
			scoped = *in.Scoped
		}
		if in.GroupIDs != nil {
			groups = *in.GroupIDs
		}
		if !scoped {
			groups = nil
		}
		if rec.External && scoped && !acc.Global {
			return nil, ErrForbidden
		}
		if groups, err = checkScope(acc, scoped, groups); err != nil {
			return nil, err
		}
		scopeChanged = scoped != rec.Scoped || strings.Join(groups, ",") != strings.Join(rec.GroupIDs, ",")
		rec.Scoped, rec.GroupIDs = scoped, groups
	}
	rec.UpdatedBy = acc.User
	if err = s.repo.UpdateMeta(ctx, rec); err != nil {
		return nil, repoError(err)
	}
	s.emit(ctx, acc, &Event{Action: "secret.update", ID: rec.ID, Name: rec.Name, Success: true, Detail: scopeDetail(rec)})
	if scopeChanged {
		// Nodes that lost or gained the secret fetch their policies again.
		s.notifyUsers(ctx, rec.ID)
	}
	return rec, nil
}

// Replace stores a new value as the next version of the secret.
func (s *Store) Replace(ctx context.Context, acc Access, id string, v Value) (*database.SecretRow, error) {
	rec, err := s.manageable(ctx, acc, id)
	if err != nil {
		return nil, err
	}
	if rec.External {
		return nil, ErrExternal
	}
	if verr := checkValue(v); verr != nil {
		return nil, verr
	}
	if verr := s.checkUsers(ctx, rec, v); verr != nil {
		return nil, verr
	}
	old := *rec
	from := rec.Version
	rec.Version++
	rec.UpdatedBy = acc.User
	b := s.backends[s.def]
	rec.Backend = b.Name()
	if perr := b.Put(ctx, rec, v); perr != nil {
		return nil, perr
	}
	if err = s.repo.ReplaceValue(ctx, rec, from); err != nil {
		return nil, repoError(err)
	}
	if old.Backend == BackendVaultKV && rec.Backend != BackendVaultKV {
		if ob, ok := s.backends[old.Backend]; ok {
			_ = ob.Delete(ctx, &old)
		}
	}
	s.emit(ctx, acc, &Event{Action: "secret.replace", ID: rec.ID, Name: rec.Name, Success: true, Detail: fmt.Sprintf("version %d", rec.Version)})
	s.notifyUsers(ctx, rec.ID)
	return rec, nil
}

// Use is a use of a secret outside the content of a policy, such as a
// setting of a server module.
type Use struct {
	SecretID string
	// Name says what uses the secret; Type says which part of the
	// server it belongs to.
	Name string
	Type string
}

// AddUsers registers a source of uses outside policy content. Its uses
// are listed with the policies and keep a secret from being deleted.
func (s *Store) AddUsers(f func(ctx context.Context) ([]Use, error)) {
	s.users = append(s.users, f)
}

// otherUses calls the registered sources and passes on the uses that
// keep returns true for.
func (s *Store) otherUses(ctx context.Context, add func(u Use)) error {
	for _, f := range s.users {
		uses, err := f(ctx)
		if err != nil {
			return fmt.Errorf("the uses of secrets could not be listed: %w", err)
		}
		for _, u := range uses {
			add(u)
		}
	}
	return nil
}

// PolicyRef names a policy that uses a secret. The ID is empty for a
// use outside policies.
type PolicyRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// UsedBy returns, for every secret that policies refer to, those
// policies.
func (s *Store) UsedBy(ctx context.Context) (map[string][]PolicyRef, error) {
	users, err := s.repo.PoliciesWithReferences(ctx, RefPrefix)
	if err != nil {
		return nil, err
	}
	out := map[string][]PolicyRef{}
	for _, u := range users {
		for _, id := range FindRefs(u.Content) {
			out[id] = append(out[id], PolicyRef{ID: u.PolicyID, Name: u.Name, Type: u.Type})
		}
	}
	err = s.otherUses(ctx, func(u Use) {
		out[u.SecretID] = append(out[u.SecretID], PolicyRef{Name: u.Name, Type: u.Type})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) usersOf(ctx context.Context, id string) ([]PolicyRef, error) {
	users, err := s.repo.PoliciesWithReferences(ctx, Ref(id))
	if err != nil {
		return nil, err
	}
	out := make([]PolicyRef, 0, len(users))
	for _, u := range users {
		out = append(out, PolicyRef{ID: u.PolicyID, Name: u.Name, Type: u.Type})
	}
	err = s.otherUses(ctx, func(u Use) {
		if u.SecretID == id {
			out = append(out, PolicyRef{Name: u.Name, Type: u.Type})
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// notifyUsers makes the nodes of the policies that use the secret
// fetch their policies again.
func (s *Store) notifyUsers(ctx context.Context, id string) {
	if s.changed == nil {
		return
	}
	users, err := s.usersOf(ctx, id)
	if err != nil {
		log.Printf("WARNING: secrets: the policies that use secret %s could not be listed: %v", id, err)
		return
	}
	seen := map[string]bool{}
	var groups []string
	for _, u := range users {
		if u.ID == "" {
			continue // not a policy: read where it is used
		}
		gs, gerr := s.repo.PolicyGroups(ctx, u.ID)
		if gerr != nil {
			log.Printf("WARNING: secrets: the node groups of policy %s could not be listed: %v", u.ID, gerr)
			continue
		}
		for _, g := range gs {
			if !seen[g] {
				seen[g] = true
				groups = append(groups, g)
			}
		}
	}
	if len(groups) > 0 {
		s.changed(groups)
	}
}

// Delete removes a secret that no policy refers to.
func (s *Store) Delete(ctx context.Context, acc Access, id string) error {
	rec, err := s.manageable(ctx, acc, id)
	if err != nil {
		return err
	}
	users, err := s.usersOf(ctx, id)
	if err != nil {
		return err
	}
	if len(users) > 0 {
		names := make([]string, 0, len(users))
		for _, u := range users {
			names = append(names, u.Name)
		}
		return &InUseError{Policies: names}
	}
	if b, ok := s.backends[rec.Backend]; ok {
		if derr := b.Delete(ctx, rec); derr != nil {
			return derr
		}
	}
	if err = s.repo.Delete(ctx, id); err != nil {
		return repoError(err)
	}
	s.emit(ctx, acc, &Event{Action: "secret.delete", ID: rec.ID, Name: rec.Name, Success: true})
	return nil
}

// CheckRefs verifies that every secret the text refers to exists and
// that the caller may use it.
func (s *Store) CheckRefs(ctx context.Context, acc Access, text string) error {
	for _, id := range FindRefs(text) {
		rec, err := s.repo.Get(ctx, id)
		if errors.Is(err, database.ErrSecretNotFound) || (err == nil && !acc.canView(rec)) {
			return invalid("the policy refers to a secret that does not exist or is outside your node groups")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) value(ctx context.Context, rec *database.SecretRow) (Value, error) {
	b, ok := s.backends[rec.Backend]
	if !ok {
		return Value{}, fmt.Errorf("the backend %q of the secret is not configured on this server", rec.Backend)
	}
	v, err := b.Get(ctx, rec)
	if err != nil {
		return Value{}, err
	}
	s.repo.Touch(ctx, rec.ID)
	return v, nil
}

// ResolveForNode returns the value of a secret for a node that is a
// member of the given node groups. A secret of other node groups is
// refused: that is what keeps a scoped secret inside its groups.
func (s *Store) ResolveForNode(ctx context.Context, id string, nodeGroupIDs []string) (Value, error) {
	rec, err := s.repo.Get(ctx, id)
	if err != nil {
		return Value{}, repoError(err)
	}
	if rec.Scoped {
		ok := false
		for _, g := range rec.GroupIDs {
			for _, n := range nodeGroupIDs {
				ok = ok || g == n
			}
		}
		if !ok {
			return Value{}, ErrNotForNode
		}
	}
	return s.value(ctx, rec)
}

// ResolveInternal returns the value of a secret for the server's own
// use, such as a connection it makes itself. Only secrets for all node
// groups qualify.
func (s *Store) ResolveInternal(ctx context.Context, id string) (Value, error) {
	rec, err := s.repo.Get(ctx, id)
	if err != nil {
		return Value{}, repoError(err)
	}
	if rec.Scoped {
		return Value{}, errors.New("a secret of node groups cannot be used by the server itself")
	}
	return s.value(ctx, rec)
}

// Rewrap protects every stored value again under the newest key and
// returns how many records changed.
func (s *Store) Rewrap(ctx context.Context, acc Access) (changed, failed int, err error) {
	if !acc.Global {
		return 0, 0, ErrForbidden
	}
	all, err := s.repo.List(ctx)
	if err != nil {
		return 0, 0, err
	}
	for _, rec := range all {
		b, ok := s.backends[rec.Backend]
		if !ok {
			failed++
			continue
		}
		did, rerr := b.Rewrap(ctx, rec)
		if rerr != nil {
			log.Printf("WARNING: secrets: secret %s could not be rewrapped: %v", rec.ID, rerr)
			failed++
			continue
		}
		if !did {
			continue
		}
		if rerr = s.repo.Rewrapped(ctx, rec); rerr != nil {
			log.Printf("WARNING: secrets: secret %s could not be stored after rewrapping: %v", rec.ID, rerr)
			failed++
			continue
		}
		changed++
	}
	s.emit(ctx, acc, &Event{Action: "secret.rewrap", Success: failed == 0, Detail: fmt.Sprintf("%d rewrapped, %d failed", changed, failed)})
	return changed, failed, nil
}
