// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remoteshell

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log"
	"strings"
	"sync"
	"time"
	"unicode"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// ErrCannotAsk means a desktop session has no way to put the question to
// its user: no notification service with buttons, or no authentication
// dialog for the password mode.
var ErrCannotAsk = errors.New("the desktop cannot show an approval request")

// Keys of the buttons on the notices, and the pseudo key a prompt
// delivers when its user dismissed the notice without choosing.
const (
	actionAllow    = "allow"
	actionReview   = "review"
	actionDeny     = "deny"
	actionWithdraw = "withdraw"
	actionEnd      = "end"
	// ActionClosed is delivered by a Prompter when the notice was closed
	// by the user or the desktop.
	ActionClosed = "closed"
)

const (
	defaultGrantWindow = 4 * time.Hour
	defaultConsentPoll = 10 * time.Second
	defaultReshow      = 30 * time.Minute
	defaultAuthTimeout = 2 * time.Minute
	endedNoticeMS      = 10000
	textLimit          = 200
)

// DesktopSession is a graphical login on the node.
type DesktopSession struct {
	ID   string
	UID  uint32
	GID  uint32
	User string
	// Leader is the process id of the session's leader.
	Leader uint32
	// Active and unlocked: its user can see and answer a notice now.
	Active bool
	Locked bool
	// Wayland tells that the session runs on Wayland; only such a
	// session can show its screen.
	Wayland bool
}

// Notice is what a Prompter shows.
type Notice struct {
	Summary string
	// Body is shown as text; markup characters are escaped already.
	Body string
	// Actions are the buttons as key, label pairs.
	Actions  []string
	Critical bool
	// TimeoutMS is the expiry in milliseconds; 0 keeps the notice until
	// it is answered or replaced.
	TimeoutMS int32
}

// Prompter shows one notice at a time in a desktop session and delivers
// the buttons its user presses.
type Prompter interface {
	// Show puts n on screen, in place of what was shown before.
	Show(n *Notice) error
	// Actions delivers the key of every button pressed, and ActionClosed
	// when the notice was dismissed. It is closed when the connection to
	// the desktop is lost.
	Actions() <-chan string
	// Hide takes the notice off the screen until the next Show, without
	// reporting it as dismissed.
	Hide()
	// Close removes the notice and releases the connection.
	Close()
	// Release releases the connection and leaves the notice on screen.
	Release()
}

// Desktop reaches the graphical sessions of the node.
type Desktop interface {
	// Sessions lists the graphical user sessions.
	Sessions() []DesktopSession
	// Open connects to the notification service of a session. It returns
	// ErrCannotAsk when the service has no buttons.
	Open(s *DesktopSession) (Prompter, error)
	// Authenticate asks the user of s to authenticate in the desktop's
	// own dialog, showing message, and reports whether they did. It
	// returns ErrCannotAsk when the session has no such dialog.
	Authenticate(ctx context.Context, s *DesktopSession, message string) (bool, error)
	// Alert shows a plain notice without buttons in a session whose
	// desktop cannot do more. replaceID is a notice to update, or 0.
	Alert(s *DesktopSession, n *Notice, replaceID uint32) (uint32, error)
}

// Reporter tells the server about a request. open false means the
// server no longer knows the request as open.
type Reporter func(ctx context.Context, requestID string, decision pb.RemoteShellDecision, user string) (open bool, err error)

// ConsentOptions configure a Consent.
type ConsentOptions struct {
	Desktop Desktop
	Report  Reporter
	// MinConsent is the node's own floor, as in Options.
	MinConsent pb.RemoteShellConsent
	// The remaining fields have defaults and exist for tests.
	Now         func() time.Time
	Poll        time.Duration
	Reshow      time.Duration
	AuthTimeout time.Duration
}

// Consent asks the users of the node to allow access requests, remembers
// what they allowed and keeps a notice on their screens while an
// approval is usable or a session runs. Nothing is written to disk: the
// server sends the open requests again when the agent connects, and an
// approval forgotten in a restart is asked for again.
type Consent struct {
	opts ConsentOptions

	mu       sync.Mutex
	requests map[string]*accessRequest
	outbox   []report
	kick     chan struct{}
	ctx      context.Context
}

type report struct {
	requestID string
	decision  pb.RemoteShellDecision
	user      string
}

type shownPrompt struct {
	session DesktopSession
	prompt  Prompter
}

// accessRequest is an access request of the server, or the stand-in for
// a session that runs without one (notify mode).
type accessRequest struct {
	id       string
	who      string
	reason   string
	password bool
	expires  time.Time
	window   time.Duration
	approved bool
	until    time.Time
	// recorded: the server keeps the terminal output of the sessions.
	recorded bool
	// screen: the operator asks to see the screen, not for a terminal.
	screen bool
	// control: the operator also asks to drive the pointer and the
	// keyboard. controlling: the session that runs was given them.
	control     bool
	controlling bool
	// approvedIn is the desktop session whose user allowed the request.
	approvedIn DesktopSession
	// sessionOnly marks the stand-in of a notify-mode session.
	sessionOnly bool
	// endSession ends the terminal session that runs under the request;
	// nil when none runs.
	endSession func(reason string)

	prompts        map[string]*shownPrompt
	dismissed      map[string]time.Time
	cannot         map[string]bool
	alerts         map[string]uint32
	authenticating bool
	reported       pb.RemoteShellDecision
	reportedUser   string
}

// NewConsent creates a Consent. Run must be called for it to do anything.
func NewConsent(opts ConsentOptions) *Consent { //nolint:gocritic // options are passed once
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Poll <= 0 {
		opts.Poll = defaultConsentPoll
	}
	if opts.Reshow <= 0 {
		opts.Reshow = defaultReshow
	}
	if opts.AuthTimeout <= 0 {
		opts.AuthTimeout = defaultAuthTimeout
	}
	return &Consent{
		opts:     opts,
		requests: map[string]*accessRequest{},
		kick:     make(chan struct{}, 1),
		ctx:      context.Background(),
	}
}

// Kick makes the next pass run now: a session was unlocked, a user
// logged in.
func (c *Consent) Kick() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// Run shows and re-shows the notices until ctx is done.
func (c *Consent) Run(ctx context.Context) {
	c.mu.Lock()
	c.ctx = ctx
	c.mu.Unlock()
	ticker := time.NewTicker(c.opts.Poll)
	defer ticker.Stop()
	for {
		c.Sync()
		select {
		case <-ctx.Done():
			c.closeAll()
			return
		case <-ticker.C:
		case <-c.kick:
		}
	}
}

// Handle takes an access request of the server, or its withdrawal.
func (c *Consent) Handle(access *pb.RemoteShellAccess) {
	id := access.GetRequestId()
	if !sessionIDPattern.MatchString(id) {
		log.Printf("remote shell: ignoring an access request with a malformed id")
		return
	}
	c.mu.Lock()
	if access.GetCancelled() {
		req := c.requests[id]
		delete(c.requests, id)
		c.mu.Unlock()
		if req != nil {
			log.Printf("remote shell: request %s of %q is gone", id, req.who)
			if req.endSession != nil {
				req.endSession("revoked")
			}
			c.closePrompts(req)
		}
		return
	}
	if _, known := c.requests[id]; known {
		c.mu.Unlock()
		return
	}
	consent := EffectiveConsent(access.GetConsent(), c.opts.MinConsent)
	window := time.Duration(access.GetGrantWindowSeconds()) * time.Second
	if window <= 0 {
		window = defaultGrantWindow
	}
	req := newAccessRequest(id, access.GetRequestedBy(), access.GetReason())
	req.password = consent >= pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL_PASSWORD
	req.window = window
	req.recorded = access.GetRecorded()
	req.screen = access.GetKind() == pb.RemoteAccessKind_REMOTE_ACCESS_KIND_DESKTOP
	req.control = req.screen && access.GetControl()
	if ts := access.GetExpiresAt(); ts != nil {
		req.expires = ts.AsTime()
	}
	c.requests[id] = req
	c.mu.Unlock()
	log.Printf("remote shell: %q asks for %s (reason: %q, consent: %s); waiting for a user to answer", req.who, req.what(), req.reason, consentName(consent))
	c.Kick()
}

func newAccessRequest(id, who, reason string) *accessRequest {
	return &accessRequest{
		id: id, who: plainText(who), reason: plainText(reason),
		prompts: map[string]*shownPrompt{}, dismissed: map[string]time.Time{},
		cannot: map[string]bool{}, alerts: map[string]uint32{},
	}
}

// what names the access a request is for, for the log.
func (r *accessRequest) what() string {
	if r.control {
		return "a view and control of the screen"
	}
	if r.screen {
		return "a view of the screen"
	}
	return "a terminal"
}

// Approved reports whether a user allowed the request for a terminal
// and the approval still holds. An approval to show the screen opens no
// terminal.
func (c *Consent) Approved(requestID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	req := c.requests[requestID]
	return req != nil && !req.screen && req.approved && c.opts.Now().Before(req.until)
}

// ApprovedScreen reports whether a user allowed the request to see the
// screen and the approval still holds, and returns the desktop session
// of that user: the screen that was offered is theirs.
func (c *Consent) ApprovedScreen(requestID string) (DesktopSession, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	req := c.requests[requestID]
	if req == nil || !req.screen || !req.approved || !c.opts.Now().Before(req.until) {
		return DesktopSession{}, false
	}
	return req.approvedIn, true
}

// ScreenControl reports whether the request the user allowed asked for
// control of the pointer and the keyboard. A request to view never
// turns into one to control.
func (c *Consent) ScreenControl(requestID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	req := c.requests[requestID]
	return req != nil && req.screen && req.control && req.approved && c.opts.Now().Before(req.until)
}

// HideNotice takes the notice of a request off the screens while the
// desktop asks its own question, whose buttons the notice could cover.
// The returned function puts it back, unless the request is gone.
func (c *Consent) HideNotice(requestID string) (show func()) {
	c.mu.Lock()
	req := c.requests[requestID]
	var prompts []Prompter
	if req != nil {
		for _, sp := range req.prompts {
			prompts = append(prompts, sp.prompt)
		}
	}
	c.mu.Unlock()
	for _, p := range prompts {
		p.Hide()
	}
	return func() {
		c.mu.Lock()
		current := req != nil && c.requests[requestID] == req
		c.mu.Unlock()
		if current {
			c.refresh(req)
		}
	}
}

// ScreenSessionStarted is SessionStarted for a desktop session; control
// tells whether the operator was given the pointer and the keyboard, so
// that the notice says what happens.
func (c *Consent) ScreenSessionStarted(start *pb.RemoteShellStart, consent pb.RemoteShellConsent, control bool, end func(reason string)) (ended func()) {
	c.mu.Lock()
	req := c.requests[start.GetRequestId()]
	if req != nil {
		req.controlling = control
	}
	c.mu.Unlock()
	done := c.SessionStarted(start, consent, end)
	return func() {
		c.mu.Lock()
		if req != nil {
			req.controlling = false
		}
		c.mu.Unlock()
		done()
	}
}

// Decline closes a request as denied by user: they allowed the request
// and then refused the desktop's own question.
func (c *Consent) Decline(requestID, user string) {
	c.mu.Lock()
	req := c.requests[requestID]
	if req == nil {
		c.mu.Unlock()
		return
	}
	delete(c.requests, requestID)
	c.outbox = append(c.outbox, report{requestID, pb.RemoteShellDecision_REMOTE_SHELL_DECISION_DENIED, user})
	c.mu.Unlock()
	log.Printf("remote shell: %s did not share the screen with %q", user, req.who)
	c.closePrompts(req)
	c.flush()
}

// SessionStarted tells the users that a terminal session runs and gives
// them the button that ends it. end ends the session with the given
// reason. The returned function is called when the session has ended.
func (c *Consent) SessionStarted(start *pb.RemoteShellStart, consent pb.RemoteShellConsent, end func(reason string)) (ended func()) {
	if consent < pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_NOTIFY {
		return func() {}
	}
	c.mu.Lock()
	id := start.GetRequestId()
	req := c.requests[id]
	if req == nil || consent < pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL {
		id = "session:" + start.GetSessionId()
		req = newAccessRequest(id, start.GetRequestedBy(), start.GetReason())
		req.sessionOnly = true
		c.requests[id] = req
	}
	req.recorded = start.GetRecorded()
	req.endSession = end
	// A session that starts is news: a user who closed the notice of the
	// request or of the approval is told all the same.
	req.dismissed = map[string]time.Time{}
	c.mu.Unlock()
	// Screens that show the request already switch to the session
	// notice; the others get it now.
	c.refresh(req)
	c.Sync()
	return func() {
		c.mu.Lock()
		req.endSession = nil
		if !req.sessionOnly {
			c.mu.Unlock()
			c.refresh(req)
			return
		}
		delete(c.requests, id)
		alerts := req.alerts
		req.alerts = map[string]uint32{}
		c.mu.Unlock()
		final := &Notice{
			Summary:   "Remote support session ended",
			Body:      fmt.Sprintf("The remote terminal of administrator %s is closed.", html.EscapeString(req.who)),
			TimeoutMS: endedNoticeMS,
		}
		for _, sp := range c.takePrompts(req) {
			if err := sp.prompt.Show(final); err != nil {
				log.Printf("remote shell: notifying %s: %v", sp.session.User, err)
			}
			sp.prompt.Release()
		}
		if len(alerts) == 0 {
			return
		}
		sessions := c.opts.Desktop.Sessions()
		for i := range sessions {
			if alertID, ok := alerts[sessions[i].ID]; ok {
				_, _ = c.opts.Desktop.Alert(&sessions[i], final, alertID)
			}
		}
	}
}

// notice is what a request shows in its current state.
func (c *Consent) notice(req *accessRequest) *Notice {
	who := html.EscapeString(req.who)
	reason := ""
	if req.reason != "" {
		reason = " Reason: " + html.EscapeString(sentence(req.reason))
	}
	recorded := ""
	if req.recorded {
		recorded = " What the terminal shows is recorded."
	}
	if req.screen {
		return screenNotice(req, who, reason)
	}
	switch {
	case req.endSession != nil:
		n := &Notice{
			Summary:  "Remote support session in progress",
			Body:     fmt.Sprintf("Administrator %s has a remote terminal open on this computer.%s%s", who, reason, recorded),
			Actions:  []string{actionEnd, "End session"},
			Critical: true,
		}
		if !req.sessionOnly {
			n.Actions = append(n.Actions, actionWithdraw, "Withdraw approval")
		}
		return n
	case req.approved:
		return &Notice{
			Summary: "Remote support approved",
			Body:    fmt.Sprintf("Administrator %s may open a terminal on this computer until %s.", who, req.until.Local().Format("15:04")),
			Actions: []string{actionWithdraw, "Withdraw approval"},
		}
	}
	n := &Notice{
		Summary: "Remote support request",
		Body: fmt.Sprintf("Administrator %s asks to open a terminal on this computer.%s If you allow it, they may connect for the next %s.%s",
			who, reason, spell(req.window), recorded),
		Actions:  []string{actionAllow, "Allow", actionDeny, "Deny"},
		Critical: true,
	}
	if req.password {
		n.Actions = []string{actionReview, "Review", actionDeny, "Deny"}
	}
	return n
}

// screenNotice is the notice of a request to see the screen.
func screenNotice(req *accessRequest, who, reason string) *Notice {
	verb, doing, closing := "view", "viewing", " They cannot control the computer."
	choice := "the desktop asks you which screen to share"
	if req.control {
		verb, closing = "view and control", ""
		choice = "the desktop asks you which screen to share and whether they may control it"
	}
	if req.controlling {
		doing = "viewing and controlling"
	}
	switch {
	case req.endSession != nil:
		return &Notice{
			Summary:  "Remote support session in progress",
			Body:     fmt.Sprintf("Administrator %s is %s the screen of this computer.%s", who, doing, reason),
			Actions:  []string{actionEnd, "End session", actionWithdraw, "Withdraw approval"},
			Critical: true,
		}
	case req.approved:
		return &Notice{
			Summary: "Remote support approved",
			Body: fmt.Sprintf("Administrator %s may %s the screen of this computer until %s. When they connect, %s.",
				who, verb, req.until.Local().Format("15:04"), choice),
			Actions: []string{actionWithdraw, "Withdraw approval"},
		}
	}
	n := &Notice{
		Summary: "Remote support request",
		Body: fmt.Sprintf("Administrator %s asks to %s the screen of this computer.%s If you allow it, they may connect for the next %s, and %s.%s",
			who, verb, reason, spell(req.window), choice, closing),
		Actions:  []string{actionAllow, "Allow", actionDeny, "Deny"},
		Critical: true,
	}
	if req.password {
		n.Actions = []string{actionReview, "Review", actionDeny, "Deny"}
	}
	return n
}

// Sync brings the notices in line with the requests and the desktop
// sessions, and sends what the server has not heard yet.
func (c *Consent) Sync() {
	if c.opts.Desktop == nil {
		return
	}
	sessions := c.opts.Desktop.Sessions()
	byID := map[string]*DesktopSession{}
	for i := range sessions {
		byID[sessions[i].ID] = &sessions[i]
	}
	now := c.opts.Now()

	type opening struct {
		req     *accessRequest
		session DesktopSession
	}
	var (
		toOpen  []opening
		toClose []Prompter
	)
	c.mu.Lock()
	for id, req := range c.requests {
		if (!req.approved && !req.sessionOnly && !req.expires.IsZero() && now.After(req.expires)) ||
			(req.approved && now.After(req.until)) {
			delete(c.requests, id)
			for _, sp := range req.prompts {
				toClose = append(toClose, sp.prompt)
			}
			if req.endSession != nil {
				go req.endSession("revoked")
			}
			continue
		}
		for sid, sp := range req.prompts {
			if byID[sid] == nil {
				toClose = append(toClose, sp.prompt)
				delete(req.prompts, sid)
			}
		}
		for sid := range req.dismissed {
			// A session that was locked or left since shows the notice
			// again when its user is back.
			if s := byID[sid]; s == nil || !s.Active || s.Locked {
				delete(req.dismissed, sid)
			}
		}
		for sid := range req.cannot {
			if byID[sid] == nil {
				delete(req.cannot, sid)
			}
		}
		for i := range sessions {
			s := &sessions[i]
			// A running session is announced everywhere; a question is
			// put where somebody can answer it.
			if req.endSession == nil && (!s.Active || s.Locked) {
				continue
			}
			if req.prompts[s.ID] != nil || req.cannot[s.ID] {
				continue
			}
			if at, ok := req.dismissed[s.ID]; ok && now.Sub(at) < c.opts.Reshow {
				continue
			}
			toOpen = append(toOpen, opening{req, *s})
		}
	}
	c.mu.Unlock()

	for _, p := range toClose {
		p.Close()
	}
	for i := range toOpen {
		c.open(toOpen[i].req, &toOpen[i].session)
	}
	c.reportWaiting(sessions)
	c.flush()
}

// open shows the notice of req in session s and starts listening for
// its buttons.
func (c *Consent) open(req *accessRequest, s *DesktopSession) {
	prompt, err := c.opts.Desktop.Open(s)
	c.mu.Lock()
	if c.requests[req.id] != req || req.prompts[s.ID] != nil {
		c.mu.Unlock()
		if err == nil {
			prompt.Release()
		}
		return
	}
	if err != nil {
		req.cannot[s.ID] = true
		n := c.notice(req)
		running := req.endSession != nil
		c.mu.Unlock()
		log.Printf("remote shell: cannot ask %s: %v", s.User, err)
		if running {
			// At least tell the user, without a button.
			if alertID, aerr := c.opts.Desktop.Alert(s, n, 0); aerr == nil {
				c.mu.Lock()
				req.alerts[s.ID] = alertID
				c.mu.Unlock()
			}
		}
		return
	}
	req.prompts[s.ID] = &shownPrompt{session: *s, prompt: prompt}
	delete(req.dismissed, s.ID)
	n := c.notice(req)
	c.mu.Unlock()
	if err := prompt.Show(n); err != nil {
		log.Printf("remote shell: showing the notice to %s: %v", s.User, err)
		c.dropPrompt(req, s.ID, prompt, false)
		prompt.Close()
		return
	}
	go func() {
		for key := range prompt.Actions() {
			c.onAction(req, s, prompt, key)
		}
		// The connection to the desktop is gone; the next pass opens a
		// new one.
		c.dropPrompt(req, s.ID, prompt, false)
	}()
}

func (c *Consent) dropPrompt(req *accessRequest, sessionID string, prompt Prompter, dismissed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sp := req.prompts[sessionID]; sp != nil && sp.prompt == prompt {
		delete(req.prompts, sessionID)
		if dismissed {
			req.dismissed[sessionID] = c.opts.Now()
		}
	}
}

// onAction handles a button pressed in session s.
func (c *Consent) onAction(req *accessRequest, s *DesktopSession, prompt Prompter, key string) {
	c.mu.Lock()
	if c.requests[req.id] != req {
		c.mu.Unlock()
		return
	}
	pending := !req.approved && !req.sessionOnly
	switch {
	case key == ActionClosed:
		c.mu.Unlock()
		// Closing the notice is not an answer; it comes back.
		c.dropPrompt(req, s.ID, prompt, true)
		prompt.Release()
	case key == actionAllow && pending && !req.password:
		req.approvedIn = *s
		c.approveLocked(req, s.User)
		c.mu.Unlock()
		c.refresh(req)
		c.flush()
	case key == actionReview && pending && req.password && !req.authenticating:
		req.authenticating = true
		ctx := c.ctx
		c.mu.Unlock()
		go c.authenticate(ctx, req, s, prompt)
	case key == actionDeny && pending:
		delete(c.requests, req.id)
		c.outbox = append(c.outbox, report{req.id, pb.RemoteShellDecision_REMOTE_SHELL_DECISION_DENIED, s.User})
		c.mu.Unlock()
		log.Printf("remote shell: %s denied the request of %q", s.User, req.who)
		c.closePrompts(req)
		c.flush()
	case key == actionWithdraw && req.approved:
		delete(c.requests, req.id)
		c.outbox = append(c.outbox, report{req.id, pb.RemoteShellDecision_REMOTE_SHELL_DECISION_WITHDRAWN, s.User})
		end := req.endSession
		c.mu.Unlock()
		log.Printf("remote shell: %s withdrew the approval for %q", s.User, req.who)
		if end != nil {
			end("revoked")
		}
		c.closePrompts(req)
		c.flush()
	case key == actionEnd && req.endSession != nil:
		end := req.endSession
		c.mu.Unlock()
		log.Printf("remote shell: %s ended the session of %q", s.User, req.who)
		end("user_ended")
	default:
		c.mu.Unlock()
	}
}

func (c *Consent) approveLocked(req *accessRequest, user string) {
	req.approved = true
	req.until = c.opts.Now().Add(req.window)
	c.outbox = append(c.outbox, report{req.id, pb.RemoteShellDecision_REMOTE_SHELL_DECISION_ALLOWED, user})
	log.Printf("remote shell: %s allowed the request of %q for %s until %s", user, req.who, req.what(), req.until.Local().Format("15:04"))
}

// authenticate raises the desktop's authentication dialog for the user
// who pressed Review, and allows the request when they authenticate.
func (c *Consent) authenticate(ctx context.Context, req *accessRequest, s *DesktopSession, prompt Prompter) {
	actx, cancel := context.WithTimeout(ctx, c.opts.AuthTimeout)
	defer cancel()
	message := fmt.Sprintf("Administrator %s asks to open a terminal on this computer.", req.who)
	if req.screen {
		message = fmt.Sprintf("Administrator %s asks to view the screen of this computer.", req.who)
		if req.control {
			message = fmt.Sprintf("Administrator %s asks to view and control the screen of this computer.", req.who)
		}
	}
	if req.reason != "" {
		message += " Reason: " + sentence(req.reason)
	}
	if req.recorded {
		message += " What the terminal shows is recorded."
	}
	message += " Authenticate to allow it."
	// The notice would sit on top of the dialog's buttons.
	prompt.Hide()
	ok, err := c.opts.Desktop.Authenticate(actx, s, strings.NewReplacer("<", "", ">", "").Replace(message))

	c.mu.Lock()
	req.authenticating = false
	if c.requests[req.id] != req || req.approved {
		c.mu.Unlock()
		return
	}
	switch {
	case err != nil:
		// This desktop cannot ask for a password; another session may.
		req.cannot[s.ID] = true
		c.mu.Unlock()
		log.Printf("remote shell: cannot authenticate %s: %v", s.User, err)
		c.dropPrompt(req, s.ID, prompt, false)
		prompt.Close()
		c.Kick()
	case ok:
		req.approvedIn = *s
		c.approveLocked(req, s.User)
		c.mu.Unlock()
		c.refresh(req)
		c.flush()
	default:
		// Cancelled or failed: the question stays.
		n := c.notice(req)
		c.mu.Unlock()
		_ = prompt.Show(n)
	}
}

// refresh shows the current notice of req on every screen that has one.
func (c *Consent) refresh(req *accessRequest) {
	c.mu.Lock()
	n := c.notice(req)
	prompts := make([]*shownPrompt, 0, len(req.prompts))
	for _, sp := range req.prompts {
		prompts = append(prompts, sp)
	}
	c.mu.Unlock()
	for _, sp := range prompts {
		if err := sp.prompt.Show(n); err != nil {
			log.Printf("remote shell: updating the notice of %s: %v", sp.session.User, err)
		}
	}
}

// reportWaiting tells the server why the unanswered requests have no
// answer yet, whenever that changes.
func (c *Consent) reportWaiting(sessions []DesktopSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, req := range c.requests {
		if req.approved || req.sessionOnly {
			continue
		}
		decision, user := pb.RemoteShellDecision_REMOTE_SHELL_DECISION_WAITING_FOR_USER, ""
		for i := range sessions {
			s := &sessions[i]
			if req.prompts[s.ID] != nil {
				decision, user = pb.RemoteShellDecision_REMOTE_SHELL_DECISION_SHOWN, s.User
				break
			}
			if req.cannot[s.ID] && s.Active && !s.Locked {
				decision, user = pb.RemoteShellDecision_REMOTE_SHELL_DECISION_CANNOT_ASK, s.User
			}
		}
		if decision == req.reported && user == req.reportedUser {
			continue
		}
		req.reported, req.reportedUser = decision, user
		c.outbox = append(c.outbox, report{req.id, decision, user})
	}
}

// flush sends the queued reports. What cannot be sent now stays queued:
// an answer given while the server is unreachable must not be lost.
func (c *Consent) flush() {
	if c.opts.Report == nil {
		return
	}
	for {
		c.mu.Lock()
		if len(c.outbox) == 0 {
			c.mu.Unlock()
			return
		}
		r := c.outbox[0]
		ctx := c.ctx
		c.mu.Unlock()
		open, err := c.opts.Report(ctx, r.requestID, r.decision, r.user)
		c.mu.Lock()
		if err != nil {
			c.mu.Unlock()
			return
		}
		if len(c.outbox) > 0 && c.outbox[0] == r {
			c.outbox = c.outbox[1:]
		}
		var gone *accessRequest
		if !open {
			if req := c.requests[r.requestID]; req != nil {
				gone = req
				delete(c.requests, r.requestID)
			}
		}
		c.mu.Unlock()
		if gone != nil {
			if gone.endSession != nil {
				gone.endSession("revoked")
			}
			c.closePrompts(gone)
		}
	}
}

// Reset forgets what was reported about the waiting requests, so the
// next pass tells a server that restarted. Call it when the agent
// reconnects.
func (c *Consent) Reset() {
	c.mu.Lock()
	for _, req := range c.requests {
		req.reported, req.reportedUser = pb.RemoteShellDecision_REMOTE_SHELL_DECISION_UNSPECIFIED, ""
	}
	c.mu.Unlock()
	c.Kick()
}

func (c *Consent) closeAll() {
	c.mu.Lock()
	requests := c.requests
	c.requests = map[string]*accessRequest{}
	c.mu.Unlock()
	for _, req := range requests {
		c.closePrompts(req)
	}
}

// takePrompts empties the prompts of req and returns them.
func (c *Consent) takePrompts(req *accessRequest) []*shownPrompt {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*shownPrompt, 0, len(req.prompts))
	for sid, sp := range req.prompts {
		out = append(out, sp)
		delete(req.prompts, sid)
	}
	return out
}

func (c *Consent) closePrompts(req *accessRequest) {
	for _, sp := range c.takePrompts(req) {
		sp.prompt.Close()
	}
}

// plainText makes a name or reason from the server safe to show: one
// line, no control characters, bounded.
func plainText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > textLimit {
		s = string(r[:textLimit])
	}
	return s
}

// sentence ends s with a full stop unless it ends a sentence already.
func sentence(s string) string {
	if s == "" || strings.ContainsRune(".!?", rune(s[len(s)-1])) {
		return s
	}
	return s + "."
}

// spell writes a grant window the way a person would say it.
func spell(d time.Duration) string {
	plural := func(n int, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	if d >= time.Hour && d%time.Hour == 0 {
		return plural(int(d/time.Hour), "hour")
	}
	return plural(int(d/time.Minute), "minute")
}
