// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/VuteTech/Bor/server/internal/services"
	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// sensitiveKeys contains lowercase substrings that identify sensitive fields.
// Any JSON body field whose lowercased key contains one of these strings will
// be replaced with "[REDACTED]" before storing in the audit log.
var sensitiveKeys = []string{
	"password", "passwd", "secret", "token", "credential",
	"passphrase", "private_key", "privatekey", "api_key", "apikey",
	"jwt", "auth_token", "access_token", "refresh_token",
	"recovery_key", // LUKS recovery keys (belt and braces; the reveal route bypasses this middleware anyway)
	"panel_input",  // values entered in extension settings panels (licenses, keys, IdP metadata); the extension audits what matters
	"psk",          // Wi-Fi passphrases in Network policy content
	"privatekey",   // WireGuard keys in Network policy content
	"presharedkey", // WireGuard preshared keys
	"cak",          // MACsec keys
	"tlsauthkey",   // OpenVPN static keys
	"tlscryptkey",
	"challenge", // SCEP enrolment passwords
}

func isSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	for _, s := range sensitiveKeys {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

// redactBody replaces sensitive values in a decoded JSON map with "[REDACTED]".
// Operates recursively on nested objects and arrays, so secrets nested inside
// slices (e.g. {"items":[{"password":"x"}]}) are also redacted.
func redactBody(m map[string]interface{}) {
	for k, v := range m {
		if isSensitiveKey(k) {
			m[k] = "[REDACTED]"
			continue
		}
		// Policy content travels as a JSON document inside a string;
		// its secret fields are redacted like any other.
		if str, ok := v.(string); ok && k == "content" {
			var inner map[string]interface{}
			if json.Unmarshal([]byte(str), &inner) == nil {
				redactBody(inner)
				if out, err := json.Marshal(inner); err == nil {
					m[k] = string(out)
				}
			}
			continue
		}
		redactValue(v)
	}
}

// redactValue recurses into nested maps and arrays, redacting sensitive fields.
func redactValue(v interface{}) {
	switch val := v.(type) {
	case map[string]interface{}:
		redactBody(val)
	case []interface{}:
		for _, item := range val {
			redactValue(item)
		}
	}
}

// auditBodyCap is how much of a request body is recorded. A larger body
// is recorded as a note only.
const auditBodyCap = 512 * 1024

// captureDetails reads the request body (restoring it for the actual handler),
// parses it as JSON, redacts sensitive fields, and returns the result as a
// JSON string suitable for storing in the audit log Details field.
// Returns "" when there is no body or the body is not JSON.
func captureDetails(r *http.Request) string {
	if r.Body == nil || r.ContentLength == 0 {
		return ""
	}

	// One byte more than is kept, to see that there is more.
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, auditBodyCap+1))
	// The handler reads the whole body, whatever was read here: a larger
	// one must not reach it cut off.
	rest := r.Body
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(bodyBytes), rest), rest}
	if err != nil {
		return ""
	}
	if len(bodyBytes) > auditBodyCap {
		return `{"note":"request body too large to record"}`
	}

	var m map[string]interface{}
	if unmarshalErr := json.Unmarshal(bodyBytes, &m); unmarshalErr != nil {
		// Body is not JSON (e.g. form data) — store nothing.
		return ""
	}

	redactBody(m)

	out, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return string(out)
}

// AuditMiddleware logs state-changing HTTP requests (POST, PUT, PATCH, DELETE) as audit events
func AuditMiddleware(auditSvc *services.AuditService, anonymizeIPs bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Only audit state-changing methods
			if r.Method != http.MethodPost && r.Method != http.MethodPut &&
				r.Method != http.MethodPatch && r.Method != http.MethodDelete {
				next.ServeHTTP(w, r)
				return
			}

			// Read and redact the request body before passing to the handler.
			details := captureDetails(r)

			// Capture response status
			recorder := &statusRecorder{ResponseWriter: w, statusCode: http.StatusOK}
			next.ServeHTTP(recorder, r)

			// Only log successful state-changing requests (2xx status codes)
			if recorder.statusCode < 200 || recorder.statusCode >= 300 {
				return
			}

			// Extract user info from context
			claims := GetUserFromContext(r.Context())
			username := ""
			var userID *string
			if claims != nil {
				username = claims.Username
				uid := claims.UserID
				userID = &uid
			}

			// Determine action from HTTP method
			action := methodToAction(r.Method)
			if revAction := policyRevisionAction(r.Method, r.URL.Path); revAction != "" {
				action = revAction
			}

			// Determine resource type from path
			resourceType, resourceID := parseResourceFromPath(r.URL.Path)

			actor := &auditpb.Actor{Username: username}
			if userID != nil {
				actor.UserId = *userID
			}

			event := &auditpb.AuditEvent{
				OccurredAt: timestamppb.Now(),
				Actor:      actor,
				Action:     action,
				Resource: &auditpb.Resource{
					Type: resourceType,
					Id:   resourceID,
				},
				Outcome: auditpb.Outcome_OUTCOME_SUCCESS,
				SrcIp:   extractAuditIP(r, anonymizeIPs),
				Payload: &auditpb.AuditEvent_HttpChange{
					HttpChange: &auditpb.HttpPayload{
						Method:   r.Method,
						Path:     r.URL.Path,
						BodyJson: details,
					},
				},
			}

			auditSvc.Emit(r.Context(), event)
		})
	}
}

// statusRecorder wraps http.ResponseWriter to capture the status code
type statusRecorder struct {
	http.ResponseWriter
	statusCode int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.statusCode = code
	r.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the underlying writer, which
// protocol upgrades and flushes need.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// policyRevisionAction names the audit action of a request on the pending
// revision of a policy; the HTTP method alone would record its discard as
// the deletion of the policy. Empty for every other request.
func policyRevisionAction(method, path string) string {
	if !strings.HasPrefix(path, "/api/v1/policies/all/") {
		return ""
	}
	switch {
	case strings.HasSuffix(path, "/revision/publish") && method == http.MethodPost:
		return "revision_publish"
	case strings.HasSuffix(path, "/revision") && method == http.MethodPut:
		return "revision_save"
	case strings.HasSuffix(path, "/revision") && method == http.MethodDelete:
		return "revision_discard"
	}
	return ""
}

// methodToAction maps HTTP methods to audit action names
func methodToAction(method string) string {
	switch method {
	case http.MethodPost:
		return "create"
	case http.MethodPut:
		return "update"
	case http.MethodPatch:
		return "update"
	case http.MethodDelete:
		return "delete"
	default:
		return method
	}
}

// parseResourceFromPath extracts resource type and ID from API paths
func parseResourceFromPath(path string) (resource, action string) {
	// Remove /api/v1/ prefix
	trimmed := strings.TrimPrefix(path, "/api/v1/")
	trimmed = strings.TrimSuffix(trimmed, "/")

	parts := strings.Split(trimmed, "/")
	if len(parts) == 0 {
		return "unknown", ""
	}

	resourceType := parts[0]
	resourceID := ""
	if len(parts) > 1 {
		resourceID = parts[1]
	}

	return resourceType, resourceID
}

// clientIPPolicy is the deployment's policy for recording client IPs,
// set once at startup by ConfigureClientIP.
type clientIPPolicy struct {
	trustedProxies []netip.Prefix
	anonymize      bool
}

var ipPolicy atomic.Pointer[clientIPPolicy]

// ConfigureClientIP sets which reverse proxies are trusted to report the
// client address in X-Forwarded-For / X-Real-IP, and whether audit records
// anonymize IPs by default. Requests from any other peer are recorded with
// their TCP peer address, so a client cannot choose the IP that is audited.
func ConfigureClientIP(trustedProxies []netip.Prefix, anonymize bool) {
	ipPolicy.Store(&clientIPPolicy{
		trustedProxies: append([]netip.Prefix(nil), trustedProxies...),
		anonymize:      anonymize,
	})
}

func currentIPPolicy() *clientIPPolicy {
	if p := ipPolicy.Load(); p != nil {
		return p
	}
	return &clientIPPolicy{}
}

func (p *clientIPPolicy) trusted(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, pfx := range p.trustedProxies {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// AuditClientIP returns the client IP for an audit record, anonymized when
// anonymize is set (GDPR). Used by server extensions.
func AuditClientIP(r *http.Request, anonymize bool) string {
	return extractAuditIP(r, anonymize)
}

// defaultAuditIP returns the client IP for an audit record, anonymized when
// the deployment enables BOR_AUDIT_ANONYMIZE_IPS.
func defaultAuditIP(r *http.Request) string {
	return extractAuditIP(r, currentIPPolicy().anonymize)
}

// extractAuditIP extracts the client IP, optionally anonymizing it for GDPR.
func extractAuditIP(r *http.Request, anonymize bool) string {
	ip := extractIP(r)
	if anonymize || currentIPPolicy().anonymize {
		return anonymizeIP(ip)
	}
	return ip
}

// ClientAddress returns the IP address of the client of a request, for
// another server the request is passed on to. It is not anonymized.
func ClientAddress(r *http.Request) string { return extractIP(r) }

// extractIP returns the client IP address of the request. Forwarding
// headers are honoured only when the TCP peer is a configured trusted proxy;
// X-Forwarded-For is then walked from the right, skipping trusted hops, so
// the first address not added by our own proxies is the one recorded.
func extractIP(r *http.Request) string {
	peer := peerIP(r.RemoteAddr)
	pol := currentIPPolicy()
	peerAddr, err := netip.ParseAddr(peer)
	if err != nil || !pol.trusted(peerAddr) {
		return peer
	}

	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		hops := strings.Split(strings.Join(xff, ","), ",")
		leftmost := ""
		for i := len(hops) - 1; i >= 0; i-- {
			hop := strings.TrimSpace(hops[i])
			a, perr := netip.ParseAddr(hop)
			if perr != nil {
				// A malformed hop means the chain beyond it cannot be trusted.
				break
			}
			leftmost = a.Unmap().String()
			if !pol.trusted(a) {
				return leftmost
			}
		}
		if leftmost != "" {
			return leftmost
		}
	}

	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if a, perr := netip.ParseAddr(xri); perr == nil {
			return a.Unmap().String()
		}
	}
	return peer
}

// peerIP strips the port from an http.Request RemoteAddr.
func peerIP(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// anonymizeIP truncates an IP address for GDPR data minimization:
// IPv4 → /24 (last octet zeroed), IPv6 → /48 (last 80 bits zeroed).
func anonymizeIP(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip // unparseable, return as-is
	}
	if v4 := parsed.To4(); v4 != nil {
		v4[3] = 0
		return v4.String()
	}
	// IPv6: zero bytes 6-15 (keep first 48 bits)
	for i := 6; i < 16; i++ {
		parsed[i] = 0
	}
	return parsed.String()
}
