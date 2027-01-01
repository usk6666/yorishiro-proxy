package http

import (
	"context"
	"log/slog"
	"sync"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/rules/common"
)

// SafetyEngine in this package is the live-path HTTP safety filter. It is
// invoked by internal/pipeline/safety_step.go on every Send-direction HTTP
// envelope and MAY only return a Violation that drives a block / drop
// decision.
//
// Per RFC-001 Principle 1 (Wire fidelity), this engine MUST NOT mutate
// Envelope.Raw, HTTPMessage.Body, BodyBuffer, Headers, or any other
// message field. Output masking (PII redaction, header redaction) is the
// exclusive responsibility of internal/safety, which is invoked at MCP
// response time — never before recording.

// Violation records a safety rule match on an HTTP request.
type Violation struct {
	RuleID   string
	RuleName string
	Target   string // "body", "url", "query", "header", "headers"
	Match    string // matched fragment
}

// SafetyEngine checks HTTP requests against input safety rules.
// Thread-safe via RWMutex.
type SafetyEngine struct {
	mu    sync.RWMutex
	rules []common.CompiledRule
}

// NewSafetyEngine creates an empty SafetyEngine.
func NewSafetyEngine() *SafetyEngine {
	return &SafetyEngine{}
}

// LoadPreset compiles and adds all rules from a named preset.
func (e *SafetyEngine) LoadPreset(name string) error {
	preset, err := common.LookupPreset(name)
	if err != nil {
		return err
	}
	compiled, err := common.CompilePreset(preset)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = append(e.rules, compiled...)
	return nil
}

// AddRule adds a compiled rule to the engine.
func (e *SafetyEngine) AddRule(rule common.CompiledRule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = append(e.rules, rule)
}

// SetRules replaces all rules atomically.
func (e *SafetyEngine) SetRules(rules []common.CompiledRule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = rules
}

// CheckInput checks an HTTP request against all safety rules.
// Returns nil if safe, *Violation if a rule was triggered.
// Only the first match is returned (fail-fast).
//
// ctx is threaded down to BodyBuffer.Bytes(ctx) so that materializing a
// disk-backed body honors cancellation. On materialization error (e.g. ctx
// cancelled mid-read), the body target is skipped silently (logged at Debug);
// other targets still evaluate.
func (e *SafetyEngine) CheckInput(ctx context.Context, msg *envelope.HTTPMessage) *Violation {
	e.mu.RLock()
	defer e.mu.RUnlock()

	for _, rule := range e.rules {
		if v := e.checkRule(ctx, &rule, msg); v != nil {
			return v
		}
	}
	return nil
}

// CheckInputAll returns all violations (not just the first).
func (e *SafetyEngine) CheckInputAll(ctx context.Context, msg *envelope.HTTPMessage) []*Violation {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var violations []*Violation
	for _, rule := range e.rules {
		if v := e.checkRule(ctx, &rule, msg); v != nil {
			violations = append(violations, v)
		}
	}
	return violations
}

func (e *SafetyEngine) checkRule(ctx context.Context, rule *common.CompiledRule, msg *envelope.HTTPMessage) *Violation {
	for _, target := range rule.Targets {
		if target == common.TargetBody && msg.BodyStream != nil {
			// USK-1414 R16: the body is streamed — a body-target rule was
			// added after the head was parsed, when the body-mode predicate
			// still chose to stream. The engine cannot see the body, and
			// streaming never exempts a request from the Input Filter
			// (RFC-001 §3.7): fail closed. The stream is not read here.
			return &Violation{RuleID: rule.ID, RuleName: rule.Name, Target: "body"}
		}
		if target == common.TargetHeader {
			if v := matchHeaderValues(rule, msg.Headers); v != nil {
				return v
			}
			continue
		}
		data, targetName := e.extractTarget(ctx, target, msg)
		if v := matchRuleData(rule, data, targetName); v != nil {
			return v
		}
		// USK-1139: msg.Path is wire form on every protocol, so the url
		// target is also matched against the percent-decoded path. Input
		// Safety is deny-only, so matching either form fails closed and
		// keeps every match HTTP/1.x made when its Path was decoded.
		if target == common.TargetURL {
			if decoded := reconstructURLDecodedPath(msg); decoded != data {
				if v := matchRuleData(rule, decoded, targetName); v != nil {
					return v
				}
			}
		}
	}
	return nil
}

// matchHeaderValues applies rule's pattern to each header value on its own,
// in wire order, for the bare "header" target. Header names are not
// inspected, duplicate headers are separate candidates, and a zero-length
// match does not count — the same semantics as the MCP-side
// internal/safety engine, so a rule blocks on the live path exactly when it
// blocks resend / fuzz.
func matchHeaderValues(rule *common.CompiledRule, headers []envelope.KeyValue) *Violation {
	for _, h := range headers {
		if h.Value == "" {
			continue
		}
		match := rule.Pattern.Find([]byte(h.Value))
		if len(match) == 0 {
			continue
		}
		if rule.Validator != nil && !rule.Validator(match) {
			continue
		}
		return &Violation{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Target:   string(common.TargetHeader),
			Match:    string(match),
		}
	}
	return nil
}

// matchRuleData applies rule's pattern (and optional validator) to data.
func matchRuleData(rule *common.CompiledRule, data, targetName string) *Violation {
	if data == "" {
		return nil
	}
	match := rule.Pattern.Find([]byte(data))
	if match == nil {
		return nil
	}
	// Apply optional validator (e.g. Luhn check).
	if rule.Validator != nil && !rule.Validator(match) {
		return nil
	}
	return &Violation{
		RuleID:   rule.ID,
		RuleName: rule.Name,
		Target:   targetName,
		Match:    string(match),
	}
}

func (e *SafetyEngine) extractTarget(ctx context.Context, target common.Target, msg *envelope.HTTPMessage) (data, targetName string) {
	switch target {
	case common.TargetBody:
		body, err := materializeBody(ctx, msg)
		if err != nil {
			// Client-controlled input (e.g. ctx cancelled mid-read of a
			// disk-backed body) is not a proxy anomaly. Skip the body target
			// and continue with other targets.
			slog.DebugContext(ctx, "safety: materialize body failed", "err", err)
			return "", ""
		}
		if body == nil {
			return "", ""
		}
		return string(body), "body"

	case common.TargetURL:
		return reconstructURL(msg), "url"

	case common.TargetQuery:
		return msg.RawQuery, "query"

	case common.TargetHeaders:
		return allHeadersString(msg.Headers), "headers"

	default:
		// TargetHeader is matched per value by checkRule (matchHeaderValues),
		// never as one string. Other targets (e.g. WS / gRPC-local ones)
		// have no HTTP form and are skipped.
		return "", ""
	}
}

// CheckHeaderTarget checks a specific header against a rule pattern.
// Used when a custom rule targets "header:Name".
func (e *SafetyEngine) CheckHeaderTarget(msg *envelope.HTTPMessage, headerName string, rule *common.CompiledRule) *Violation {
	value := headerGet(msg.Headers, headerName)
	if value == "" {
		return nil
	}
	match := rule.Pattern.Find([]byte(value))
	if match == nil {
		return nil
	}
	if rule.Validator != nil && !rule.Validator(match) {
		return nil
	}
	return &Violation{
		RuleID:   rule.ID,
		RuleName: rule.Name,
		Target:   "header:" + headerName,
		Match:    string(match),
	}
}

// RuleCount returns the number of loaded rules.
func (e *SafetyEngine) RuleCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.rules)
}

// HasBodyTarget reports whether any rule inspects the request body
// (common.TargetBody). The HTTP body-mode predicate keeps a request body
// buffered while it is true, so streaming never exempts a request from the
// Input Filter (USK-1409, RFC-001 §3.7).
func (e *SafetyEngine) HasBodyTarget() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for i := range e.rules {
		for _, t := range e.rules[i].Targets {
			if t == common.TargetBody {
				return true
			}
		}
	}
	return false
}
