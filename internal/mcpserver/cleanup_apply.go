package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/wevial/croton-mcp/bridge"
)

const applyCleanupTool = "apply_cleanup"

// cleanupPlanLifetime is the longest a plan handle stays usable.
const cleanupPlanLifetime = 5 * time.Minute

// cleanupPlan is the exact selection one preview found to change, bound to
// the login generation it was read under.
type cleanupPlan struct {
	handle      string
	generation  uint64
	mailbox     string
	uidValidity uint32
	action      string
	uids        []uint32
	expires     time.Time
}

// cleanupPlans keeps the latest plan of one local server. A plan proves only
// that an apply names the selection a preview reported, never that a human
// approved it.
type cleanupPlans struct {
	// now is time.Now unless a test sets it.
	now     func() time.Time
	mu      sync.Mutex
	current *cleanupPlan
	// epoch advances when an apply starts and when it ends, and applying is
	// set in between, so no preview whose read overlapped an apply, whose
	// outcome may be uncertain, issues a plan.
	epoch    uint64
	applying bool
}

// observe returns the epoch a preview starts its read under.
func (plans *cleanupPlans) observe() uint64 {
	plans.mu.Lock()
	defer plans.mu.Unlock()
	return plans.epoch
}

// issue replaces the current plan with plan and returns its new handle, or
// returns no handle when an apply has started since epoch or is running.
func (plans *cleanupPlans) issue(epoch uint64, plan cleanupPlan) string {
	plan.handle = rand.Text()
	plan.expires = plans.now().Add(cleanupPlanLifetime)

	plans.mu.Lock()
	defer plans.mu.Unlock()
	if plans.applying || epoch != plans.epoch {
		return ""
	}
	plans.current = &plan
	return plan.handle
}

// consume takes the current plan only when input names its handle and
// exactly its selection, so it is used once. A handle that is not the
// current one, as after a later preview, a restart, its expiry or its use,
// is stale; a different selection under the current handle is refused and
// leaves the plan in place.
func (plans *cleanupPlans) consume(input applyCleanupInput) (cleanupPlan, string) {
	plans.mu.Lock()
	defer plans.mu.Unlock()

	plan := plans.current
	if plan != nil && !plans.now().Before(plan.expires) {
		plans.current, plan = nil, nil
	}
	if plan == nil || input.PlanHandle != plan.handle {
		return cleanupPlan{}, errStaleID
	}
	if input.Mailbox != plan.mailbox || input.UIDValidity != plan.uidValidity || input.Action != plan.action || !slices.Equal(input.UIDs, plan.uids) {
		return cleanupPlan{}, errInvalidArgument
	}

	plans.current = nil
	plans.epoch++
	plans.applying = true
	return *plan, ""
}

// finish ends the apply consume started.
func (plans *cleanupPlans) finish() {
	plans.mu.Lock()
	defer plans.mu.Unlock()
	plans.epoch++
	plans.applying = false
}

type applyCleanupInput struct {
	previewCleanupInput
	PlanHandle string `json:"planHandle"`
}

// applyCleanupToolDefinition is apply_cleanup, which only the local stdio
// server registers.
func applyCleanupToolDefinition() triageTool {
	return triageTool{
		toolDefinition: toolDefinition{
			name:        applyCleanupTool,
			description: "Apply, once, the planHandle of the latest preview_cleanup together with exactly its mailbox, uidvalidity, action and, in order, its would_apply UIDs. Each UID is read again first: one already in the target state is no_op and one gone is refused; every other gets one STORE and is applied only when a reread shows the target. A plan is not approval. Call only for an exact payload the user approved.",
			schema: objectSchema(map[string]json.RawMessage{
				"planHandle":  stringSchema(maxMessageIDArgumentBytes),
				"mailbox":     stringSchema(maxMailboxArgumentBytes),
				"uidvalidity": json.RawMessage(uidSchema),
				"uids":        triageUIDsSchema(),
				"action":      json.RawMessage(`{"type":"string","enum":["` + markReadTool + `","` + markUnreadTool + `","` + starMailTool + `","` + unstarMailTool + `"]}`),
			}, []string{"planHandle", "mailbox", "uidvalidity", "uids", "action"}),
			run: runApplyCleanup,
		},
		idempotent: true,
	}
}

func runApplyCleanup(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input applyCleanupInput
	if !decodeArguments(arguments, &input) || !exactFields(arguments, "planHandle", "mailbox", "uidvalidity", "uids", "action") || !validTriageInput(input.triageInput) || input.PlanHandle == "" {
		return nil, errInvalidArgument
	}
	if _, ok := previewActions[input.Action]; !ok {
		return nil, errInvalidArgument
	}
	mail, ok := deps.Mail.(*bridge.Adapter)
	if !ok || deps.cleanupPlans == nil {
		return nil, errUnavailable
	}

	plan, code := deps.cleanupPlans.consume(input)
	if code != "" {
		return nil, code
	}
	defer deps.cleanupPlans.finish()

	var outcomes []bridge.TriageResult
	var err error
	switch plan.action {
	case markReadTool, markUnreadTool:
		outcomes, err = mail.ApplySeen(ctx, plan.generation, plan.mailbox, plan.uidValidity, plan.uids, plan.action == markReadTool)
	default:
		outcomes, err = mail.ApplyFlagged(ctx, plan.generation, plan.mailbox, plan.uidValidity, plan.uids, plan.action == starMailTool)
	}
	if err != nil {
		return nil, mapAdapterError(err)
	}

	return triageResults(plan.uids, outcomes)
}
