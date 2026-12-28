#ifndef LAZYKDBX_READ_GATE_H
#define LAZYKDBX_READ_GATE_H

#include <stdint.h>
#include <stdbool.h>

/* One gate per vault. Call under the host's vault lock. Time is monotonic
 * milliseconds. The host owns prompting, secrets and cache invalidation. */
#define GATE_DEFAULT_MS UINT64_C(900000)
enum gate_decision { GATE_PROMPT, GATE_DENY, GATE_READ };
struct read_gate {
    uint64_t window_ms, opened_at;
    bool prompting, open, cancelled;
};

static inline void gate_lock(struct read_gate *g) {
    g->open = false;
    if (g->prompting) g->cancelled = true;
    /* An outstanding prompt must finish before another can start. */
}

/* Recheck immediately before handing bytes to a reader. Never prompt or
 * extend a session because a transfer that started earlier is completing. */
static inline bool gate_active(struct read_gate *g, uint64_t now) {
    uint64_t duration = g->window_ms ? g->window_ms : GATE_DEFAULT_MS;
    if (g->open && (now < g->opened_at || now - g->opened_at >= duration))
        gate_lock(g);
    return g->open;
}

static inline enum gate_decision gate_begin(struct read_gate *g, uint64_t now) {
    if (g->prompting) return GATE_DENY;
    if (gate_active(g, now)) return GATE_READ;
    g->cancelled = false;
    g->prompting = true;
    return GATE_PROMPT;
}

static inline bool gate_finish(struct read_gate *g, uint64_t now, bool granted) {
    if (!g->prompting) return false;
    granted = granted && !g->cancelled;
    g->prompting = false;
    g->open = granted;
    if (granted) g->opened_at = now;
    return granted;
}
#endif
