#include "../src/read_gate.h"
#include <assert.h>

int main(void) {
    struct read_gate a = {0}, b = {.window_ms = 10};
    assert(!gate_finish(&a, 0, true));
    assert(gate_begin(&a, 1) == GATE_PROMPT);
    assert(gate_begin(&a, 2) == GATE_DENY);
    assert(gate_finish(&a, 100, true));
    assert(gate_begin(&b, 100) == GATE_PROMPT);
    assert(!gate_finish(&b, 101, false));
    assert(gate_begin(&b, 102) == GATE_PROMPT);
    assert(gate_finish(&b, 103, true));
    assert(gate_begin(&b, 112) == GATE_READ);
    assert(gate_begin(&b, 113) == GATE_PROMPT);
    assert(gate_begin(&a, 900099) == GATE_READ);
    assert(gate_begin(&a, 900100) == GATE_PROMPT);
    assert(gate_finish(&a, 900101, true));
    assert(gate_begin(&a, 0) == GATE_PROMPT);
    gate_lock(&a);
    assert(!gate_finish(&a, 1, true));
    assert(!gate_active(&a, 1));
    assert(gate_begin(&a, 2) == GATE_PROMPT);
    assert(gate_finish(&a, 3, true));
    assert(gate_active(&a, 900002));
    assert(!gate_active(&a, 900003));
    assert(!a.prompting);
    return 0;
}
