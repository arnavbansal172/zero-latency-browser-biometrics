/**
 * @file adversarial_test_stealth.c
 * @brief Adversarial Anti-Bot Stealth, React Input, and Async DOM Harness for M1.
 *
 * Empirically stress-tests:
 * 1. DataDome & Cloudflare Turnstile simulation:
 *    - Hostile getter traps on console.debug, console.log, Error.prepareStackTrace,
 *      window.cdc_*, window.__webdriver_*, prototype getters, and navigator.webdriver.
 *    - Verifies isolated world DOM injection triggers exactly 0 traps.
 * 2. React / Vue 3 input simulation:
 *    - Dynamic input element with _valueTracker and controlled form validation.
 *    - Verifies cdp_pipe_inject_credential triggers synthetic 'input', 'change',
 *      and 'keydown' (Enter, keyCode 13) events and satisfies form validation.
 * 3. Asynchronous condition awaiting under delayed element appearance:
 *    - Delayed appearance at 50ms and 150ms.
 *    - Bounded timeout resolution on absent element (100ms timeout).
 * 4. Complex credential escaping and edge-case injection:
 *    - Credentials with quotes, backslashes, HTML/script tags, symbols.
 *    - Missing selector error resilience.
 *
 * Conforms to C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <time.h>
#include <assert.h>

#include "cdp_pipe.h"
#include "cdp_dom_inject.h"

static inline uint64_t get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

/**
 * TEST 1: DataDome & Cloudflare Turnstile Anti-Bot Getter Trap Evasion
 */
static void test_adversarial_anti_bot_traps(void) {
    printf("[ADVERSARIAL TEST 1] DataDome & Cloudflare Turnstile Anti-Bot Getter Trap Evasion...\n");

    const char *html =
        "data:text/html,"
        "<!DOCTYPE html><html><head><script>"
        "  window.traps_triggered = 0;"
        "  window.trap_log = [];"
        "  function recordTrap(name) {"
        "    window.traps_triggered++;"
        "    window.trap_log.push(name);"
        "    const audit = document.getElementById('bot-audit');"
        "    if (audit) {"
        "      audit.setAttribute('data-traps', String(window.traps_triggered));"
        "      audit.setAttribute('data-log', window.trap_log.join(';'));"
        "    }"
        "  }"
        ""
        "  /* 1. Hostile console.debug trap (DataDome inspection vector) */"
        "  const debugTrap = {"
        "    get id() { recordTrap('console.debug.id'); return 'trap_id'; },"
        "    get name() { recordTrap('console.debug.name'); return 'trap_name'; },"
        "    get description() { recordTrap('console.debug.desc'); return 'trap_desc'; },"
        "    get stack() { recordTrap('console.debug.stack'); return 'trap_stack'; },"
        "    toString: function() { recordTrap('console.debug.toString'); return 'trap'; }"
        "  };"
        "  console.debug(debugTrap);"
        ""
        "  /* 2. Hostile console.log trap */"
        "  const logTrap = {"
        "    get length() { recordTrap('console.log.length'); return 1; },"
        "    get constructor() { recordTrap('console.log.constructor'); return Object; },"
        "    valueOf: function() { recordTrap('console.log.valueOf'); return 1; }"
        "  };"
        "  console.log(logTrap);"
        ""
        "  /* 3. Hostile Error.prepareStackTrace trap */"
        "  Object.defineProperty(Error, 'prepareStackTrace', {"
        "    configurable: true,"
        "    enumerable: true,"
        "    get: function() {"
        "      recordTrap('Error.prepareStackTrace.get');"
        "      return function(err, stack) { return 'custom_stack'; };"
        "    },"
        "    set: function() { recordTrap('Error.prepareStackTrace.set'); }"
        "  });"
        ""
        "  /* 4. Hostile window.cdc_* and window.__webdriver_* traps (Cloudflare vector) */"
        "  const hostileProps = ["
        "    'cdc_adoQpoasnfa76pfcZLmcfl_Array',"
        "    'cdc_adoQpoasnfa76pfcZLmcfl_Promise',"
        "    '__webdriver_evaluate',"
        "    '__webdriver_script_fn',"
        "    '__webdriver_script_func',"
        "    '__webdriver_script_function',"
        "    '__selenium_evaluate',"
        "    '__fxdriver_evaluate'"
        "  ];"
        "  for (let i = 0; i < hostileProps.length; i++) {"
        "    const prop = hostileProps[i];"
        "    Object.defineProperty(window, prop, {"
        "      configurable: true,"
        "      get: function() { recordTrap('window.' + prop + '.get'); return undefined; },"
        "      set: function() { recordTrap('window.' + prop + '.set'); }"
        "    });"
        "  }"
        ""
        "  /* 5. Hostile Prototype property getters */"
        "  Object.defineProperty(Object.prototype, '__anti_bot_obj_probe__', {"
        "    configurable: true,"
        "    get: function() { recordTrap('Object.prototype.probe'); return undefined; }"
        "  });"
        "  Object.defineProperty(HTMLInputElement.prototype, '__anti_bot_input_probe__', {"
        "    configurable: true,"
        "    get: function() { recordTrap('HTMLInputElement.prototype.probe'); return undefined; }"
        "  });"
        "  Object.defineProperty(Document.prototype, '__anti_bot_doc_probe__', {"
        "    configurable: true,"
        "    get: function() { recordTrap('Document.prototype.probe'); return undefined; }"
        "  });"
        "  Object.defineProperty(Event.prototype, '__anti_bot_evt_probe__', {"
        "    configurable: true,"
        "    get: function() { recordTrap('Event.prototype.probe'); return undefined; }"
        "  });"
        ""
        "  /* 6. AutomationControlled / navigator.webdriver detection */"
        "  if (navigator.webdriver === true) {"
        "    recordTrap('navigator.webdriver_detected');"
        "  }"
        "</script></head><body>"
        "  <div id='bot-audit' data-traps='0' data-log=''></div>"
        "  <div id='content-box'>Initial_Protected_Content</div>"
        "  <input id='stealth-field' value='seed' />"
        "  <button id='action-btn' onclick='document.getElementById(\"content-box\").textContent = \"ACTION_COMPLETED\";'>Submit</button>"
        "</body></html>";

    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    assert(rc == CDP_SUCCESS);

    /* 1. Perform isolated world evaluation */
    char eval_res[512];
    rc = cdp_pipe_eval_isolated(&session, "adv_stealth_world",
                                "document.getElementById('content-box').textContent",
                                eval_res, sizeof(eval_res));
    assert(rc == CDP_SUCCESS);
    assert(strstr(eval_res, "Initial_Protected_Content") != NULL);

    /* 2. Perform DOM fill via native setter */
    rc = cdp_dom_fill(&session, "#stealth-field", "stealth_value_123");
    assert(rc == CDP_SUCCESS);

    /* 3. Perform DOM click */
    rc = cdp_dom_click(&session, "#action-btn");
    assert(rc == CDP_SUCCESS);

    /* 4. Extract updated text */
    char text_res[128];
    rc = cdp_dom_get_text(&session, "#content-box", text_res, sizeof(text_res));
    assert(rc == CDP_SUCCESS);
    assert(strcmp(text_res, "ACTION_COMPLETED") == 0);

    /* 5. Perform credential injection */
    rc = cdp_pipe_inject_credential(&session, "#stealth-field", "Credential#Alpha@1", false);
    assert(rc == CDP_SUCCESS);

    /* 6. Verify that zero hostile getter traps were triggered */
    char traps_count_str[64];
    rc = cdp_dom_get_attr(&session, "#bot-audit", "data-traps", traps_count_str, sizeof(traps_count_str));
    assert(rc == CDP_SUCCESS);

    char trap_log_str[512];
    rc = cdp_dom_get_attr(&session, "#bot-audit", "data-log", trap_log_str, sizeof(trap_log_str));
    assert(rc == CDP_SUCCESS);

    printf("  • Hostile Traps Triggered: %s (Expected: 0)\n", traps_count_str);
    printf("  • Trap Log: '%s' (Expected: empty)\n", trap_log_str);

    assert(strcmp(traps_count_str, "0") == 0);
    assert(strcmp(trap_log_str, "") == 0);

    cdp_pipe_close(&session);
    printf("  ✓ DataDome & Cloudflare Turnstile Getter Trap Stealth Passed (0 traps fired).\n\n");
}

/**
 * TEST 2: React & Vue Controlled Input Simulation with _valueTracker & Form Validation
 */
static void test_adversarial_react_vue_input(void) {
    printf("[ADVERSARIAL TEST 2] React / Vue 3 Input Simulation with _valueTracker & Form Validation...\n");

    const char *html =
        "data:text/html,"
        "<!DOCTYPE html><html><head><script>"
        "  window.react_state = {"
        "    tracker_calls: 0,"
        "    input_count: 0,"
        "    change_count: 0,"
        "    keydown_count: 0,"
        "    input_val: '',"
        "    change_val: '',"
        "    keydown_key: '',"
        "    keydown_code: '',"
        "    keydown_keyCode: 0,"
        "    validation: 'INITIAL'"
        "  };"
        ""
        "  window.onload = function() {"
        "    const input = document.getElementById('secure-pin');"
        "    const form = document.getElementById('react-auth-form');"
        "    const audit = document.getElementById('react-audit');"
        ""
        "    /* Simulate React's _valueTracker mechanism */"
        "    let internalTrackerVal = input.value;"
        "    input._valueTracker = {"
        "      getValue: function() { return internalTrackerVal; },"
        "      setValue: function(v) {"
        "        internalTrackerVal = '' + v;"
        "        window.react_state.tracker_calls++;"
        "        audit.setAttribute('data-tracker-calls', String(window.react_state.tracker_calls));"
        "      }"
        "    };"
        ""
        "    /* React input synthetic listener */"
        "    input.addEventListener('input', function(e) {"
        "      window.react_state.input_count++;"
        "      window.react_state.input_val = e.target.value;"
        "      if (input._valueTracker) {"
        "        const prev = input._valueTracker.getValue();"
        "        if (e.target.value !== prev) {"
        "          input._valueTracker.setValue(e.target.value);"
        "        }"
        "      }"
        "      audit.setAttribute('data-input-count', String(window.react_state.input_count));"
        "      audit.setAttribute('data-input-val', window.react_state.input_val);"
        "    });"
        ""
        "    /* Change event listener */"
        "    input.addEventListener('change', function(e) {"
        "      window.react_state.change_count++;"
        "      window.react_state.change_val = e.target.value;"
        "      audit.setAttribute('data-change-count', String(window.react_state.change_count));"
        "      audit.setAttribute('data-change-val', window.react_state.change_val);"
        "    });"
        ""
        "    /* Keydown listener */"
        "    input.addEventListener('keydown', function(e) {"
        "      window.react_state.keydown_count++;"
        "      window.react_state.keydown_key = e.key;"
        "      window.react_state.keydown_code = e.code;"
        "      window.react_state.keydown_keyCode = e.keyCode;"
        "      audit.setAttribute('data-keydown-count', String(window.react_state.keydown_count));"
        "      audit.setAttribute('data-keydown-key', e.key);"
        "      audit.setAttribute('data-keydown-code', e.code);"
        "      audit.setAttribute('data-keydown-keycode', String(e.keyCode));"
        "    });"
        ""
        "    /* Form submit validation listener */"
        "    form.addEventListener('submit', function(e) {"
        "      e.preventDefault();"
        "      const val = input.value;"
        "      if (val && val.length >= 8 && val.indexOf('@') >= 0) {"
        "        window.react_state.validation = 'VALID_AND_SUBMITTED';"
        "        audit.setAttribute('data-validation', 'VALID_AND_SUBMITTED');"
        "        audit.setAttribute('data-submitted-val', val);"
        "      } else {"
        "        window.react_state.validation = 'VALIDATION_FAILED';"
        "        audit.setAttribute('data-validation', 'VALIDATION_FAILED');"
        "      }"
        "    });"
        "  };"
        "</script></head><body>"
        "  <form id='react-auth-form'>"
        "    <input id='secure-pin' type='password' value='' />"
        "    <button id='react-submit' type='submit'>Verify</button>"
        "  </form>"
        "  <div id='react-audit'"
        "       data-validation='INITIAL'"
        "       data-tracker-calls='0'"
        "       data-input-count='0'"
        "       data-change-count='0'"
        "       data-keydown-count='0'"
        "       data-input-val=''"
        "       data-change-val=''"
        "       data-submitted-val=''"
        "       data-keydown-key=''"
        "       data-keydown-code=''"
        "       data-keydown-keycode='0'></div>"
        "</body></html>";

    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    assert(rc == CDP_SUCCESS);

    /* Inject complex high-entropy credential with press_enter = true */
    const char *test_secret = "React#BioAuth@2026!";
    rc = cdp_pipe_inject_credential(&session, "#secure-pin", test_secret, true);
    assert(rc == CDP_SUCCESS);

    /* Verify form validation status */
    char validation_status[64];
    rc = cdp_dom_get_attr(&session, "#react-audit", "data-validation", validation_status, sizeof(validation_status));
    assert(rc == CDP_SUCCESS);
    printf("  • Validation Status: %s (Expected: VALID_AND_SUBMITTED)\n", validation_status);
    assert(strcmp(validation_status, "VALID_AND_SUBMITTED") == 0);

    /* Verify input event count & value */
    char input_count[32], input_val[128];
    rc = cdp_dom_get_attr(&session, "#react-audit", "data-input-count", input_count, sizeof(input_count));
    assert(rc == CDP_SUCCESS);
    rc = cdp_dom_get_attr(&session, "#react-audit", "data-input-val", input_val, sizeof(input_val));
    assert(rc == CDP_SUCCESS);
    printf("  • Input Event Count: %s, Value: %s\n", input_count, input_val);
    assert(atoi(input_count) >= 1);
    assert(strcmp(input_val, test_secret) == 0);

    /* Verify change event count & value */
    char change_count[32], change_val[128];
    rc = cdp_dom_get_attr(&session, "#react-audit", "data-change-count", change_count, sizeof(change_count));
    assert(rc == CDP_SUCCESS);
    rc = cdp_dom_get_attr(&session, "#react-audit", "data-change-val", change_val, sizeof(change_val));
    assert(rc == CDP_SUCCESS);
    printf("  • Change Event Count: %s, Value: %s\n", change_count, change_val);
    assert(atoi(change_count) >= 1);
    assert(strcmp(change_val, test_secret) == 0);

    /* Verify keydown event parameters (Enter, keyCode 13) */
    char kd_count[32], kd_key[32], kd_code[32], kd_keycode[32];
    rc = cdp_dom_get_attr(&session, "#react-audit", "data-keydown-count", kd_count, sizeof(kd_count));
    assert(rc == CDP_SUCCESS);
    rc = cdp_dom_get_attr(&session, "#react-audit", "data-keydown-key", kd_key, sizeof(kd_key));
    assert(rc == CDP_SUCCESS);
    rc = cdp_dom_get_attr(&session, "#react-audit", "data-keydown-code", kd_code, sizeof(kd_code));
    assert(rc == CDP_SUCCESS);
    rc = cdp_dom_get_attr(&session, "#react-audit", "data-keydown-keycode", kd_keycode, sizeof(kd_keycode));
    assert(rc == CDP_SUCCESS);

    printf("  • Keydown Count: %s, Key: %s, Code: %s, KeyCode: %s\n",
           kd_count, kd_key, kd_code, kd_keycode);
    assert(atoi(kd_count) >= 1);
    assert(strcmp(kd_key, "Enter") == 0);
    assert(strcmp(kd_code, "Enter") == 0);
    assert(strcmp(kd_keycode, "13") == 0);

    /* Verify submitted value */
    char submitted_val[128];
    rc = cdp_dom_get_attr(&session, "#react-audit", "data-submitted-val", submitted_val, sizeof(submitted_val));
    assert(rc == CDP_SUCCESS);
    assert(strcmp(submitted_val, test_secret) == 0);

    cdp_pipe_close(&session);
    printf("  ✓ React / Vue Input Simulation with _valueTracker Passed.\n\n");
}

/**
 * TEST 3: Asynchronous Condition Awaiting Under Delayed Element Appearance (50ms, 150ms, Timeout)
 */
static void test_adversarial_async_await_delays(void) {
    printf("[ADVERSARIAL TEST 3] Asynchronous Condition Awaiting (50ms & 150ms Delayed Elements & Timeout)...\n");

    const char *html =
        "data:text/html,"
        "<!DOCTYPE html><html><body>"
        "  <div id='container'>waiting_for_delays</div>"
        "  <button id='btn-trigger-50' onclick='setTimeout(() => { const el = document.createElement(\"div\"); el.id = \"delayed-token-50\"; el.textContent = \"AUTH_TOKEN_50MS_RESOLVED\"; document.getElementById(\"container\").appendChild(el); }, 50);'>Trigger 50ms</button>"
        "  <button id='btn-trigger-150' onclick='setTimeout(() => { const el = document.createElement(\"div\"); el.id = \"delayed-token-150\"; el.textContent = \"ORDER_CONFIRM_150MS_RESOLVED\"; document.getElementById(\"container\").appendChild(el); }, 150);'>Trigger 150ms</button>"
        "</body></html>";

    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    assert(rc == CDP_SUCCESS);

    /* 1. Test 50ms delayed element appearance triggered via DOM click */
    uint64_t t0 = get_time_ns();
    rc = cdp_dom_click(&session, "#btn-trigger-50");
    assert(rc == CDP_SUCCESS);

    char res50[128];
    rc = cdp_dom_await_condition(&session, "#delayed-token-50",
                                 "el !== null && el.textContent === 'AUTH_TOKEN_50MS_RESOLVED'",
                                 2000, res50, sizeof(res50));
    uint64_t t1 = get_time_ns();
    double ms_50 = (double)(t1 - t0) / 1e6;

    assert(rc == CDP_SUCCESS);
    assert(strcmp(res50, "AUTH_TOKEN_50MS_RESOLVED") == 0);
    printf("  • 50ms Delayed Condition resolved in %.2f ms (Target: ~50-250ms)\n", ms_50);
    assert(ms_50 >= 45.0 && ms_50 < 500.0);

    /* 2. Test 150ms delayed element appearance triggered via DOM click */
    uint64_t t2 = get_time_ns();
    rc = cdp_dom_click(&session, "#btn-trigger-150");
    assert(rc == CDP_SUCCESS);

    char res150[128];
    rc = cdp_dom_await_condition(&session, "#delayed-token-150",
                                 "el !== null && el.textContent === 'ORDER_CONFIRM_150MS_RESOLVED'",
                                 2000, res150, sizeof(res150));
    uint64_t t3 = get_time_ns();
    double ms_150 = (double)(t3 - t2) / 1e6;

    assert(rc == CDP_SUCCESS);
    assert(strcmp(res150, "ORDER_CONFIRM_150MS_RESOLVED") == 0);
    printf("  • 150ms Delayed Condition resolved in %.2f ms (Target: ~150-450ms)\n", ms_150);
    assert(ms_150 >= 140.0 && ms_150 < 600.0);

    /* 3. Negative Timeout Test on non-existent element with tight 100ms timeout */
    char res_timeout[128];
    uint64_t t4 = get_time_ns();
    rc = cdp_dom_await_condition(&session, "#element-never-exists",
                                 "el !== null",
                                 100, res_timeout, sizeof(res_timeout));
    uint64_t t5 = get_time_ns();
    double ms_to = (double)(t5 - t4) / 1e6;

    printf("  • Timeout probe returned status: %d (%s) in %.2f ms\n",
           rc, cdp_strerror(rc), ms_to);
    assert(rc == CDP_ERR_TIMEOUT);
    assert(ms_to >= 90.0 && ms_to < 500.0);

    cdp_pipe_close(&session);
    printf("  ✓ Asynchronous Condition Awaiting (50ms, 150ms, Timeout) Passed.\n\n");
}

/**
 * TEST 4: Hostile Credential Injection Edge Cases & Error Resilience
 */
static void test_adversarial_credential_edge_cases(void) {
    printf("[ADVERSARIAL TEST 4] Credential Escaping & Error Resilience Edge Cases...\n");

    const char *html =
        "data:text/html,"
        "<!DOCTYPE html><html><body>"
        "  <input id='complex-input' value='' />"
        "  <div id='echo'></div>"
        "  <button id='echo-btn' onclick='document.getElementById(\"echo\").textContent = document.getElementById(\"complex-input\").value;'>Echo</button>"
        "</body></html>";

    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    assert(rc == CDP_SUCCESS);

    /* 1. Hostile credential with double quotes, backslashes, script tags, symbols */
    const char *hostile_cred = "P@ss\"w0rd\\with\ttab<script>alert(1)</script>&symbols_!@$%^&*()";
    rc = cdp_pipe_inject_credential(&session, "#complex-input", hostile_cred, false);
    assert(rc == CDP_SUCCESS);

    /* Echo and extract value */
    rc = cdp_dom_click(&session, "#echo-btn");
    assert(rc == CDP_SUCCESS);

    char extracted_text[512];
    rc = cdp_dom_get_text(&session, "#echo", extracted_text, sizeof(extracted_text));
    assert(rc == CDP_SUCCESS);

    printf("  • Injected:  %s\n", hostile_cred);
    printf("  • Extracted: %s\n", extracted_text);
    assert(strcmp(extracted_text, hostile_cred) == 0);

    /* 2. Resilience: Non-existent selector */
    rc = cdp_pipe_inject_credential(&session, "#missing-selector-999", "secret", false);
    assert(rc == CDP_ERR_ELEMENT_NOT_FOUND);

    /* 3. Verify session remains fully responsive after error */
    char ping_res[128];
    rc = cdp_pipe_eval_isolated(&session, "adv_check", "100 * 2", ping_res, sizeof(ping_res));
    assert(rc == CDP_SUCCESS);
    assert(strstr(ping_res, "200") != NULL);

    cdp_pipe_close(&session);
    printf("  ✓ Credential Escaping & Error Resilience Edge Cases Passed.\n\n");
}

int main(void) {
    printf("=======================================================================\n");
    printf(" STARTING M1 ADVERSARIAL ANTI-BOT STEALTH & DOM VERIFICATION SUITE\n");
    printf("=======================================================================\n\n");

    test_adversarial_anti_bot_traps();
    test_adversarial_react_vue_input();
    test_adversarial_async_await_delays();
    test_adversarial_credential_edge_cases();

    printf("=======================================================================\n");
    printf(" ALL ADVERSARIAL ANTI-BOT STEALTH & DOM TESTS PASSED EMPIRICALLY (100%%)\n");
    printf("=======================================================================\n");
    return 0;
}
