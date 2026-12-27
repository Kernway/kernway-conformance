/*
 * C-only robustness checks for the R2 candidate ABI.
 *
 * The cross-language scenarios cover behavior both implementations can observe.
 * These checks also inject allocation failures, exercise diagnostic buffers and
 * failure detail, and verify ownership and reentry rules through the public
 * header.
 */
#include "kernway.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_RECORDS 64

#define CHECK(condition)                                                                     \
    do {                                                                                     \
        if (!(condition)) {                                                                  \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);            \
            return 1;                                                                        \
        }                                                                                    \
    } while (0)

typedef struct {
    void *base;
    void *ptr;
    size_t size;
    size_t alignment;
} Record;

typedef struct {
    Record records[MAX_RECORDS];
    size_t count;
    size_t calls;
    size_t fail_at;
    size_t live_bytes;
} TestAlloc;

static void *test_alloc(void *user_data, size_t size, size_t alignment)
{
    TestAlloc *alloc = (TestAlloc *)user_data;
    size_t step = sizeof(void *) > alignment ? sizeof(void *) : alignment;
    uintptr_t raw_address;
    uintptr_t aligned_address;
    void *raw;
    void *ptr;

    alloc->calls += 1;
    if (alloc->calls == alloc->fail_at) {
        return NULL;
    }
    if (size == 0 || step < alignment || (step & (step - 1)) != 0 || alloc->count == MAX_RECORDS ||
        size > SIZE_MAX - step - sizeof(void *)) {
        return NULL;
    }
    raw = malloc(size + step + sizeof(void *));
    if (raw == NULL) {
        return NULL;
    }
    raw_address = (uintptr_t)raw + sizeof(void *);
    aligned_address = (raw_address + step - 1) & ~(uintptr_t)(step - 1);
    ptr = (void *)aligned_address;
    ((void **)ptr)[-1] = raw;
    alloc->records[alloc->count].base = raw;
    alloc->records[alloc->count].ptr = ptr;
    alloc->records[alloc->count].size = size;
    alloc->records[alloc->count].alignment = alignment;
    alloc->count += 1;
    alloc->live_bytes += size;
    return ptr;
}

static void test_free(void *user_data, void *ptr, size_t size, size_t alignment)
{
    TestAlloc *alloc = (TestAlloc *)user_data;
    size_t index;

    for (index = 0; index < alloc->count; ++index) {
        if (alloc->records[index].ptr == ptr) {
            break;
        }
    }
    if (index == alloc->count || alloc->records[index].size != size ||
        alloc->records[index].alignment != alignment) {
        fprintf(stderr, "FAIL allocator: unknown or mismatched free\n");
        abort();
    }
    alloc->live_bytes -= alloc->records[index].size;
    free(alloc->records[index].base);
    alloc->records[index] = alloc->records[alloc->count - 1];
    alloc->count -= 1;
}

static kw_allocator allocator_for(TestAlloc *alloc)
{
    kw_allocator allocator;
    allocator.alloc = test_alloc;
    allocator.free = test_free;
    allocator.user_data = alloc;
    return allocator;
}

static kw_plugin_desc empty_desc(kw_start_fn start, void *user_data)
{
    kw_plugin_desc desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    desc.abi_version = KW_ABI_VERSION;
    desc.start = start;
    desc.user_data = user_data;
    return desc;
}

static int test_create_failures(void)
{
    TestAlloc alloc;
    kw_allocator config;
    kw_runtime *runtime;
    static int sentinel;
    kw_status status;

    memset(&alloc, 0, sizeof(alloc));
    config = allocator_for(&alloc);

    runtime = (kw_runtime *)(void *)&sentinel;
    alloc.fail_at = 1;
    status = kw_runtime_create(&config, &runtime);
    CHECK(status == KW_ERR_NO_MEMORY);
    CHECK(runtime == NULL);
    CHECK(alloc.count == 0);

    memset(&alloc, 0, sizeof(alloc));
    config = allocator_for(&alloc);
    runtime = (kw_runtime *)(void *)&sentinel;
    alloc.fail_at = 2;
    status = kw_runtime_create(&config, &runtime);
    CHECK(status == KW_ERR_NO_MEMORY);
    CHECK(runtime == NULL);
    CHECK(alloc.count == 0);
    CHECK(alloc.calls == 2);

    memset(&alloc, 0, sizeof(alloc));
    config = allocator_for(&alloc);
    runtime = NULL;
    status = kw_runtime_create(&config, &runtime);
    CHECK(status == KW_OK);
    CHECK(runtime != NULL);
    CHECK(alloc.count == 2);
    kw_runtime_destroy(runtime);
    CHECK(alloc.count == 0);

    CHECK(kw_runtime_create(NULL, &runtime) == KW_ERR_INVALID_ARGUMENT);
    CHECK(kw_runtime_create(&config, NULL) == KW_ERR_INVALID_ARGUMENT);
    return 0;
}

typedef struct {
    kw_runtime *runtime;
    int start_calls;
    int cleanup_calls;
    kw_status on_stop_result;
    kw_status provide_result;
    kw_status nested_state_status;
    int check_reentry;
} Trace;

static void trace_cleanup(void *user_data, uint32_t tag)
{
    Trace *trace = (Trace *)user_data;
    (void)tag;
    trace->cleanup_calls += 1;
    if (trace->check_reentry) {
        kw_state state = KW_STATE_UNKNOWN;
        trace->nested_state_status = kw_runtime_state(trace->runtime, "x", &state);
    }
}

static kw_status start_cleanup_then_provide(void *user_data, kw_context *context)
{
    Trace *trace = (Trace *)user_data;

    trace->start_calls += 1;
    trace->on_stop_result = kw_context_on_stop(context, trace_cleanup, trace, 7);
    if (trace->on_stop_result != KW_OK) {
        return trace->on_stop_result;
    }
    trace->provide_result = kw_context_provide(context, 1, 5);
    if (trace->provide_result != KW_OK) {
        return trace->provide_result;
    }
    return KW_OK;
}

static int test_install_allocation_points(void)
{
    size_t k;

    for (k = 1; k <= 7; ++k) {
        TestAlloc alloc;
        kw_allocator config;
        kw_runtime *runtime = NULL;
        Trace trace;
        kw_plugin_desc desc;
        kw_install_outcome outcome;
        kw_status status;
        kw_state state = KW_STATE_UNKNOWN;
        kw_reason reason = KW_REASON_NONE;
        size_t baseline;

        memset(&alloc, 0, sizeof(alloc));
        memset(&trace, 0, sizeof(trace));
        memset(&outcome, 0, sizeof(outcome));
        config = allocator_for(&alloc);
        CHECK(kw_runtime_create(&config, &runtime) == KW_OK);
        baseline = alloc.count;
        CHECK(baseline == 2);
        trace.runtime = runtime;
        desc = empty_desc(start_cleanup_then_provide, &trace);
        alloc.fail_at = alloc.calls + k;
        status = kw_runtime_install(runtime, "x", &desc, &outcome);

        printf(
            "alloc-point k=%zu: status=%s state=%s reason=%s start=%d on_stop=%s provide=%s "
            "cleanups=%d live=%zu\n",
            k,
            kw_status_name(status),
            outcome.state == KW_STATE_ACTIVE    ? "active"
            : outcome.state == KW_STATE_FAILED  ? "failed"
            : outcome.state == KW_STATE_PENDING ? "pending"
                                                : "unknown",
            outcome.reason == KW_REASON_START_FAILED ? "start-failed"
            : outcome.reason == KW_REASON_PROMISE_UNMET ? "promise-unmet"
            : outcome.reason == KW_REASON_NO_MEMORY ? "no-memory"
                                                    : "none",
            trace.start_calls,
            kw_status_name(trace.on_stop_result),
            kw_status_name(trace.provide_result),
            trace.cleanup_calls,
            alloc.count);

        if (k <= 2) {
            CHECK(status == KW_ERR_NO_MEMORY);
            CHECK(kw_runtime_state(runtime, "x", &state) == KW_ERR_NOT_FOUND);
            CHECK(trace.start_calls == 0);
            CHECK(trace.cleanup_calls == 0);
            CHECK(alloc.count == baseline);
        } else if (k <= 5) {
            CHECK(status == KW_OK);
            CHECK(outcome.state == KW_STATE_FAILED);
            CHECK(outcome.reason == KW_REASON_NO_MEMORY);
            CHECK(outcome.failure_service == 0);
            CHECK(kw_runtime_state(runtime, "x", &state) == KW_OK);
            CHECK(state == KW_STATE_FAILED);
            CHECK(kw_runtime_failure(runtime, "x", &reason) == KW_OK);
            CHECK(reason == KW_REASON_NO_MEMORY);
            if (k == 3) {
                CHECK(trace.start_calls == 0);
                CHECK(trace.cleanup_calls == 0);
            } else if (k == 4) {
                CHECK(trace.start_calls == 1);
                CHECK(trace.on_stop_result == KW_ERR_NO_MEMORY);
                CHECK(trace.cleanup_calls == 0);
            } else {
                CHECK(trace.start_calls == 1);
                CHECK(trace.on_stop_result == KW_OK);
                CHECK(trace.provide_result == KW_ERR_NO_MEMORY);
                CHECK(trace.cleanup_calls == 1);
            }
        } else {
            CHECK(status == KW_OK);
            CHECK(outcome.state == KW_STATE_ACTIVE);
            CHECK(trace.start_calls == 1);
            CHECK(trace.on_stop_result == KW_OK);
            CHECK(trace.provide_result == KW_OK);
            CHECK(trace.cleanup_calls == 0);
        }

        if (status == KW_OK) {
            CHECK(kw_runtime_remove(runtime, "x") == KW_OK);
            CHECK(kw_runtime_remove(runtime, "x") == KW_ERR_NOT_FOUND);
            if (k == 5 || k >= 6) {
                CHECK(trace.cleanup_calls == 1);
            } else {
                CHECK(trace.cleanup_calls == 0);
            }
        }
        kw_runtime_destroy(runtime);
        CHECK(alloc.count == 0);
    }
    return 0;
}

static int test_declaration_allocation_points(void)
{
    kw_service_id requires[2] = {1, 2};
    kw_service_id promises[2] = {3, 4};
    size_t k;

    for (k = 1; k <= 5; ++k) {
        TestAlloc alloc;
        kw_allocator config;
        kw_runtime *runtime = NULL;
        Trace trace;
        kw_plugin_desc desc;
        kw_install_outcome outcome;
        kw_service_id missing[2] = {0, 0};
        uint32_t missing_count = 0;
        kw_state state = KW_STATE_ACTIVE;
        kw_status status;
        size_t baseline;

        memset(&alloc, 0, sizeof(alloc));
        memset(&trace, 0, sizeof(trace));
        memset(&outcome, 0, sizeof(outcome));
        config = allocator_for(&alloc);
        CHECK(kw_runtime_create(&config, &runtime) == KW_OK);
        baseline = alloc.count;
        trace.runtime = runtime;
        desc = empty_desc(start_cleanup_then_provide, &trace);
        desc.required_services = requires;
        desc.required_services_count = 2;
        desc.promised_services = promises;
        desc.promised_services_count = 2;
        alloc.fail_at = alloc.calls + k;
        status = kw_runtime_install(runtime, "declarations", &desc, &outcome);

        if (k <= 4) {
            CHECK(status == KW_ERR_NO_MEMORY);
            CHECK(trace.start_calls == 0);
            CHECK(trace.cleanup_calls == 0);
            CHECK(alloc.count == baseline);
            CHECK(kw_runtime_state(runtime, "declarations", &state) == KW_ERR_NOT_FOUND);
            CHECK(state == KW_STATE_UNKNOWN);
        } else {
            CHECK(status == KW_OK);
            CHECK(outcome.state == KW_STATE_PENDING);
            CHECK(trace.start_calls == 0);
            CHECK(kw_runtime_missing(runtime, "declarations", missing, 2, &missing_count) == KW_OK);
            CHECK(missing_count == 2);
            CHECK(missing[0] == 1);
            CHECK(missing[1] == 2);
            CHECK(kw_runtime_remove(runtime, "declarations") == KW_OK);
        }
        kw_runtime_destroy(runtime);
        CHECK(alloc.count == 0);
    }
    return 0;
}

static kw_status start_reentrant_check(void *user_data, kw_context *context)
{
    Trace *trace = (Trace *)user_data;
    kw_state state = KW_STATE_UNKNOWN;

    trace->start_calls += 1;
    trace->nested_state_status = kw_runtime_state(trace->runtime, "x", &state);
    if (trace->nested_state_status != KW_ERR_REENTRANT) {
        return KW_ERR_START_FAILED;
    }
    return kw_context_on_stop(context, trace_cleanup, trace, 9);
}

static int test_reentry_and_invalid_calls(void)
{
    TestAlloc alloc;
    kw_allocator config;
    kw_runtime *runtime = NULL;
    Trace trace;
    kw_plugin_desc desc;
    kw_install_outcome outcome;
    kw_state state = KW_STATE_UNKNOWN;

    memset(&alloc, 0, sizeof(alloc));
    memset(&trace, 0, sizeof(trace));
    config = allocator_for(&alloc);
    CHECK(kw_runtime_create(&config, &runtime) == KW_OK);
    trace.runtime = runtime;
    trace.check_reentry = 1;
    desc = empty_desc(start_cleanup_then_provide, &trace);

    CHECK(kw_runtime_install(runtime, "", &desc, &outcome) == KW_ERR_INVALID_ID);
    CHECK(trace.start_calls == 0);
    CHECK(kw_runtime_state(runtime, "", &state) == KW_ERR_NOT_FOUND);
    CHECK(kw_runtime_install(runtime, " \t", &desc, &outcome) == KW_ERR_INVALID_ID);
    desc.struct_size -= 1;
    CHECK(kw_runtime_install(runtime, "bad-shape", &desc, &outcome) == KW_ERR_INVALID_ARGUMENT);
    desc.struct_size += 1;

    desc = empty_desc(start_reentrant_check, &trace);
    CHECK(kw_runtime_install(runtime, "reentry", &desc, &outcome) == KW_OK);
    CHECK(outcome.state == KW_STATE_ACTIVE);
    CHECK(trace.nested_state_status == KW_ERR_REENTRANT);
    CHECK(trace.cleanup_calls == 0);
    CHECK(kw_runtime_remove(runtime, "reentry") == KW_OK);
    CHECK(trace.cleanup_calls == 1);
    CHECK(trace.nested_state_status == KW_ERR_REENTRANT);
    kw_runtime_destroy(runtime);
    CHECK(alloc.count == 0);
    return 0;
}

static kw_status start_pending(void *user_data, kw_context *context)
{
    (void)user_data;
    (void)context;
    return KW_OK;
}

static int test_churn_retains_bounded_storage(void)
{
    TestAlloc alloc;
    kw_allocator config;
    kw_runtime *runtime = NULL;
    kw_plugin_desc desc;
    kw_install_outcome outcome;
    size_t created_bytes;
    size_t removed_bytes = 0;
    size_t cycle;

    memset(&alloc, 0, sizeof(alloc));
    config = allocator_for(&alloc);
    CHECK(kw_runtime_create(&config, &runtime) == KW_OK);
    created_bytes = alloc.live_bytes;
    desc = empty_desc(start_pending, NULL);

    for (cycle = 1; cycle <= 4096; ++cycle) {
        CHECK(kw_runtime_install(runtime, "one", &desc, &outcome) == KW_OK);
        CHECK(outcome.state == KW_STATE_ACTIVE);
        CHECK(kw_runtime_remove(runtime, "one") == KW_OK);
        if (cycle == 1) {
            removed_bytes = alloc.live_bytes;
        }
        CHECK(alloc.live_bytes == removed_bytes);
    }
    printf(
        "churn: created_bytes=%zu bytes_after_each_remove=%zu cycles=4096\n",
        created_bytes,
        removed_bytes);

    CHECK(kw_runtime_clear(runtime) == KW_OK);
    CHECK(alloc.live_bytes == created_bytes);
    kw_runtime_destroy(runtime);
    CHECK(alloc.live_bytes == 0);
    return 0;
}

static kw_status start_provide1(void *user_data, kw_context *context)
{
    (void)user_data;
    return kw_context_provide(context, 1, 11);
}

static kw_status start_provide2(void *user_data, kw_context *context)
{
    (void)user_data;
    return kw_context_provide(context, 2, 22);
}

static kw_status start_provide3(void *user_data, kw_context *context)
{
    (void)user_data;
    return kw_context_provide(context, 3, 33);
}

static kw_status start_provide8(void *user_data, kw_context *context)
{
    (void)user_data;
    return kw_context_provide(context, 8, 88);
}

static int test_diagnostics_buffers_and_oom(void)
{
    TestAlloc alloc;
    kw_allocator config;
    kw_runtime *runtime = NULL;
    kw_plugin_desc desc;
    kw_install_outcome outcome;
    kw_service_id required[1];
    kw_service_id promised[1];
    kw_waiting_info info;
    kw_service_id service = 0;
    uint32_t provider_count = 0;
    uint32_t cycle_count = 0;
    const char *provider_id = NULL;
    const char *cycle[4];
    kw_failure_info failure;
    kw_status status;
    size_t live_before;
    size_t k;
    int saw_success = 0;

    memset(&alloc, 0, sizeof(alloc));
    config = allocator_for(&alloc);
    CHECK(kw_runtime_create(&config, &runtime) == KW_OK);

    promised[0] = 8;
    desc = empty_desc(start_provide8, NULL);
    desc.promised_services = promised;
    desc.promised_services_count = 1;
    CHECK(kw_runtime_install(runtime, "solo", &desc, &outcome) == KW_OK);
    CHECK(outcome.state == KW_STATE_ACTIVE);

    required[0] = 2;
    promised[0] = 1;
    desc = empty_desc(start_provide1, NULL);
    desc.required_services = required;
    desc.required_services_count = 1;
    desc.promised_services = promised;
    desc.promised_services_count = 1;
    CHECK(kw_runtime_install(runtime, "root", &desc, &outcome) == KW_OK);
    CHECK(outcome.state == KW_STATE_PENDING);

    required[0] = 3;
    promised[0] = 2;
    desc = empty_desc(start_provide2, NULL);
    desc.required_services = required;
    desc.required_services_count = 1;
    desc.promised_services = promised;
    desc.promised_services_count = 1;
    CHECK(kw_runtime_install(runtime, "b", &desc, &outcome) == KW_OK);
    CHECK(outcome.state == KW_STATE_PENDING);

    required[0] = 1;
    promised[0] = 3;
    desc = empty_desc(start_provide3, NULL);
    desc.required_services = required;
    desc.required_services_count = 1;
    desc.promised_services = promised;
    desc.promised_services_count = 1;
    CHECK(kw_runtime_install(runtime, "c", &desc, &outcome) == KW_OK);
    CHECK(outcome.state == KW_STATE_PENDING);

    memset(&info, 0x5a, sizeof(info));
    CHECK(kw_runtime_diagnose(runtime, "root", &info) == KW_OK);
    CHECK(info.missing_count == 1);
    CHECK(info.cycle_length == 4);

    CHECK(kw_runtime_diagnose_missing(runtime, "root", 0, &service, &provider_count) == KW_OK);
    CHECK(service == 2);
    CHECK(provider_count == 1);
    CHECK(kw_runtime_diagnose_provider(runtime, "root", 0, 0, &provider_id) == KW_OK);
    CHECK(provider_id != NULL);
    CHECK(strcmp(provider_id, "b") == 0);
    provider_id = "sentinel";
    CHECK(kw_runtime_diagnose_provider(runtime, "root", 0, 1, &provider_id) == KW_ERR_NOT_FOUND);
    CHECK(provider_id == NULL);
    service = 99;
    provider_count = 99;
    CHECK(kw_runtime_diagnose_missing(runtime, "root", 1, &service, &provider_count) ==
          KW_ERR_NOT_FOUND);
    CHECK(service == 0);
    CHECK(provider_count == 0);

    cycle[0] = "untouched";
    cycle_count = 99;
    CHECK(kw_runtime_diagnose_cycle(runtime, "root", NULL, 0, &cycle_count) ==
          KW_ERR_BUFFER_TOO_SMALL);
    CHECK(cycle_count == 4);
    cycle_count = 99;
    CHECK(kw_runtime_diagnose_cycle(runtime, "root", cycle, 3, &cycle_count) ==
          KW_ERR_BUFFER_TOO_SMALL);
    CHECK(cycle_count == 4);
    CHECK(strcmp(cycle[0], "untouched") == 0);
    CHECK(kw_runtime_diagnose_cycle(runtime, "root", cycle, 4, &cycle_count) == KW_OK);
    CHECK(cycle_count == 4);
    CHECK(strcmp(cycle[0], "root") == 0);
    CHECK(strcmp(cycle[1], "b") == 0);
    CHECK(strcmp(cycle[2], "c") == 0);
    CHECK(strcmp(cycle[3], "root") == 0);

    memset(&info, 0x5a, sizeof(info));
    CHECK(kw_runtime_diagnose(runtime, "solo", &info) == KW_ERR_NOT_FOUND);
    CHECK(info.missing_count == 0 && info.cycle_length == 0);
    memset(&info, 0x5a, sizeof(info));
    CHECK(kw_runtime_diagnose(runtime, "absent", &info) == KW_ERR_NOT_FOUND);
    CHECK(info.missing_count == 0 && info.cycle_length == 0);
    CHECK(kw_runtime_diagnose_missing(runtime, "solo", 0, &service, &provider_count) ==
          KW_ERR_NOT_FOUND);
    CHECK(kw_runtime_diagnose_cycle(runtime, "solo", cycle, 4, &cycle_count) ==
          KW_ERR_NOT_FOUND);
    CHECK(cycle_count == 0);

    memset(&failure, 0x5a, sizeof(failure));
    CHECK(kw_runtime_failure_info(runtime, "solo", &failure) == KW_OK);
    CHECK(failure.reason == KW_REASON_NONE && failure.service == 0);
    memset(&failure, 0x5a, sizeof(failure));
    CHECK(kw_runtime_failure_info(runtime, "absent", &failure) == KW_ERR_NOT_FOUND);
    CHECK(failure.reason == KW_REASON_NONE && failure.service == 0);

    live_before = alloc.live_bytes;
    for (k = 1; k <= 8; ++k) {
        alloc.fail_at = alloc.calls + k;
        memset(&info, 0x5a, sizeof(info));
        status = kw_runtime_diagnose(runtime, "root", &info);
        alloc.fail_at = 0;
        CHECK(alloc.live_bytes == live_before);
        if (status == KW_ERR_NO_MEMORY) {
            CHECK(info.missing_count == 0 && info.cycle_length == 0);
            CHECK(kw_runtime_diagnose(runtime, "root", &info) == KW_OK);
            CHECK(info.missing_count == 1 && info.cycle_length == 4);
        } else {
            CHECK(status == KW_OK);
            CHECK(info.missing_count == 1 && info.cycle_length == 4);
            saw_success = 1;
            break;
        }
    }
    CHECK(saw_success);

    alloc.fail_at = alloc.calls + 1;
    cycle_count = 77;
    CHECK(kw_runtime_diagnose_cycle(runtime, "root", cycle, 4, &cycle_count) ==
          KW_ERR_NO_MEMORY);
    alloc.fail_at = 0;
    CHECK(cycle_count == 0);
    CHECK(alloc.live_bytes == live_before);
    CHECK(kw_runtime_diagnose_cycle(runtime, "root", cycle, 4, &cycle_count) == KW_OK);
    CHECK(cycle_count == 4);

    kw_runtime_destroy(runtime);
    CHECK(alloc.count == 0);
    CHECK(alloc.live_bytes == 0);
    return 0;
}

static kw_status start_return_missing(void *user_data, kw_context *context)
{
    (void)user_data;
    (void)context;
    return KW_ERR_MISSING_SERVICE;
}

static int test_declaration_dedup_and_failure_info(void)
{
    TestAlloc alloc;
    kw_allocator config;
    kw_runtime *runtime = NULL;
    kw_plugin_desc desc;
    kw_install_outcome outcome;
    kw_service_id required[2] = {2, 2};
    kw_service_id promised[2] = {1, 1};
    kw_waiting_info info;
    kw_service_id service = 0;
    uint32_t provider_count = 0;
    const char *provider = NULL;
    kw_failure_info failure = {KW_REASON_NONE, 0};
    kw_reason reason = KW_REASON_NONE;

    memset(&alloc, 0, sizeof(alloc));
    config = allocator_for(&alloc);
    CHECK(kw_runtime_create(&config, &runtime) == KW_OK);

    desc = empty_desc(start_provide1, NULL);
    desc.required_services = required;
    desc.required_services_count = 2;
    desc.promised_services = promised;
    desc.promised_services_count = 2;
    CHECK(kw_runtime_install(runtime, "dup", &desc, &outcome) == KW_OK);
    CHECK(outcome.state == KW_STATE_PENDING);
    CHECK(outcome.reason == KW_REASON_NONE);
    CHECK(outcome.failure_service == 0);
    CHECK(kw_runtime_diagnose(runtime, "dup", &info) == KW_OK);
    CHECK(info.missing_count == 1);
    CHECK(kw_runtime_diagnose_missing(runtime, "dup", 0, &service, &provider_count) == KW_OK);
    CHECK(service == 2);
    CHECK(provider_count == 0);

    required[0] = 1;
    desc = empty_desc(start_pending, NULL);
    desc.required_services = required;
    desc.required_services_count = 1;
    CHECK(kw_runtime_install(runtime, "need1", &desc, &outcome) == KW_OK);
    CHECK(outcome.state == KW_STATE_PENDING);
    CHECK(kw_runtime_diagnose_missing(runtime, "need1", 0, &service, &provider_count) == KW_OK);
    CHECK(service == 1);
    CHECK(provider_count == 1);
    CHECK(kw_runtime_diagnose_provider(runtime, "need1", 0, 0, &provider) == KW_OK);
    CHECK(provider != NULL && strcmp(provider, "dup") == 0);
    CHECK(kw_runtime_remove(runtime, "need1") == KW_OK);
    CHECK(kw_runtime_remove(runtime, "dup") == KW_OK);

    desc = empty_desc(start_return_missing, NULL);
    memset(&outcome, 0x5a, sizeof(outcome));
    CHECK(kw_runtime_install(runtime, "missing-category", &desc, &outcome) == KW_OK);
    CHECK(outcome.state == KW_STATE_FAILED);
    CHECK(outcome.reason == KW_REASON_MISSING_SERVICE);
    CHECK(outcome.failure_service == 0);
    memset(&failure, 0x5a, sizeof(failure));
    CHECK(kw_runtime_failure_info(runtime, "missing-category", &failure) == KW_OK);
    CHECK(failure.reason == KW_REASON_MISSING_SERVICE);
    CHECK(failure.service == 0);
    CHECK(kw_runtime_failure(runtime, "missing-category", &reason) == KW_OK);
    CHECK(reason == KW_REASON_MISSING_SERVICE);
    CHECK(kw_runtime_remove(runtime, "missing-category") == KW_OK);

    kw_runtime_destroy(runtime);
    CHECK(alloc.count == 0);
    CHECK(alloc.live_bytes == 0);
    return 0;
}

static int test_missing_buffers(void)
{
    TestAlloc alloc;
    kw_allocator config;
    kw_runtime *runtime = NULL;
    kw_plugin_desc desc;
    kw_install_outcome outcome;
    kw_service_id required = 1;
    kw_service_id output[1] = {0};
    uint32_t count = 99;
    uint32_t value = 0;
    const char *provider = "not-cleared";
    kw_status status;

    memset(&alloc, 0, sizeof(alloc));
    config = allocator_for(&alloc);
    CHECK(kw_runtime_create(&config, &runtime) == KW_OK);
    desc = empty_desc(start_pending, NULL);
    desc.required_services = &required;
    desc.required_services_count = 1;
    CHECK(kw_runtime_install(runtime, "waiting", &desc, &outcome) == KW_OK);
    CHECK(outcome.state == KW_STATE_PENDING);

    status = kw_runtime_missing(runtime, "waiting", NULL, 0, &count);
    CHECK(status == KW_ERR_BUFFER_TOO_SMALL);
    CHECK(count == 1);
    count = 0;
    status = kw_runtime_missing(runtime, "waiting", output, 1, &count);
    CHECK(status == KW_OK);
    CHECK(count == 1);
    CHECK(output[0] == 1);
    CHECK(kw_runtime_provider(runtime, 1, &provider) == KW_OK);
    CHECK(provider == NULL);
    CHECK(kw_runtime_service(runtime, 1, &value) == KW_ERR_NOT_FOUND);
    CHECK(kw_runtime_clear(runtime) == KW_OK);
    CHECK(kw_runtime_clear(runtime) == KW_OK);
    kw_runtime_destroy(runtime);
    kw_runtime_destroy(NULL);
    CHECK(alloc.count == 0);
    return 0;
}

int main(void)
{
    if (test_create_failures() != 0 || test_install_allocation_points() != 0 ||
        test_declaration_allocation_points() != 0 || test_reentry_and_invalid_calls() != 0 ||
        test_churn_retains_bounded_storage() != 0 || test_diagnostics_buffers_and_oom() != 0 ||
        test_declaration_dedup_and_failure_info() != 0 || test_missing_buffers() != 0) {
        return 1;
    }
    puts("PASS C ABI allocation, diagnostics, ownership, reentry, and buffer checks");
    return 0;
}
