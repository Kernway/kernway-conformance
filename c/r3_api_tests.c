/*
 * C-only robustness checks for the R3 managed ABI extension.
 *
 * The shared T01-T10 scenarios compare observable behavior with Safe Rust.
 * These checks additionally inject allocation failures, exercise C argument
 * and ownership boundaries, reentry from policy and target callbacks, identity
 * exhaustion, and bounded handle churn through the public header only.
 */
#include "kernway.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_RECORDS 256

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

static int ref_is_zero(const kw_call_ref *ref)
{
    size_t index;
    const uint8_t *bytes = (const uint8_t *)ref;
    for (index = 0; index < sizeof(*ref); ++index) {
        if (bytes[index] != 0) {
            return 0;
        }
    }
    return 1;
}

static int bytes_are(const uint8_t *buffer, size_t length, uint8_t value)
{
    size_t index;
    for (index = 0; index < length; ++index) {
        if (buffer[index] != value) {
            return 0;
        }
    }
    return 1;
}

typedef struct Fixture {
    kw_runtime *runtime;
    int start_calls;
    int cleanup_calls;
    int target_calls;
    int policy_calls;
    int policy_mode;
    int try_reenter_policy;
    int try_reenter_target;
    kw_status nested_policy_status;
    kw_status nested_target_status;
    int register_operation;
    int register_cleanup;
} Fixture;

static void fixture_cleanup(void *user_data, uint32_t tag)
{
    Fixture *fixture = (Fixture *)user_data;
    (void)tag;
    fixture->cleanup_calls += 1;
}

static kw_status operation_chunks(void *user_data, const uint8_t *input, size_t input_len, kw_result *output)
{
    Fixture *fixture = (Fixture *)user_data;
    kw_status status;

    (void)input;
    (void)input_len;
    fixture->target_calls += 1;
    if (fixture->try_reenter_target && fixture->nested_target_status == KW_OK) {
        kw_state state = KW_STATE_UNKNOWN;
        fixture->nested_target_status = kw_runtime_state(fixture->runtime, "x", &state);
    }
    status = kw_result_append(output, (const uint8_t *)"ab", 2);
    if (status != KW_OK) {
        return status;
    }
    return kw_result_append(output, (const uint8_t *)"cdef", 4);
}

static kw_policy_decision fixture_policy(void *user_data, const kw_policy_request *request)
{
    Fixture *fixture = (Fixture *)user_data;

    (void)request;
    fixture->policy_calls += 1;
    if (fixture->try_reenter_policy && fixture->nested_policy_status == KW_OK) {
        kw_state state = KW_STATE_UNKNOWN;
        fixture->nested_policy_status = kw_runtime_state(fixture->runtime, "x", &state);
    }
    switch (fixture->policy_mode) {
    case 1:
        return KW_POLICY_ALLOW;
    case 2:
        return KW_POLICY_DENY;
    case 3:
        return KW_POLICY_ERROR;
    default:
        return KW_POLICY_DENY;
    }
}

static kw_status start_basic(void *user_data, kw_context *context)
{
    Fixture *fixture = (Fixture *)user_data;
    kw_status status;

    fixture->start_calls += 1;
    status = kw_context_provide(context, 1, 10);
    if (status != KW_OK) {
        return status;
    }
    if (fixture->register_operation) {
        status = kw_context_operation(context, 1, 1, operation_chunks, fixture);
        if (status != KW_OK) {
            return status;
        }
    }
    if (fixture->register_cleanup) {
        kw_context_on_stop(context, fixture_cleanup, fixture, 9);
    }
    return KW_OK;
}

static kw_status start_service2(void *user_data, kw_context *context)
{
    Fixture *fixture = (Fixture *)user_data;
    fixture->start_calls += 1;
    return kw_context_provide(context, 2, 20);
}

static kw_status create_runtime(
    TestAlloc *alloc,
    const kw_identity_config *identity,
    kw_runtime **runtime)
{
    kw_allocator config = allocator_for(alloc);
    if (identity == NULL) {
        return kw_runtime_create(&config, runtime);
    }
    return kw_runtime_create_ex(&config, identity, runtime);
}

static int install_fixture(kw_runtime *runtime, const char *name, Fixture *fixture)
{
    kw_plugin_desc desc = empty_desc(start_basic, fixture);
    kw_install_outcome outcome;
    memset(&outcome, 0, sizeof(outcome));
    return kw_runtime_install(runtime, name, &desc, &outcome) == KW_OK &&
           outcome.state == KW_STATE_ACTIVE;
}

static int test_create_ex_validation(void)
{
    TestAlloc alloc;
    kw_allocator config;
    kw_identity_config identity;
    kw_runtime *runtime = NULL;
    kw_identity_config valid;

    memset(&alloc, 0, sizeof(alloc));
    config = allocator_for(&alloc);
    memset(&identity, 0, sizeof(identity));
    identity.struct_size = sizeof(identity);
    identity.api_version = KW_MANAGED_API_VERSION;
    identity.next_instance_id = 1;
    identity.next_activation_id = 1;
    identity.next_handle_id = 1;

    CHECK(kw_runtime_create_ex(&config, NULL, &runtime) == KW_ERR_INVALID_ARGUMENT);
    CHECK(runtime == NULL);
    CHECK(kw_runtime_create_ex(NULL, &identity, &runtime) == KW_ERR_INVALID_ARGUMENT);
    CHECK(kw_runtime_create_ex(&config, &identity, NULL) == KW_ERR_INVALID_ARGUMENT);
    identity.struct_size -= 1;
    CHECK(kw_runtime_create_ex(&config, &identity, &runtime) == KW_ERR_INVALID_ARGUMENT);
    CHECK(runtime == NULL);
    identity.struct_size += 1;
    identity.api_version += 1;
    CHECK(kw_runtime_create_ex(&config, &identity, &runtime) == KW_ERR_INVALID_ARGUMENT);
    identity.api_version -= 1;
    identity.next_handle_id = 0;
    CHECK(kw_runtime_create_ex(&config, &identity, &runtime) == KW_ERR_INVALID_ARGUMENT);
    CHECK(alloc.count == 0);
    identity.next_handle_id = 1;

    alloc.fail_at = 1;
    CHECK(kw_runtime_create_ex(&config, &identity, &runtime) == KW_ERR_NO_MEMORY);
    CHECK(runtime == NULL && alloc.count == 0);
    alloc.fail_at = 2;
    CHECK(kw_runtime_create_ex(&config, &identity, &runtime) == KW_ERR_NO_MEMORY);
    CHECK(runtime == NULL && alloc.count == 0);
    alloc.fail_at = 0;
    valid = identity;
    CHECK(kw_runtime_create_ex(&config, &valid, &runtime) == KW_OK);
    CHECK(runtime != NULL);
    kw_runtime_destroy(runtime);
    CHECK(alloc.count == 0);
    return 0;
}

static int test_identity_exhaustion(void)
{
    TestAlloc alloc;
    Fixture fixture;
    Fixture second;
    kw_runtime *runtime = NULL;
    kw_identity_config identity;
    kw_instance_identity info;
    kw_plugin_desc desc;
    kw_install_outcome outcome;
    kw_call_ref ref = {0};
    uint8_t output[16];

    memset(&alloc, 0, sizeof(alloc));
    memset(&fixture, 0, sizeof(fixture));
    memset(&second, 0, sizeof(second));
    fixture.policy_mode = 1;
    fixture.register_operation = 1;
    second.policy_mode = 1;
    fixture.register_cleanup = 1;
    memset(&identity, 0, sizeof(identity));
    identity.struct_size = sizeof(identity);
    identity.api_version = KW_MANAGED_API_VERSION;
    identity.next_instance_id = UINT64_MAX;
    identity.next_activation_id = 1;
    identity.next_handle_id = 1;
    CHECK(create_runtime(&alloc, &identity, &runtime) == KW_OK);
    fixture.runtime = runtime;
    second.runtime = runtime;
    CHECK(kw_runtime_set_policy(runtime, fixture_policy, &fixture) == KW_OK);
    CHECK(install_fixture(runtime, "first", &fixture));
    CHECK(kw_runtime_identity(runtime, "first", &info) == KW_OK);
    CHECK(info.instance_id == UINT64_MAX && info.activation_id == 1);
    desc = empty_desc(start_service2, &second);
    memset(&outcome, 0, sizeof(outcome));
    CHECK(kw_runtime_install(runtime, "second", &desc, &outcome) == KW_ERR_IDENTITY_EXHAUSTED);
    CHECK(outcome.state == KW_STATE_UNKNOWN && outcome.reason == KW_REASON_NONE);
    CHECK(kw_runtime_state(runtime, "second", &outcome.state) == KW_ERR_NOT_FOUND);
    CHECK(kw_runtime_acquire(runtime, 1, "first", 1, 1, &ref) == KW_OK);
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &(size_t){0}) == KW_OK);
    CHECK(memcmp(output, "abcdef", 6) == 0);
    kw_runtime_revoke_all(runtime);
    kw_runtime_destroy(runtime);
    CHECK(alloc.count == 0);
    CHECK(fixture.cleanup_calls == 1);

    /* Activation identity exhaustion is a diagnosed failed activation. */
    memset(&alloc, 0, sizeof(alloc));
    memset(&fixture, 0, sizeof(fixture));
    memset(&second, 0, sizeof(second));
    fixture.policy_mode = 1;
    fixture.register_operation = 1;
    second.policy_mode = 1;
    identity.next_instance_id = 1;
    identity.next_activation_id = UINT64_MAX;
    identity.next_handle_id = 1;
    CHECK(create_runtime(&alloc, &identity, &runtime) == KW_OK);
    fixture.runtime = runtime;
    second.runtime = runtime;
    CHECK(kw_runtime_set_policy(runtime, fixture_policy, &fixture) == KW_OK);
    CHECK(install_fixture(runtime, "first", &fixture));
    CHECK(kw_runtime_identity(runtime, "first", &info) == KW_OK);
    CHECK(info.activation_id == UINT64_MAX);
    desc = empty_desc(start_service2, &second);
    memset(&outcome, 0, sizeof(outcome));
    CHECK(kw_runtime_install(runtime, "second", &desc, &outcome) == KW_OK);
    CHECK(outcome.state == KW_STATE_FAILED);
    CHECK(outcome.reason == KW_REASON_IDENTITY_EXHAUSTED && outcome.failure_service == 0);
    CHECK(second.start_calls == 0);
    CHECK(kw_runtime_identity(runtime, "second", &info) == KW_OK);
    CHECK(info.instance_id == 2 && info.activation_id == 0);
    CHECK(kw_runtime_acquire(runtime, 1, "second", 2, 1, &ref) == KW_ERR_NOT_FOUND);
    CHECK(ref_is_zero(&ref));
    CHECK(kw_runtime_acquire(runtime, 1, "first", 1, 1, &ref) == KW_OK);
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &(size_t){0}) == KW_OK);
    kw_runtime_destroy(runtime);
    CHECK(alloc.count == 0);

    /* Handle identity exhaustion never wraps to reuse an earlier reference. */
    memset(&alloc, 0, sizeof(alloc));
    memset(&fixture, 0, sizeof(fixture));
    fixture.policy_mode = 1;
    fixture.register_operation = 1;
    identity.next_instance_id = 1;
    identity.next_activation_id = 1;
    identity.next_handle_id = UINT64_MAX;
    CHECK(create_runtime(&alloc, &identity, &runtime) == KW_OK);
    fixture.runtime = runtime;
    CHECK(kw_runtime_set_policy(runtime, fixture_policy, &fixture) == KW_OK);
    CHECK(install_fixture(runtime, "first", &fixture));
    CHECK(kw_runtime_acquire(runtime, 1, "first", 1, 1, &ref) == KW_OK);
    {
        kw_call_ref exhausted;
        memset(&exhausted, 0x5a, sizeof(exhausted));
        CHECK(kw_runtime_acquire(runtime, 1, "first", 1, 1, &exhausted) == KW_ERR_IDENTITY_EXHAUSTED);
        CHECK(ref_is_zero(&exhausted));
    }
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &(size_t){0}) == KW_OK);
    CHECK(kw_runtime_release(runtime, &ref, 1) == KW_OK);
    {
        kw_call_ref exhausted;
        CHECK(kw_runtime_acquire(runtime, 1, "first", 1, 1, &exhausted) == KW_ERR_IDENTITY_EXHAUSTED);
        CHECK(ref_is_zero(&exhausted));
    }
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &(size_t){0}) ==
          KW_ERR_STALE_REFERENCE);
    kw_runtime_destroy(runtime);
    CHECK(alloc.count == 0);
    return 0;
}

static int test_managed_boundaries(void)
{
    TestAlloc alloc;
    Fixture fixture;
    Fixture other_fixture;
    kw_runtime *runtime = NULL;
    kw_runtime *other = NULL;
    kw_identity_config identity;
    kw_call_ref ref = {0};
    kw_call_ref other_ref = {0};
    kw_call_ref forged;
    kw_instance_identity info;
    uint8_t output[32];
    uint8_t untouched[24];
    uint8_t empty_ref[sizeof(kw_call_ref)];
    size_t written = 0;

    memset(&alloc, 0, sizeof(alloc));
    memset(&fixture, 0, sizeof(fixture));
    memset(&other_fixture, 0, sizeof(other_fixture));
    fixture.policy_mode = 1;
    fixture.register_operation = 1;
    fixture.register_cleanup = 1;
    fixture.try_reenter_policy = 1;
    fixture.try_reenter_target = 1;
    fixture.nested_policy_status = KW_OK;
    fixture.nested_target_status = KW_OK;
    other_fixture.policy_mode = 1;
    other_fixture.register_operation = 1;
    memset(&identity, 0, sizeof(identity));
    identity.struct_size = sizeof(identity);
    identity.api_version = KW_MANAGED_API_VERSION;
    identity.next_instance_id = 1;
    identity.next_activation_id = 1;
    identity.next_handle_id = 1;

    CHECK(create_runtime(&alloc, NULL, &runtime) == KW_OK);
    fixture.runtime = runtime;
    CHECK(kw_runtime_set_policy(runtime, fixture_policy, &fixture) == KW_OK);
    CHECK(install_fixture(runtime, "x", &fixture));
    CHECK(kw_runtime_identity(runtime, "x", &info) == KW_OK);
    CHECK(info.instance_id == 1 && info.activation_id == 1);
    CHECK(kw_runtime_identity(runtime, "absent", &info) == KW_ERR_NOT_FOUND);
    CHECK(info.instance_id == 0 && info.activation_id == 0);
    CHECK(fixture.start_calls == 1 && fixture.policy_calls == 0);

    /* Invalid arguments and all-zero/forged values are rejected safely. */
    memset(empty_ref, 0, sizeof(empty_ref));
    CHECK(kw_runtime_acquire(runtime, 0, "x", 1, 1, &ref) == KW_ERR_INVALID_ARGUMENT);
    CHECK(ref_is_zero(&ref));
    CHECK(kw_runtime_acquire(runtime, 1, "x", 0, 1, &ref) == KW_ERR_INVALID_ARGUMENT);
    CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 0, &ref) == KW_ERR_INVALID_ARGUMENT);
    CHECK(kw_runtime_acquire(runtime, 1, "x", 2, 1, &ref) == KW_ERR_NOT_FOUND);
    CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 2, &ref) == KW_ERR_NOT_FOUND);
    CHECK(kw_runtime_acquire(runtime, 1, "absent", 1, 1, &ref) == KW_ERR_NOT_FOUND);
    CHECK(ref_is_zero(&ref));
    CHECK(kw_runtime_call(runtime, (const kw_call_ref *)empty_ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_STALE_REFERENCE);
    CHECK(written == 0);
    CHECK(kw_runtime_call(runtime, NULL, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_INVALID_ARGUMENT);
    CHECK(kw_runtime_release(runtime, (const kw_call_ref *)empty_ref, 1) == KW_ERR_STALE_REFERENCE);

    fixture.try_reenter_policy = 0;
    CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 1, &ref) == KW_OK);
    CHECK(!ref_is_zero(&ref));
    CHECK(fixture.policy_calls == 1);
    CHECK(fixture.target_calls == 0);

    /* Policy reentry and target reentry are diagnosed; target still runs. */
    fixture.try_reenter_policy = 1;
    fixture.try_reenter_target = 1;
    memset(output, 0, sizeof(output));
    written = 0;
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, (const uint8_t *)"in", 2, output, sizeof(output), &written) == KW_OK);
    CHECK(written == 6 && memcmp(output, "abcdef", 6) == 0);
    CHECK(fixture.nested_policy_status == KW_ERR_REENTRANT);
    CHECK(fixture.nested_target_status == KW_ERR_REENTRANT);
    CHECK(fixture.policy_calls == 2 && fixture.target_calls == 1);

    /* Bounded output, staged copy, and no target rerun on fetch retries. */
    memset(untouched, 0xA5, sizeof(untouched));
    written = 99;
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, (const uint8_t *)"in", 2, untouched, 2, &written) ==
          KW_ERR_BUFFER_TOO_SMALL);
    CHECK(written == 6);
    CHECK(bytes_are(untouched, sizeof(untouched), 0xA5));
    CHECK(fixture.target_calls == 2);
    written = 99;
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_OUTPUT_PENDING);
    CHECK(written == 0 && fixture.target_calls == 2);
    written = 99;
    CHECK(kw_runtime_output_copy(runtime, &ref, 1, untouched, 2, &written) == KW_ERR_BUFFER_TOO_SMALL);
    CHECK(written == 6 && bytes_are(untouched, sizeof(untouched), 0xA5));
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_OUTPUT_PENDING);
    CHECK(fixture.target_calls == 2);
    written = 0;
    CHECK(kw_runtime_output_copy(runtime, &ref, 1, output, sizeof(output), &written) == KW_OK);
    CHECK(written == 6 && memcmp(output, "abcdef", 6) == 0);
    CHECK(kw_runtime_output_copy(runtime, &ref, 1, output, sizeof(output), &written) == KW_OK);
    CHECK(fixture.target_calls == 2);
    CHECK(kw_runtime_output_release(runtime, &ref, 1) == KW_OK);
    CHECK(kw_runtime_output_release(runtime, &ref, 1) == KW_ERR_NOT_FOUND);
    CHECK(kw_runtime_output_copy(runtime, &ref, 1, output, sizeof(output), &written) == KW_ERR_NOT_FOUND);
    CHECK(written == 0);
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) == KW_OK);
    CHECK(written == 6 && fixture.target_calls == 3);

    /* Binding, caller and argument validation precede the target. */
    written = 99;
    CHECK(kw_runtime_call(runtime, &ref, 2, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_CALLER_MISMATCH);
    CHECK(written == 0);
    CHECK(kw_runtime_call(runtime, &ref, 1, 2, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_BINDING_MISMATCH);
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 2, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_BINDING_MISMATCH);
    CHECK(kw_runtime_call(runtime, &ref, 0, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_INVALID_ARGUMENT);
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, (const uint8_t *)"x", 1, NULL, 4, &written) ==
          KW_ERR_INVALID_ARGUMENT);
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 1, output, sizeof(output), &written) ==
          KW_ERR_INVALID_ARGUMENT);
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), NULL) ==
          KW_ERR_INVALID_ARGUMENT);
    CHECK(fixture.target_calls == 3);
    CHECK(kw_runtime_output_release(runtime, &ref, 2) == KW_ERR_CALLER_MISMATCH);
    CHECK(kw_runtime_release(runtime, &ref, 2) == KW_ERR_CALLER_MISMATCH);

    /* A copied value with a changed runtime identity is stale, never fitted. */
    forged = ref;
    forged._opaque[1] ^= UINT64_C(1);
    CHECK(kw_runtime_call(runtime, &forged, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_STALE_REFERENCE);
    CHECK(fixture.target_calls == 3);

    /* Another runtime with the same names rejects the first runtime's ref. */
    CHECK(create_runtime(&alloc, NULL, &other) == KW_OK);
    other_fixture.runtime = other;
    CHECK(kw_runtime_set_policy(other, fixture_policy, &other_fixture) == KW_OK);
    CHECK(install_fixture(other, "x", &other_fixture));
    CHECK(kw_runtime_call(other, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_STALE_REFERENCE);
    CHECK(kw_runtime_release(other, &ref, 1) == KW_ERR_STALE_REFERENCE);
    /* Scalar arguments take precedence over a foreign reference. */
    memset(output, 0xA5, sizeof(output));
    written = 99;
    CHECK(kw_runtime_call(other, &ref, 0, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_INVALID_ARGUMENT);
    CHECK(written == 0);
    CHECK(kw_runtime_call(other, &ref, 1, 0, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_INVALID_ARGUMENT);
    CHECK(kw_runtime_call(other, &ref, 1, 1, 0, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_INVALID_ARGUMENT);
    written = 99;
    CHECK(kw_runtime_output_copy(other, &ref, 0, output, sizeof(output), &written) ==
          KW_ERR_INVALID_ARGUMENT);
    CHECK(written == 0 && bytes_are(output, sizeof(output), 0xA5));
    CHECK(kw_runtime_output_release(other, &ref, 0) == KW_ERR_INVALID_ARGUMENT);
    CHECK(kw_runtime_release(other, &ref, 0) == KW_ERR_INVALID_ARGUMENT);
    CHECK(other_fixture.target_calls == 0 && fixture.target_calls == 3);
    CHECK(kw_runtime_identity(other, "x", &info) == KW_OK);
    CHECK(info.instance_id == 1 && info.activation_id == 1);
    CHECK(kw_runtime_acquire(other, 1, "x", 1, 1, &other_ref) == KW_OK);
    CHECK(kw_runtime_call(other, &other_ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) == KW_OK);
    CHECK(written == 6 && other_fixture.target_calls == 1);
    kw_runtime_destroy(other);
    other_fixture.runtime = NULL;

    /* Denial invalidates, policy error does not, and reacquisition is new. */
    fixture.try_reenter_policy = 0;
    fixture.policy_mode = 2;
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_POLICY_DENIED);
    CHECK(fixture.target_calls == 3);
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_STALE_REFERENCE);
    CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 1, &ref) == KW_ERR_POLICY_DENIED);
    CHECK(ref_is_zero(&ref));
    fixture.policy_mode = 3;
    CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 1, &ref) == KW_ERR_POLICY_ERROR);
    CHECK(ref_is_zero(&ref));
    fixture.policy_mode = 1;
    CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 1, &ref) == KW_OK);
    fixture.policy_mode = 3;
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_POLICY_ERROR);
    CHECK(fixture.target_calls == 3);
    fixture.policy_mode = 1;
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) == KW_OK);
    CHECK(fixture.target_calls == 4);

    /* Revocation scopes, repeated release and callback-held references. */
    CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 1, &other_ref) == KW_OK);
    CHECK(kw_runtime_revoke(runtime, 0) == KW_ERR_INVALID_ARGUMENT);
    CHECK(kw_runtime_revoke(runtime, 2) == KW_OK);
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) == KW_OK);
    CHECK(kw_runtime_revoke(runtime, 1) == KW_OK);
    CHECK(kw_runtime_revoke(runtime, 1) == KW_OK);
    CHECK(kw_runtime_call(runtime, &ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_STALE_REFERENCE);
    CHECK(kw_runtime_call(runtime, &other_ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
          KW_ERR_STALE_REFERENCE);
    CHECK(kw_runtime_release(runtime, &ref, 1) == KW_ERR_STALE_REFERENCE);
    CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 1, &ref) == KW_OK);
    CHECK(kw_runtime_release(runtime, &ref, 1) == KW_OK);
    CHECK(kw_runtime_release(runtime, &ref, 1) == KW_ERR_STALE_REFERENCE);
    CHECK(fixture.cleanup_calls == 0);
    kw_runtime_destroy(runtime);
    CHECK(alloc.count == 0 && alloc.live_bytes == 0);
    CHECK(fixture.cleanup_calls == 1);
    return 0;
}

static int test_allocation_failures_and_churn(void)
{
    TestAlloc alloc;
    Fixture fixture;
    kw_runtime *runtime = NULL;
    kw_call_ref refs[6];
    kw_call_ref temp;
    uint8_t output[16];
    uint8_t guarded[24];
    size_t written = 0;
    size_t baseline;
    size_t after_four;
    size_t after_five;
    size_t after_first_release;
    size_t cycle;
    size_t k;

    memset(&alloc, 0, sizeof(alloc));
    memset(&fixture, 0, sizeof(fixture));
    fixture.policy_mode = 1;
    fixture.register_operation = 1;
    fixture.register_cleanup = 1;
    CHECK(create_runtime(&alloc, NULL, &runtime) == KW_OK);
    fixture.runtime = runtime;
    CHECK(kw_runtime_set_policy(runtime, fixture_policy, &fixture) == KW_OK);
    CHECK(install_fixture(runtime, "x", &fixture));
    baseline = alloc.live_bytes;

    /* Allocation failure while growing the handle registry leaves no handle. */
    memset(refs, 0, sizeof(refs));
    for (k = 0; k < 4; ++k) {
        CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 1, &refs[k]) == KW_OK);
    }
    after_four = alloc.live_bytes;
    CHECK(after_four > baseline);
    alloc.fail_at = alloc.calls + 1;
    memset(&temp, 0x5a, sizeof(temp));
    CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 1, &temp) == KW_ERR_NO_MEMORY);
    CHECK(ref_is_zero(&temp));
    alloc.fail_at = 0;
    CHECK(alloc.live_bytes == after_four);
    CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 1, &temp) == KW_OK);
    after_five = alloc.live_bytes;
    CHECK(after_five > after_four);
    CHECK(kw_runtime_call(runtime, &temp, 1, 1, 1, NULL, 0, output, sizeof(output), &written) == KW_OK);
    CHECK(fixture.target_calls == 1);
    CHECK(kw_runtime_release(runtime, &refs[0], 1) == KW_OK);
    kw_runtime_revoke_all(runtime);
    CHECK(alloc.live_bytes == after_five);
    CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 1, &refs[0]) == KW_OK);

    /* Allocation failure on the second output chunk frees the first chunk. */
    memset(guarded, 0xA5, sizeof(guarded));
    written = 99;
    alloc.fail_at = alloc.calls + 2;
    CHECK(kw_runtime_call(runtime, &refs[0], 1, 1, 1, NULL, 0, guarded, 16, &written) == KW_ERR_NO_MEMORY);
    alloc.fail_at = 0;
    CHECK(written == 0);
    CHECK(bytes_are(guarded, sizeof(guarded), 0xA5));
    CHECK(fixture.target_calls == 2);
    CHECK(alloc.live_bytes == after_five);
    CHECK(kw_runtime_output_copy(runtime, &refs[0], 1, output, sizeof(output), &written) == KW_ERR_NOT_FOUND);
    memset(output, 0, sizeof(output));
    CHECK(kw_runtime_call(runtime, &refs[0], 1, 1, 1, NULL, 0, output, sizeof(output), &written) == KW_OK);
    CHECK(written == 6 && memcmp(output, "abcdef", 6) == 0 && fixture.target_calls == 3);

    /* Destroy reclaims pending output and the registry; old ref stays inert. */
    CHECK(kw_runtime_call(runtime, &refs[0], 1, 1, 1, NULL, 0, output, 2, &written) == KW_ERR_BUFFER_TOO_SMALL);
    CHECK(written == 6 && alloc.live_bytes > baseline);
    kw_runtime_destroy(runtime);
    CHECK(alloc.count == 0 && alloc.live_bytes == 0);
    CHECK(fixture.cleanup_calls == 1);

    /* Allocation failures while staging an operation fail activation cleanly. */
    for (k = 1; k <= 12; ++k) {
        TestAlloc stage_alloc;
        Fixture stage;
        kw_runtime *stage_runtime = NULL;
        kw_plugin_desc stage_desc;
        kw_install_outcome stage_outcome;
        kw_call_ref stage_ref;
        kw_state state = KW_STATE_UNKNOWN;
        kw_status install_status;

        memset(&stage_alloc, 0, sizeof(stage_alloc));
        memset(&stage, 0, sizeof(stage));
        stage.policy_mode = 1;
        stage.register_operation = 1;
        CHECK(create_runtime(&stage_alloc, NULL, &stage_runtime) == KW_OK);
        stage.runtime = stage_runtime;
        CHECK(kw_runtime_set_policy(stage_runtime, fixture_policy, &stage) == KW_OK);
        stage_desc = empty_desc(start_basic, &stage);
        memset(&stage_outcome, 0, sizeof(stage_outcome));
        stage_alloc.fail_at = stage_alloc.calls + k;
        install_status = kw_runtime_install(stage_runtime, "stage", &stage_desc, &stage_outcome);
        stage_alloc.fail_at = 0;
        if (install_status == KW_OK) {
            if (stage_outcome.state == KW_STATE_ACTIVE) {
                CHECK(kw_runtime_acquire(stage_runtime, 1, "stage", 1, 1, &stage_ref) == KW_OK);
                CHECK(kw_runtime_call(stage_runtime, &stage_ref, 1, 1, 1, NULL, 0, output, sizeof(output), &written) ==
                      KW_OK);
            } else {
                CHECK(stage_outcome.state == KW_STATE_FAILED);
                CHECK(stage_outcome.reason == KW_REASON_NO_MEMORY);
                CHECK(kw_runtime_state(stage_runtime, "stage", &state) == KW_OK && state == KW_STATE_FAILED);
                memset(&stage_ref, 0x5a, sizeof(stage_ref));
                CHECK(kw_runtime_acquire(stage_runtime, 1, "stage", 1, 1, &stage_ref) == KW_ERR_NOT_FOUND);
                CHECK(ref_is_zero(&stage_ref));
            }
        } else {
            CHECK(install_status == KW_ERR_NO_MEMORY);
            CHECK(stage_outcome.state == KW_STATE_UNKNOWN);
            CHECK(kw_runtime_state(stage_runtime, "stage", &state) == KW_ERR_NOT_FOUND);
            CHECK(stage.start_calls == 0);
        }
        kw_runtime_destroy(stage_runtime);
        CHECK(stage_alloc.count == 0 && stage_alloc.live_bytes == 0);
    }

    /* Handle churn keeps storage bounded and reuses capacity, not identities. */
    memset(&alloc, 0, sizeof(alloc));
    memset(&fixture, 0, sizeof(fixture));
    fixture.policy_mode = 1;
    fixture.register_operation = 1;
    CHECK(create_runtime(&alloc, NULL, &runtime) == KW_OK);
    fixture.runtime = runtime;
    CHECK(kw_runtime_set_policy(runtime, fixture_policy, &fixture) == KW_OK);
    CHECK(install_fixture(runtime, "x", &fixture));
    baseline = alloc.live_bytes;
    after_first_release = 0;
    for (cycle = 1; cycle <= 4096; ++cycle) {
        kw_call_ref ref = {0};
        CHECK(kw_runtime_acquire(runtime, 1, "x", 1, 1, &ref) == KW_OK);
        CHECK(kw_runtime_release(runtime, &ref, 1) == KW_OK);
        if (cycle == 1) {
            after_first_release = alloc.live_bytes;
        }
        CHECK(alloc.live_bytes == after_first_release);
    }
    printf(
        "r3 churn: installed_bytes=%zu bytes_after_each_release=%zu cycles=4096\n",
        baseline,
        after_first_release);
    kw_runtime_destroy(runtime);
    CHECK(alloc.count == 0 && alloc.live_bytes == 0);
    return 0;
}

int main(void)
{
    if (test_create_ex_validation() != 0 || test_identity_exhaustion() != 0 ||
        test_managed_boundaries() != 0 || test_allocation_failures_and_churn() != 0) {
        return 1;
    }
    puts("PASS R3 C ABI identity, managed reference, allocation, reentry, and ownership checks");
    return 0;
}
