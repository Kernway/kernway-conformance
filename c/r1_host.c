/*
 * Independent C11 host for the R1 conformance scenarios.
 *
 * This file includes only the candidate public header. It knows nothing about
 * Zig internals and uses a tracking allocator to check kernel ownership.
 */
#include "kernway.h"

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_BLUEPRINTS 32
#define MAX_ACTIONS 24
#define MAX_DECLARATIONS 12
#define MAX_RUNTIMES 8
#define MAX_PLUGINS 64
#define MAX_EVENTS 256
#define NAME_CAP 48
#define MAX_REFS 64
#define GUARD_BYTES 16

typedef struct {
    char *text;
    uint32_t a;
    uint32_t b;
    uint32_t c;
} Action;

typedef struct {
    char name[NAME_CAP];
    uint32_t requires[MAX_DECLARATIONS];
    size_t requires_count;
    uint32_t promises[MAX_DECLARATIONS];
    size_t promises_count;
    Action actions[MAX_ACTIONS];
    size_t action_count;
} Blueprint;

typedef struct {
    char text[MAX_EVENTS][128];
    size_t count;
    int overflow;
} EventLog;

typedef struct {
    void *base;
    void *ptr;
    size_t size;
    size_t alignment;
} Allocation;

typedef struct {
    Allocation *items;
    size_t count;
    size_t capacity;
    size_t alloc_calls;
    size_t peak;
} Tracker;

typedef struct HostPlugin {
    const Blueprint *blueprint;
    char instance[NAME_CAP];
    EventLog *events;
    struct OperationContext *operations;
    size_t operation_count;
} HostPlugin;

struct OperationContext {
    struct HostRuntime *runtime;
    char instance[NAME_CAP];
    uint32_t service;
    uint32_t operation;
    uint32_t kind;
};

typedef struct CallRecord {
    char instance[NAME_CAP];
    uint32_t counts[9][9];
} CallRecord;

typedef struct HostRuntime {
    char name[NAME_CAP];
    kw_runtime *runtime;
    HostPlugin *plugins[MAX_PLUGINS];
    size_t plugin_count;
    CallRecord call_records[MAX_PLUGINS];
    size_t call_record_count;
    int policy_mode;
    int alive;
    int used;
} HostRuntime;

typedef struct NamedRef {
    char name[NAME_CAP];
    kw_call_ref value;
} NamedRef;

typedef struct {
    Tracker tracker;
    EventLog events;
    Blueprint blueprints[MAX_BLUEPRINTS];
    size_t blueprint_count;
    HostRuntime runtimes[MAX_RUNTIMES];
    size_t runtime_count;
    NamedRef refs[MAX_REFS];
    size_t ref_count;
    int current;
} Host;

static void *tracked_alloc(void *user_data, size_t size, size_t alignment)
{
    Tracker *tracker = (Tracker *)user_data;
    Allocation *grown;
    size_t step;
    void *raw;
    uintptr_t raw_address;
    uintptr_t aligned_address;
    void *ptr;

    tracker->alloc_calls += 1;
    if (size == 0) {
        return NULL;
    }
    step = sizeof(void *);
    if (step < alignment) {
        step = alignment;
    }
    if (step == 0 || (step & (step - 1)) != 0) {
        return NULL;
    }
    if (size > SIZE_MAX - step - sizeof(void *)) {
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
    if (tracker->count == tracker->capacity) {
        size_t capacity = tracker->capacity == 0 ? 16 : tracker->capacity * 2;
        if (capacity > SIZE_MAX / sizeof(*tracker->items)) {
            free(raw);
            return NULL;
        }
        grown = (Allocation *)realloc(tracker->items, capacity * sizeof(*grown));
        if (grown == NULL) {
            free(raw);
            return NULL;
        }
        tracker->items = grown;
        tracker->capacity = capacity;
    }
    tracker->items[tracker->count].base = raw;
    tracker->items[tracker->count].ptr = ptr;
    tracker->items[tracker->count].size = size;
    tracker->items[tracker->count].alignment = alignment;
    tracker->count += 1;
    if (tracker->count > tracker->peak) {
        tracker->peak = tracker->count;
    }
    return ptr;
}

static void tracked_free(void *user_data, void *ptr, size_t size, size_t alignment)
{
    Tracker *tracker = (Tracker *)user_data;
    size_t index;
    void *base;

    if (ptr == NULL) {
        fprintf(stderr, "r1_host: allocator received free(NULL)\n");
        abort();
    }
    for (index = 0; index < tracker->count; ++index) {
        if (tracker->items[index].ptr == ptr) {
            break;
        }
    }
    if (index == tracker->count || tracker->items[index].size != size ||
        tracker->items[index].alignment != alignment) {
        fprintf(stderr, "r1_host: mismatched or unknown free\n");
        abort();
    }
    base = tracker->items[index].base;
    tracker->items[index] = tracker->items[tracker->count - 1];
    tracker->count -= 1;
    free(base);
}

static void tracker_report(Tracker *tracker)
{
    fprintf(
        stderr,
        "r1_host: allocator calls=%zu peak-live=%zu live=%zu\n",
        tracker->alloc_calls,
        tracker->peak,
        tracker->count);
    free(tracker->items);
    tracker->items = NULL;
}

static void event_reset(EventLog *events)
{
    events->count = 0;
    events->overflow = 0;
}

static CallRecord *call_record_for(HostRuntime *runtime, const char *instance, int create)
{
    size_t index;

    for (index = 0; index < runtime->call_record_count; ++index) {
        if (strcmp(runtime->call_records[index].instance, instance) == 0) {
            return &runtime->call_records[index];
        }
    }
    if (!create || runtime->call_record_count >= MAX_PLUGINS || strlen(instance) >= NAME_CAP) {
        return NULL;
    }
    index = runtime->call_record_count;
    runtime->call_record_count += 1;
    memset(&runtime->call_records[index], 0, sizeof(runtime->call_records[index]));
    memcpy(runtime->call_records[index].instance, instance, strlen(instance) + 1);
    return &runtime->call_records[index];
}

static uint32_t call_count(HostRuntime *runtime, const char *instance, uint32_t service, uint32_t operation)
{
    CallRecord *record = call_record_for(runtime, instance, 0);
    if (record == NULL || service > 8 || operation > 8) {
        return 0;
    }
    return record->counts[service][operation];
}

static void record_call(HostRuntime *runtime, const char *instance, uint32_t service, uint32_t operation)
{
    CallRecord *record = call_record_for(runtime, instance, 1);
    if (record != NULL && service <= 8 && operation <= 8) {
        record->counts[service][operation] += 1;
    }
}

static kw_policy_decision host_policy(void *user_data, const kw_policy_request *request)
{
    HostRuntime *runtime = (HostRuntime *)user_data;
    (void)request;
    switch (runtime->policy_mode) {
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

static kw_status operation_callback(
    void *user_data,
    const uint8_t *input,
    size_t input_len,
    kw_result *output)
{
    struct OperationContext *operation = (struct OperationContext *)user_data;

    record_call(operation->runtime, operation->instance, operation->service, operation->operation);
    switch (operation->kind) {
    case 0: {
        uint8_t *copy;
        size_t index;
        kw_status status;
        if (input_len == 0) {
            return KW_OK;
        }
        copy = (uint8_t *)malloc(input_len);
        if (copy == NULL) {
            return KW_ERR_NO_MEMORY;
        }
        for (index = 0; index < input_len; ++index) {
            uint8_t byte = input[index];
            copy[index] = (byte >= 'a' && byte <= 'z') ? (uint8_t)(byte - 'a' + 'A') : byte;
        }
        status = kw_result_append(output, copy, input_len);
        free(copy);
        return status;
    }
    case 1:
        if (input_len == 0) {
            return KW_OK;
        }
        return kw_result_append(output, input, input_len);
    case 2:
        return KW_OK;
    case 3: {
        kw_status status = kw_result_append(output, (const uint8_t *)"part", 4);
        if (status != KW_OK) {
            return status;
        }
        return KW_ERR_START_FAILED;
    }
    default:
        return KW_ERR_INVALID_ARGUMENT;
    }
}

static void cleanup_callback(void *user_data, uint32_t tag)
{
    HostPlugin *plugin = (HostPlugin *)user_data;
    EventLog *events = plugin->events;

    if (events->count >= MAX_EVENTS) {
        events->overflow = 1;
        return;
    }
    if (snprintf(
            events->text[events->count],
            sizeof(events->text[events->count]),
            "%s:%u",
            plugin->instance,
            tag) >= (int)sizeof(events->text[events->count])) {
        events->overflow = 1;
        return;
    }
    events->count += 1;
}

static int print_cleanups(EventLog *events)
{
    size_t index;

    if (events->overflow) {
        fprintf(stderr, "r1_host: cleanup event capacity exceeded\n");
        return -1;
    }
    if (events->count != 0) {
        printf(" cleanups=[");
        for (index = 0; index < events->count; ++index) {
            if (index != 0) {
                putchar(',');
            }
            fputs(events->text[index], stdout);
        }
        putchar(']');
    }
    putchar('\n');
    event_reset(events);
    return 0;
}

static Blueprint *find_blueprint(Host *host, const char *name)
{
    size_t index;

    for (index = 0; index < host->blueprint_count; ++index) {
        if (strcmp(host->blueprints[index].name, name) == 0) {
            return &host->blueprints[index];
        }
    }
    return NULL;
}

static kw_status start_callback(void *user_data, kw_context *context)
{
    HostPlugin *plugin = (HostPlugin *)user_data;
    const Blueprint *blueprint = plugin->blueprint;
    size_t index;
    size_t operation_index = 0;

    for (index = 0; index < blueprint->action_count; ++index) {
        const Action *action = &blueprint->actions[index];
        kw_status status;
        uint32_t value;

        if (strcmp(action->text, "provide") == 0) {
            status = kw_context_provide(context, action->a, action->b);
            if (status != KW_OK) {
                return status;
            }
        } else if (strcmp(action->text, "copy") == 0) {
            status = kw_context_service(context, action->b, &value);
            if (status != KW_OK) {
                return status;
            }
            status = kw_context_provide(context, action->a, value);
            if (status != KW_OK) {
                return status;
            }
        } else if (strcmp(action->text, "read") == 0) {
            status = kw_context_service(context, action->a, &value);
            if (status != KW_OK) {
                return status;
            }
        } else if (strcmp(action->text, "cleanup") == 0) {
            status = kw_context_on_stop(context, cleanup_callback, plugin, action->a);
            if (status != KW_OK) {
                return status;
            }
        } else if (strcmp(action->text, "operation") == 0) {
            struct OperationContext *operation;
            if (operation_index >= plugin->operation_count) {
                return KW_ERR_INVALID_ARGUMENT;
            }
            operation = &plugin->operations[operation_index++];
            status = kw_context_operation(
                context,
                operation->service,
                operation->operation,
                operation_callback,
                operation);
            if (status != KW_OK) {
                return status;
            }
        } else if (strcmp(action->text, "fail") == 0) {
            return KW_ERR_START_FAILED;
        } else {
            return KW_ERR_INVALID_ARGUMENT;
        }
    }
    return KW_OK;
}

static const char *state_label(kw_state state)
{
    switch (state) {
    case KW_STATE_PENDING:
        return "pending";
    case KW_STATE_ACTIVE:
        return "active";
    case KW_STATE_FAILED:
        return "failed";
    case KW_STATE_UNKNOWN:
    default:
        return "unknown";
    }
}

static const char *reason_label(kw_reason reason)
{
    switch (reason) {
    case KW_REASON_START_FAILED:
        return "start-failed";
    case KW_REASON_DUPLICATE_SERVICE:
        return "duplicate-service";
    case KW_REASON_UNDECLARED_SERVICE:
        return "undeclared-service";
    case KW_REASON_MISSING_SERVICE:
        return "missing-service";
    case KW_REASON_PROMISE_UNMET:
        return "promise-unmet";
    case KW_REASON_NO_MEMORY:
        return "no-memory";
    case KW_REASON_IDENTITY_EXHAUSTED:
        return "identity-exhausted";
    case KW_REASON_NONE:
    default:
        return "none";
    }
}

static int print_missing(kw_runtime *runtime, const char *instance)
{
    uint32_t services[32];
    uint32_t count = 0;
    kw_status status;
    uint32_t index;

    status = kw_runtime_missing(runtime, instance, services, 32, &count);
    if (status != KW_OK) {
        fprintf(stderr, "r1_host: kw_runtime_missing failed: %s\n", kw_status_name(status));
        return -1;
    }
    if (count > 32) {
        fprintf(stderr, "r1_host: too many missing services\n");
        return -1;
    }
    fputs(" missing=[", stdout);
    for (index = 0; index < count; ++index) {
        if (index != 0) {
            putchar(',');
        }
        printf("%u", services[index]);
    }
    putchar(']');
    return 0;
}

static int print_state_description(
    kw_runtime *runtime,
    const char *instance,
    kw_state state,
    kw_reason reason,
    kw_service_id failure_service)
{
    fputs(state_label(state), stdout);
    switch (state) {
    case KW_STATE_PENDING:
        return print_missing(runtime, instance);
    case KW_STATE_FAILED:
        printf(" reason=%s service=", reason_label(reason));
        if (failure_service == 0) {
            fputs("none", stdout);
        } else {
            printf("%u", failure_service);
        }
        break;
    case KW_STATE_ACTIVE:
    case KW_STATE_UNKNOWN:
    default:
        break;
    }
    return 0;
}

static int host_runtime_has_name(const Host *host, const char *name)
{
    size_t index;

    for (index = 0; index < host->runtime_count; ++index) {
        if (host->runtimes[index].used && strcmp(host->runtimes[index].name, name) == 0) {
            return 1;
        }
    }
    return 0;
}

static void free_host_plugin(HostPlugin *plugin)
{
    free(plugin->operations);
    free(plugin);
}

static void free_runtime_plugins(HostRuntime *runtime)
{
    size_t index;

    for (index = 0; index < runtime->plugin_count; ++index) {
        free_host_plugin(runtime->plugins[index]);
        runtime->plugins[index] = NULL;
    }
    runtime->plugin_count = 0;
}

static HostPlugin *find_host_plugin(HostRuntime *runtime, const char *instance)
{
    size_t index;

    for (index = 0; index < runtime->plugin_count; ++index) {
        if (strcmp(runtime->plugins[index]->instance, instance) == 0) {
            return runtime->plugins[index];
        }
    }
    return NULL;
}

static int remove_host_plugin(HostRuntime *runtime, HostPlugin *plugin)
{
    size_t index;

    for (index = 0; index < runtime->plugin_count; ++index) {
        if (runtime->plugins[index] == plugin) {
            runtime->plugins[index] = runtime->plugins[runtime->plugin_count - 1];
            runtime->plugin_count -= 1;
            free_host_plugin(plugin);
            return 0;
        }
    }
    return -1;
}

static int add_text_action(Blueprint *blueprint, const char *text, uint32_t a, uint32_t b)
{
    Action *action;
    size_t length;

    if (blueprint->action_count >= MAX_ACTIONS) {
        return -1;
    }
    action = &blueprint->actions[blueprint->action_count];
    memset(action, 0, sizeof(*action));
    if (text != NULL) {
        length = strlen(text);
        action->text = (char *)malloc(length + 1);
        if (action->text == NULL) {
            return -1;
        }
        memcpy(action->text, text, length + 1);
    }
    action->a = a;
    action->b = b;
    action->c = 0;
    blueprint->action_count += 1;
    return 0;
}

static void free_blueprints(Host *host)
{
    size_t blueprint_index;
    size_t action_index;

    for (blueprint_index = 0; blueprint_index < host->blueprint_count; ++blueprint_index) {
        Blueprint *blueprint = &host->blueprints[blueprint_index];
        for (action_index = 0; action_index < blueprint->action_count; ++action_index) {
            free(blueprint->actions[action_index].text);
            blueprint->actions[action_index].text = NULL;
        }
    }
    host->blueprint_count = 0;
}

static int parse_u32(const char *text, uint32_t *out)
{
    char *end = NULL;
    unsigned long value;

    if (text == NULL || *text == '\0') {
        return -1;
    }
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value > UINT32_MAX) {
        return -1;
    }
    *out = (uint32_t)value;
    return 0;
}

static int parse_u64(const char *text, uint64_t *out)
{
    char *end = NULL;
    unsigned long long value;

    if (text == NULL || *text == '\0' || *text == '-') {
        return -1;
    }
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)value;
    return 0;
}

static int parse_operation(const char *text, uint32_t *out)
{
    if (parse_u32(text, out) != 0 || *out < 1 || *out > 8) {
        return -1;
    }
    return 0;
}

static int parse_service(const char *text, uint32_t *out)
{
    if (parse_u32(text, out) != 0 || *out < 1 || *out > 8) {
        return -1;
    }
    return 0;
}

static int parse_service_list(char *text, uint32_t *out, size_t *out_count)
{
    char *cursor;
    char *comma;
    uint32_t service;
    size_t count = 0;

    *out_count = 0;
    if (strcmp(text, "-") == 0) {
        return 0;
    }
    cursor = text;
    for (;;) {
        comma = strchr(cursor, ',');
        if (comma != NULL) {
            *comma = '\0';
        }
        if (parse_service(cursor, &service) != 0 || count >= MAX_DECLARATIONS) {
            return -1;
        }
        {
            size_t index;
            int seen = 0;
            for (index = 0; index < count; ++index) {
                if (out[index] == service) {
                    seen = 1;
                    break;
                }
            }
            if (!seen) {
                out[count++] = service;
            }
        }
        if (comma == NULL) {
            break;
        }
        cursor = comma + 1;
    }
    *out_count = count;
    return 0;
}

static int parse_action(char *token, Blueprint *blueprint)
{
    char *open;
    char *comma;
    char *close;
    uint32_t a;
    uint32_t b;

    if (strcmp(token, "fail") == 0) {
        return add_text_action(blueprint, "fail", 0, 0);
    }
    open = strchr(token, '(');
    close = strrchr(token, ')');
    if (open == NULL || close == NULL || close[1] != '\0' || close < open) {
        return -1;
    }
    *open = '\0';
    *close = '\0';
    if (strcmp(token, "operation") == 0) {
        char *first = strchr(open + 1, ',');
        char *second;
        uint32_t kind;
        if (first == NULL) {
            return -1;
        }
        *first = '\0';
        second = strchr(first + 1, ',');
        if (second == NULL || strchr(second + 1, ',') != NULL) {
            return -1;
        }
        *second = '\0';
        if (parse_service(open + 1, &a) != 0 || parse_operation(first + 1, &b) != 0) {
            return -1;
        }
        if (strcmp(second + 1, "upper") == 0) {
            kind = 0;
        } else if (strcmp(second + 1, "echo") == 0) {
            kind = 1;
        } else if (strcmp(second + 1, "empty") == 0) {
            kind = 2;
        } else if (strcmp(second + 1, "fail") == 0) {
            kind = 3;
        } else {
            return -1;
        }
        if (add_text_action(blueprint, "operation", a, b) != 0) {
            return -1;
        }
        blueprint->actions[blueprint->action_count - 1].c = kind;
        return 0;
    }
    if (strcmp(token, "provide") == 0 || strcmp(token, "copy") == 0) {
        comma = strchr(open + 1, ',');
        if (comma == NULL || strchr(comma + 1, ',') != NULL) {
            return -1;
        }
        *comma = '\0';
        if (strcmp(token, "provide") == 0) {
            if (parse_service(open + 1, &a) != 0 || parse_u32(comma + 1, &b) != 0) {
                return -1;
            }
            return add_text_action(blueprint, "provide", a, b);
        }
        if (parse_service(open + 1, &a) != 0 || parse_service(comma + 1, &b) != 0) {
            return -1;
        }
        return add_text_action(blueprint, "copy", a, b);
    }
    if (strcmp(token, "read") == 0) {
        if (parse_service(open + 1, &a) != 0) {
            return -1;
        }
        return add_text_action(blueprint, "read", a, 0);
    }
    if (strcmp(token, "cleanup") == 0) {
        if (parse_u32(open + 1, &a) != 0) {
            return -1;
        }
        return add_text_action(blueprint, "cleanup", a, 0);
    }
    return -1;
}

static int parse_actions(char *text, Blueprint *blueprint)
{
    char *semicolon;

    if (strcmp(text, "-") == 0) {
        return 0;
    }
    for (;;) {
        semicolon = strchr(text, ';');
        if (semicolon != NULL) {
            *semicolon = '\0';
        }
        if (*text == '\0' || parse_action(text, blueprint) != 0) {
            return -1;
        }
        if (semicolon == NULL) {
            break;
        }
        text = semicolon + 1;
    }
    return 0;
}

static int split_fields(char *text, char *fields[], size_t capacity)
{
    char *cursor = text;
    size_t count = 0;

    while (*cursor != '\0') {
        while (*cursor != '\0' && isspace((unsigned char)*cursor)) {
            ++cursor;
        }
        if (*cursor == '\0') {
            break;
        }
        if (count == capacity) {
            return -1;
        }
        fields[count++] = cursor;
        while (*cursor != '\0' && !isspace((unsigned char)*cursor)) {
            ++cursor;
        }
        if (*cursor != '\0') {
            *cursor = '\0';
            ++cursor;
        }
    }
    return (int)count;
}

static int command_define(Host *host, char *fields[], size_t count, size_t line)
{
    Blueprint *blueprint;

    if (count != 5 || strncmp(fields[2], "requires=", 9) != 0 ||
        strncmp(fields[3], "promises=", 9) != 0 || strncmp(fields[4], "actions=", 8) != 0) {
        fprintf(stderr, "r1_host: line %zu: malformed define\n", line);
        return -1;
    }
    if (strlen(fields[1]) >= NAME_CAP || find_blueprint(host, fields[1]) != NULL ||
        host->blueprint_count >= MAX_BLUEPRINTS) {
        fprintf(stderr, "r1_host: line %zu: invalid or duplicate blueprint\n", line);
        return -1;
    }
    blueprint = &host->blueprints[host->blueprint_count];
    host->blueprint_count += 1;
    memset(blueprint, 0, sizeof(*blueprint));
    memcpy(blueprint->name, fields[1], strlen(fields[1]) + 1);
    if (parse_service_list(
            fields[2] + 9, blueprint->requires, &blueprint->requires_count) != 0 ||
        parse_service_list(
            fields[3] + 9, blueprint->promises, &blueprint->promises_count) != 0 ||
        parse_actions(fields[4] + 8, blueprint) != 0) {
        fprintf(stderr, "r1_host: line %zu: malformed blueprint\n", line);
        return -1;
    }
    return 0;
}

static HostRuntime *selected_runtime(Host *host)
{
    if (host->current < 0 || (size_t)host->current >= host->runtime_count) {
        return NULL;
    }
    if (!host->runtimes[host->current].alive) {
        return NULL;
    }
    return &host->runtimes[host->current];
}

static int command_runtime(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime;
    kw_allocator allocator;
    kw_status status;
    uint64_t next_instance = 1;
    uint64_t next_activation = 1;
    uint64_t next_handle = 1;

    if ((count != 2 && count != 3) || strlen(fields[1]) >= NAME_CAP) {
        fprintf(stderr, "r1_host: line %zu: malformed runtime command\n", line);
        return -1;
    }
    if (host_runtime_has_name(host, fields[1]) || host->runtime_count >= MAX_RUNTIMES) {
        fprintf(stderr, "r1_host: line %zu: duplicate or excess runtime\n", line);
        return -1;
    }
    if (count == 3) {
        char *spec;
        char *first;
        char *second;
        char *third;
        if (strncmp(fields[2], "counters=", 9) != 0) {
            fprintf(stderr, "r1_host: line %zu: expected counters=next_instance,next_activation,next_handle\n", line);
            return -1;
        }
        spec = fields[2] + 9;
        first = spec;
        second = strchr(first, ',');
        if (second == NULL) {
            fprintf(stderr, "r1_host: line %zu: malformed counters\n", line);
            return -1;
        }
        *second = '\0';
        second += 1;
        third = strchr(second, ',');
        if (third == NULL) {
            fprintf(stderr, "r1_host: line %zu: malformed counters\n", line);
            return -1;
        }
        *third = '\0';
        third += 1;
        if (parse_u64(first, &next_instance) != 0 || parse_u64(second, &next_activation) != 0 ||
            parse_u64(third, &next_handle) != 0) {
            fprintf(stderr, "r1_host: line %zu: invalid counter values\n", line);
            return -1;
        }
    }
    runtime = &host->runtimes[host->runtime_count];
    memset(runtime, 0, sizeof(*runtime));
    memcpy(runtime->name, fields[1], strlen(fields[1]) + 1);
    allocator.alloc = tracked_alloc;
    allocator.free = tracked_free;
    allocator.user_data = &host->tracker;
    if (count == 3) {
        kw_identity_config identity;
        memset(&identity, 0, sizeof(identity));
        identity.struct_size = sizeof(identity);
        identity.api_version = KW_MANAGED_API_VERSION;
        identity.next_instance_id = next_instance;
        identity.next_activation_id = next_activation;
        identity.next_handle_id = next_handle;
        status = kw_runtime_create_ex(&allocator, &identity, &runtime->runtime);
    } else {
        status = kw_runtime_create(&allocator, &runtime->runtime);
    }
    if (status != KW_OK || runtime->runtime == NULL) {
        fprintf(stderr, "r1_host: line %zu: create failed: %s\n", line, kw_status_name(status));
        return -1;
    }
    runtime->alive = 1;
    runtime->used = 1;
    host->current = (int)host->runtime_count;
    host->runtime_count += 1;
    printf("runtime %s: created\n", fields[1]);
    return 0;
}

static int command_select(Host *host, char *fields[], size_t count, size_t line)
{
    size_t index;

    if (count != 2) {
        fprintf(stderr, "r1_host: line %zu: select expects a name\n", line);
        return -1;
    }
    for (index = 0; index < host->runtime_count; ++index) {
        if (host->runtimes[index].used && host->runtimes[index].alive &&
            strcmp(host->runtimes[index].name, fields[1]) == 0) {
            host->current = (int)index;
            printf("select %s: ok\n", fields[1]);
            return 0;
        }
    }
    printf("select %s: not-found\n", fields[1]);
    return 0;
}

static int command_install(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    Blueprint *blueprint;
    HostPlugin *plugin;
    kw_plugin_desc desc;
    kw_install_outcome outcome;
    kw_status status;
    int result;

    if (count != 3 || runtime == NULL || strlen(fields[1]) >= NAME_CAP ||
        strlen(fields[2]) >= NAME_CAP) {
        fprintf(stderr, "r1_host: line %zu: malformed install or no selected runtime\n", line);
        return -1;
    }
    blueprint = find_blueprint(host, fields[2]);
    if (blueprint == NULL || runtime->plugin_count >= MAX_PLUGINS) {
        fprintf(stderr, "r1_host: line %zu: unknown blueprint or excess plugin\n", line);
        return -1;
    }
    plugin = (HostPlugin *)calloc(1, sizeof(*plugin));
    if (plugin == NULL) {
        fprintf(stderr, "r1_host: out of host memory\n");
        return -1;
    }
    plugin->blueprint = blueprint;
    memcpy(plugin->instance, fields[1], strlen(fields[1]) + 1);
    plugin->events = &host->events;
    plugin->operations = (struct OperationContext *)calloc(
        blueprint->action_count == 0 ? 1 : blueprint->action_count,
        sizeof(struct OperationContext));
    if (plugin->operations == NULL) {
        fprintf(stderr, "r1_host: out of host memory\n");
        free(plugin);
        return -1;
    }
    {
        size_t action_index;
        size_t operation_index = 0;
        for (action_index = 0; action_index < blueprint->action_count; ++action_index) {
            const Action *action = &blueprint->actions[action_index];
            if (strcmp(action->text, "operation") == 0) {
                struct OperationContext *operation = &plugin->operations[operation_index];
                operation->runtime = runtime;
                memcpy(operation->instance, fields[1], strlen(fields[1]) + 1);
                operation->service = action->a;
                operation->operation = action->b;
                operation->kind = action->c;
                operation_index += 1;
            }
        }
        plugin->operation_count = operation_index;
    }

    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    desc.abi_version = KW_ABI_VERSION;
    desc.required_services = blueprint->requires;
    desc.required_services_count = (uint32_t)blueprint->requires_count;
    desc.promised_services = blueprint->promises;
    desc.promised_services_count = (uint32_t)blueprint->promises_count;
    desc.start = start_callback;
    desc.user_data = plugin;

    event_reset(&host->events);
    memset(&outcome, 0, sizeof(outcome));
    status = kw_runtime_install(runtime->runtime, fields[1], &desc, &outcome);
    if (status != KW_OK) {
        printf("install %s: rejected reason=%s", fields[1], kw_status_name(status));
        result = print_cleanups(&host->events);
        free_host_plugin(plugin);
        return result;
    }
    runtime->plugins[runtime->plugin_count++] = plugin;
    printf("install %s: accepted state=", fields[1]);
    if (print_state_description(
            runtime->runtime,
            fields[1],
            outcome.state,
            outcome.reason,
            outcome.failure_service) != 0) {
        return -1;
    }
    return print_cleanups(&host->events);
}

static int command_remove(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    HostPlugin *plugin;
    kw_status status;

    if (count != 2 || runtime == NULL) {
        fprintf(stderr, "r1_host: line %zu: malformed remove or no selected runtime\n", line);
        return -1;
    }
    event_reset(&host->events);
    status = kw_runtime_remove(runtime->runtime, fields[1]);
    if (status == KW_OK) {
        plugin = find_host_plugin(runtime, fields[1]);
        if (plugin == NULL || remove_host_plugin(runtime, plugin) != 0) {
            fprintf(stderr, "r1_host: line %zu: host plugin bookkeeping lost\n", line);
            return -1;
        }
        printf("remove %s: removed", fields[1]);
        return print_cleanups(&host->events);
    }
    if (status == KW_ERR_NOT_FOUND) {
        printf("remove %s: not-found", fields[1]);
        return print_cleanups(&host->events);
    }
    fprintf(stderr, "r1_host: line %zu: remove failed: %s\n", line, kw_status_name(status));
    return -1;
}

static int command_clear(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    kw_status status;
    int result;

    (void)fields;
    if (count != 1 || runtime == NULL) {
        fprintf(stderr, "r1_host: line %zu: malformed clear or no selected runtime\n", line);
        return -1;
    }
    event_reset(&host->events);
    status = kw_runtime_clear(runtime->runtime);
    if (status != KW_OK) {
        fprintf(stderr, "r1_host: line %zu: clear failed: %s\n", line, kw_status_name(status));
        return -1;
    }
    free_runtime_plugins(runtime);
    fputs("clear: ok", stdout);
    result = print_cleanups(&host->events);
    return result;
}

static int command_destroy(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    char name[NAME_CAP];
    int result;

    (void)fields;
    if (count != 1 || runtime == NULL) {
        fprintf(stderr, "r1_host: line %zu: malformed destroy or no selected runtime\n", line);
        return -1;
    }
    event_reset(&host->events);
    memcpy(name, runtime->name, sizeof(name));
    kw_runtime_destroy(runtime->runtime);
    runtime->runtime = NULL;
    runtime->alive = 0;
    free_runtime_plugins(runtime);
    host->current = -1;
    printf("destroy %s: ok", name);
    result = print_cleanups(&host->events);
    return result;
}

static int command_state(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    kw_state state = KW_STATE_UNKNOWN;
    kw_failure_info failure = {KW_REASON_NONE, 0};
    kw_status status;

    if (count != 2 || runtime == NULL) {
        fprintf(stderr, "r1_host: line %zu: malformed state or no selected runtime\n", line);
        return -1;
    }
    status = kw_runtime_state(runtime->runtime, fields[1], &state);
    if (status == KW_ERR_NOT_FOUND) {
        printf("state %s: unknown\n", fields[1]);
        return 0;
    }
    if (status != KW_OK) {
        fprintf(stderr, "r1_host: line %zu: state failed: %s\n", line, kw_status_name(status));
        return -1;
    }
    status = kw_runtime_failure_info(runtime->runtime, fields[1], &failure);
    if (status != KW_OK) {
        fprintf(stderr, "r1_host: line %zu: failure query failed: %s\n", line, kw_status_name(status));
        return -1;
    }
    printf("state %s: ", fields[1]);
    if (print_state_description(
            runtime->runtime,
            fields[1],
            state,
            failure.reason,
            failure.service) != 0) {
        return -1;
    }
    putchar('\n');
    return 0;
}

static int command_failure(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    kw_failure_info failure = {KW_REASON_NONE, 0};
    kw_status status;

    if (count != 2 || runtime == NULL) {
        fprintf(stderr, "r1_host: line %zu: malformed failure or no selected runtime\n", line);
        return -1;
    }
    status = kw_runtime_failure_info(runtime->runtime, fields[1], &failure);
    if (status == KW_ERR_NOT_FOUND) {
        printf("failure %s: unknown\n", fields[1]);
        return 0;
    }
    if (status != KW_OK) {
        fprintf(stderr, "r1_host: line %zu: failure failed: %s\n", line, kw_status_name(status));
        return -1;
    }
    if (failure.reason == KW_REASON_NONE) {
        printf("failure %s: none\n", fields[1]);
        return 0;
    }
    printf("failure %s: reason=%s service=", fields[1], reason_label(failure.reason));
    if (failure.service == 0) {
        fputs("none\n", stdout);
    } else {
        printf("%u\n", failure.service);
    }
    return 0;
}

static int command_diagnose(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    kw_waiting_info info = {0, 0};
    kw_status status;
    uint32_t missing_index;

    if (count != 2 || runtime == NULL) {
        fprintf(stderr, "r1_host: line %zu: malformed diagnose or no selected runtime\n", line);
        return -1;
    }
    status = kw_runtime_diagnose(runtime->runtime, fields[1], &info);
    if (status == KW_ERR_NOT_FOUND) {
        printf("diagnose %s: none\n", fields[1]);
        return 0;
    }
    if (status != KW_OK) {
        fprintf(stderr, "r1_host: line %zu: diagnose failed: %s\n", line, kw_status_name(status));
        return -1;
    }

    printf("diagnose %s: missing=[", fields[1]);
    for (missing_index = 0; missing_index < info.missing_count; ++missing_index) {
        kw_service_id service = 0;
        uint32_t provider_count = 0;
        uint32_t provider_index;

        status = kw_runtime_diagnose_missing(
            runtime->runtime,
            fields[1],
            missing_index,
            &service,
            &provider_count);
        if (status != KW_OK) {
            fprintf(stderr, "r1_host: line %zu: diagnose_missing failed: %s\n", line, kw_status_name(status));
            return -1;
        }
        if (missing_index != 0) {
            putchar(',');
        }
        printf("%u:providers=[", service);
        for (provider_index = 0; provider_index < provider_count; ++provider_index) {
            const char *provider_id = NULL;

            status = kw_runtime_diagnose_provider(
                runtime->runtime,
                fields[1],
                missing_index,
                provider_index,
                &provider_id);
            if (status != KW_OK || provider_id == NULL) {
                fprintf(stderr, "r1_host: line %zu: diagnose_provider failed: %s\n", line, kw_status_name(status));
                return -1;
            }
            if (provider_index != 0) {
                putchar(',');
            }
            fputs(provider_id, stdout);
        }
        putchar(']');
    }
    fputs("] cycle=", stdout);
    if (info.cycle_length == 0) {
        fputs("none", stdout);
    } else {
        const char **cycle_ids;
        uint32_t cycle_count = 0;
        uint32_t cycle_index;

        cycle_ids = (const char **)calloc((size_t)info.cycle_length, sizeof(*cycle_ids));
        if (cycle_ids == NULL) {
            fprintf(stderr, "r1_host: out of host memory\n");
            return -1;
        }
        status = kw_runtime_diagnose_cycle(
            runtime->runtime,
            fields[1],
            cycle_ids,
            info.cycle_length,
            &cycle_count);
        if (status != KW_OK || cycle_count != info.cycle_length) {
            fprintf(stderr, "r1_host: line %zu: diagnose_cycle failed: %s\n", line, kw_status_name(status));
            free(cycle_ids);
            return -1;
        }
        putchar('[');
        for (cycle_index = 0; cycle_index < cycle_count; ++cycle_index) {
            if (cycle_ids[cycle_index] == NULL) {
                fprintf(stderr, "r1_host: line %zu: null cycle id\n", line);
                free(cycle_ids);
                return -1;
            }
            if (cycle_index != 0) {
                putchar(',');
            }
            fputs(cycle_ids[cycle_index], stdout);
        }
        putchar(']');
        free(cycle_ids);
    }
    putchar('\n');
    return 0;
}

static int command_provider(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    uint32_t service;
    const char *provider = NULL;
    kw_status status;

    if (count != 2 || runtime == NULL || parse_service(fields[1], &service) != 0) {
        fprintf(stderr, "r1_host: line %zu: malformed provider command\n", line);
        return -1;
    }
    status = kw_runtime_provider(runtime->runtime, service, &provider);
    if (status != KW_OK) {
        fprintf(stderr, "r1_host: line %zu: provider failed: %s\n", line, kw_status_name(status));
        return -1;
    }
    printf("provider %u: %s\n", service, provider == NULL ? "none" : provider);
    return 0;
}

static int command_value(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    uint32_t service;
    uint32_t value = 0;
    kw_status status;

    if (count != 2 || runtime == NULL || parse_service(fields[1], &service) != 0) {
        fprintf(stderr, "r1_host: line %zu: malformed value command\n", line);
        return -1;
    }
    status = kw_runtime_service(runtime->runtime, service, &value);
    if (status == KW_ERR_NOT_FOUND) {
        printf("value %u: none\n", service);
        return 0;
    }
    if (status != KW_OK) {
        fprintf(stderr, "r1_host: line %zu: value failed: %s\n", line, kw_status_name(status));
        return -1;
    }
    printf("value %u: %u\n", service, value);
    return 0;
}

static NamedRef *find_ref(Host *host, const char *name)
{
    size_t index;

    for (index = 0; index < host->ref_count; ++index) {
        if (strcmp(host->refs[index].name, name) == 0) {
            return &host->refs[index];
        }
    }
    return NULL;
}

static NamedRef *store_ref(Host *host, const char *name, const kw_call_ref *value)
{
    NamedRef *ref = find_ref(host, name);

    if (ref == NULL) {
        if (host->ref_count >= MAX_REFS || strlen(name) >= NAME_CAP) {
            return NULL;
        }
        ref = &host->refs[host->ref_count++];
        memset(ref, 0, sizeof(*ref));
        memcpy(ref->name, name, strlen(name) + 1);
    }
    if (value != NULL) {
        ref->value = *value;
    } else {
        memset(&ref->value, 0, sizeof(ref->value));
    }
    return ref;
}

static int range_untouched(const uint8_t *buffer, size_t from, size_t to)
{
    size_t index;

    for (index = from; index < to; ++index) {
        if (buffer[index] != 0xA5) {
            return 0;
        }
    }
    return 1;
}

static int command_policy(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    int mode;
    kw_status status;

    if (count != 2 || runtime == NULL) {
        fprintf(stderr, "r1_host: line %zu: malformed policy command\n", line);
        return -1;
    }
    if (strcmp(fields[1], "none") == 0) {
        mode = 0;
    } else if (strcmp(fields[1], "allow") == 0) {
        mode = 1;
    } else if (strcmp(fields[1], "deny") == 0) {
        mode = 2;
    } else if (strcmp(fields[1], "error") == 0) {
        mode = 3;
    } else {
        fprintf(stderr, "r1_host: line %zu: unknown policy mode\n", line);
        return -1;
    }
    runtime->policy_mode = mode;
    status = kw_runtime_set_policy(
        runtime->runtime, mode == 0 ? NULL : host_policy, mode == 0 ? NULL : runtime);
    if (status != KW_OK) {
        fprintf(stderr, "r1_host: line %zu: set_policy failed: %s\n", line, kw_status_name(status));
        return -1;
    }
    printf("policy %s: ok\n", fields[1]);
    return 0;
}

static int command_identity(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    kw_instance_identity identity;
    kw_status status;

    if (count != 2 || runtime == NULL) {
        fprintf(stderr, "r1_host: line %zu: malformed identity command\n", line);
        return -1;
    }
    memset(&identity, 0, sizeof(identity));
    status = kw_runtime_identity(runtime->runtime, fields[1], &identity);
    if (status == KW_ERR_NOT_FOUND) {
        printf("identity %s: unknown\n", fields[1]);
        return 0;
    }
    if (status != KW_OK) {
        fprintf(stderr, "r1_host: line %zu: identity failed: %s\n", line, kw_status_name(status));
        return -1;
    }
    printf("identity %s: instance=%llu activation=", fields[1], (unsigned long long)identity.instance_id);
    if (identity.activation_id == 0) {
        printf("none\n");
    } else {
        printf("%llu\n", (unsigned long long)identity.activation_id);
    }
    return 0;
}

static int command_calls(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    uint32_t service;
    uint32_t operation;

    if (count != 4 || runtime == NULL || parse_service(fields[2], &service) != 0 ||
        parse_operation(fields[3], &operation) != 0) {
        fprintf(stderr, "r1_host: line %zu: malformed calls command\n", line);
        return -1;
    }
    printf(
        "calls %s %u %u: %u\n",
        fields[1],
        service,
        operation,
        call_count(runtime, fields[1], service, operation));
    return 0;
}

static int command_acquire(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    uint64_t caller;
    uint32_t service;
    uint32_t operation;
    kw_call_ref reference;
    kw_status status;

    if (count != 6 || runtime == NULL || parse_u64(fields[2], &caller) != 0 ||
        parse_service(fields[4], &service) != 0 || parse_operation(fields[5], &operation) != 0) {
        fprintf(stderr, "r1_host: line %zu: malformed acquire command\n", line);
        return -1;
    }
    memset(&reference, 0, sizeof(reference));
    status = kw_runtime_acquire(
        runtime->runtime, caller, fields[3], service, operation, &reference);
    if (status == KW_OK) {
        if (store_ref(host, fields[1], &reference) == NULL) {
            fprintf(stderr, "r1_host: line %zu: reference table full\n", line);
            return -1;
        }
        printf("acquire %s: ok\n", fields[1]);
    } else {
        (void)store_ref(host, fields[1], NULL);
        printf("acquire %s: rejected reason=%s\n", fields[1], kw_status_name(status));
    }
    return 0;
}

static int command_call(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    NamedRef *reference;
    uint64_t caller;
    uint32_t service;
    uint32_t operation;
    const char *input_text;
    size_t input_len;
    const uint8_t *input;
    uint64_t capacity_value;
    size_t capacity;
    uint8_t *buffer;
    size_t total;
    size_t out_len = 0;
    kw_status status;
    int intact;

    if (count != 7 || runtime == NULL || parse_u64(fields[2], &caller) != 0 ||
        parse_service(fields[3], &service) != 0 || parse_operation(fields[4], &operation) != 0 ||
        strncmp(fields[5], "in=", 3) != 0 || strncmp(fields[6], "cap=", 4) != 0 ||
        parse_u64(fields[6] + 4, &capacity_value) != 0) {
        fprintf(stderr, "r1_host: line %zu: malformed call command\n", line);
        return -1;
    }
    reference = find_ref(host, fields[1]);
    if (reference == NULL || capacity_value > (uint64_t)(SIZE_MAX - GUARD_BYTES)) {
        fprintf(stderr, "r1_host: line %zu: unknown reference or excess capacity\n", line);
        return -1;
    }
    capacity = (size_t)capacity_value;
    input_text = fields[5] + 3;
    if (strcmp(input_text, "-") == 0) {
        input_len = 0;
        input = NULL;
    } else {
        input_len = strlen(input_text);
        input = (const uint8_t *)input_text;
    }
    total = capacity + GUARD_BYTES;
    buffer = (uint8_t *)malloc(total);
    if (buffer == NULL) {
        fprintf(stderr, "r1_host: out of host memory\n");
        return -1;
    }
    memset(buffer, 0xA5, total);
    status = kw_runtime_call(
        runtime->runtime,
        &reference->value,
        caller,
        service,
        operation,
        input,
        input_len,
        buffer,
        capacity,
        &out_len);
    if (status == KW_OK) {
        intact = out_len <= capacity && range_untouched(buffer, out_len, total);
    } else {
        intact = range_untouched(buffer, 0, total);
    }
    if (!intact) {
        fprintf(stderr, "r1_host: line %zu: output wrote beyond its reported length\n", line);
        free(buffer);
        return -1;
    }
    if (status == KW_OK) {
        printf("call %s: ok out=", fields[1]);
        if (out_len != 0) {
            fwrite(buffer, 1, out_len, stdout);
        } else {
            putchar('-');
        }
        printf(" len=%zu guard=ok\n", out_len);
    } else if (status == KW_ERR_BUFFER_TOO_SMALL) {
        printf("call %s: buffer-too-small required=%zu guard=ok\n", fields[1], out_len);
    } else {
        printf("call %s: %s guard=ok\n", fields[1], kw_status_name(status));
    }
    free(buffer);
    return 0;
}

static int command_output(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    NamedRef *reference;
    uint64_t caller;
    uint64_t capacity_value;
    size_t capacity;
    uint8_t *buffer;
    size_t total;
    size_t out_len = 0;
    kw_status status;
    int intact;

    if (count != 4 || runtime == NULL || parse_u64(fields[2], &caller) != 0 ||
        strncmp(fields[3], "cap=", 4) != 0 || parse_u64(fields[3] + 4, &capacity_value) != 0) {
        fprintf(stderr, "r1_host: line %zu: malformed output command\n", line);
        return -1;
    }
    reference = find_ref(host, fields[1]);
    if (reference == NULL || capacity_value > (uint64_t)(SIZE_MAX - GUARD_BYTES)) {
        fprintf(stderr, "r1_host: line %zu: unknown reference or excess capacity\n", line);
        return -1;
    }
    capacity = (size_t)capacity_value;
    total = capacity + GUARD_BYTES;
    buffer = (uint8_t *)malloc(total);
    if (buffer == NULL) {
        fprintf(stderr, "r1_host: out of host memory\n");
        return -1;
    }
    memset(buffer, 0xA5, total);
    status = kw_runtime_output_copy(
        runtime->runtime, &reference->value, caller, buffer, capacity, &out_len);
    if (status == KW_OK) {
        intact = out_len <= capacity && range_untouched(buffer, out_len, total);
    } else {
        intact = range_untouched(buffer, 0, total);
    }
    if (!intact) {
        fprintf(stderr, "r1_host: line %zu: output copy wrote beyond its reported length\n", line);
        free(buffer);
        return -1;
    }
    if (status == KW_OK) {
        printf("output %s: ok out=", fields[1]);
        if (out_len != 0) {
            fwrite(buffer, 1, out_len, stdout);
        } else {
            putchar('-');
        }
        printf(" len=%zu guard=ok\n", out_len);
    } else if (status == KW_ERR_BUFFER_TOO_SMALL) {
        printf("output %s: buffer-too-small required=%zu guard=ok\n", fields[1], out_len);
    } else {
        printf("output %s: %s guard=ok\n", fields[1], kw_status_name(status));
    }
    free(buffer);
    return 0;
}

static int command_output_release(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    NamedRef *reference;
    uint64_t caller;
    kw_status status;

    if (count != 3 || runtime == NULL || parse_u64(fields[2], &caller) != 0) {
        fprintf(stderr, "r1_host: line %zu: malformed output-release command\n", line);
        return -1;
    }
    reference = find_ref(host, fields[1]);
    if (reference == NULL) {
        fprintf(stderr, "r1_host: line %zu: unknown reference\n", line);
        return -1;
    }
    status = kw_runtime_output_release(runtime->runtime, &reference->value, caller);
    if (status == KW_OK) {
        printf("output-release %s: ok\n", fields[1]);
    } else {
        printf("output-release %s: %s\n", fields[1], kw_status_name(status));
    }
    return 0;
}

static int command_release(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    NamedRef *reference;
    uint64_t caller;
    kw_status status;

    if (count != 3 || runtime == NULL || parse_u64(fields[2], &caller) != 0) {
        fprintf(stderr, "r1_host: line %zu: malformed release command\n", line);
        return -1;
    }
    reference = find_ref(host, fields[1]);
    if (reference == NULL) {
        fprintf(stderr, "r1_host: line %zu: unknown reference\n", line);
        return -1;
    }
    status = kw_runtime_release(runtime->runtime, &reference->value, caller);
    if (status == KW_OK) {
        printf("release %s: ok\n", fields[1]);
    } else {
        printf("release %s: %s\n", fields[1], kw_status_name(status));
    }
    return 0;
}

static int command_revoke(Host *host, char *fields[], size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    uint64_t caller;
    kw_status status;

    if (count != 2 || runtime == NULL || parse_u64(fields[1], &caller) != 0) {
        fprintf(stderr, "r1_host: line %zu: malformed revoke command\n", line);
        return -1;
    }
    status = kw_runtime_revoke(runtime->runtime, caller);
    if (status == KW_OK) {
        printf("revoke %llu: ok\n", (unsigned long long)caller);
    } else {
        printf("revoke %llu: %s\n", (unsigned long long)caller, kw_status_name(status));
    }
    return 0;
}

static int command_revoke_all(Host *host, size_t count, size_t line)
{
    HostRuntime *runtime = selected_runtime(host);
    kw_status status;

    if (count != 1 || runtime == NULL) {
        fprintf(stderr, "r1_host: line %zu: malformed revoke-all command\n", line);
        return -1;
    }
    status = kw_runtime_revoke_all(runtime->runtime);
    if (status == KW_OK) {
        printf("revoke-all: ok\n");
    } else {
        printf("revoke-all: %s\n", kw_status_name(status));
    }
    return 0;
}

static int process_line(Host *host, char *line, size_t line_number)
{
    char *comment;
    char *fields[8];
    int field_count;
    size_t count;

    comment = strchr(line, '#');
    if (comment != NULL) {
        *comment = '\0';
    }
    field_count = split_fields(line, fields, 8);
    if (field_count < 0) {
        fprintf(stderr, "r1_host: line %zu: too many fields\n", line_number);
        return -1;
    }
    if (field_count == 0) {
        return 0;
    }
    count = (size_t)field_count;
    if (strcmp(fields[0], "define") == 0) {
        return command_define(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "runtime") == 0) {
        return command_runtime(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "select") == 0) {
        return command_select(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "install") == 0) {
        return command_install(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "remove") == 0) {
        return command_remove(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "clear") == 0) {
        return command_clear(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "destroy") == 0) {
        return command_destroy(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "state") == 0) {
        return command_state(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "failure") == 0) {
        return command_failure(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "diagnose") == 0) {
        return command_diagnose(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "provider") == 0) {
        return command_provider(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "value") == 0) {
        return command_value(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "policy") == 0) {
        return command_policy(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "identity") == 0) {
        return command_identity(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "calls") == 0) {
        return command_calls(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "acquire") == 0) {
        return command_acquire(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "call") == 0) {
        return command_call(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "output") == 0) {
        return command_output(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "output-release") == 0) {
        return command_output_release(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "release") == 0) {
        return command_release(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "revoke") == 0) {
        return command_revoke(host, fields, count, line_number);
    }
    if (strcmp(fields[0], "revoke-all") == 0) {
        return command_revoke_all(host, count, line_number);
    }
    fprintf(stderr, "r1_host: line %zu: unknown command: %s\n", line_number, fields[0]);
    return -1;
}

static void cleanup_host(Host *host)
{
    size_t index;

    for (index = 0; index < host->runtime_count; ++index) {
        HostRuntime *runtime = &host->runtimes[index];
        if (runtime->alive && runtime->runtime != NULL) {
            kw_runtime_destroy(runtime->runtime);
            runtime->runtime = NULL;
            runtime->alive = 0;
        }
        free_runtime_plugins(runtime);
    }
    free_blueprints(host);
    host->current = -1;
}

static int run_scenario(Host *host, const char *path)
{
    FILE *file = fopen(path, "r");
    char line[2048];
    size_t line_number = 0;
    int result = 0;

    if (file == NULL) {
        fprintf(stderr, "r1_host: cannot open %s: %s\n", path, strerror(errno));
        return -1;
    }
    while (fgets(line, sizeof(line), file) != NULL) {
        size_t length;

        line_number += 1;
        length = strlen(line);
        if (length == sizeof(line) - 1 && line[length - 1] != '\n' && !feof(file)) {
            fprintf(stderr, "r1_host: line %zu: line too long\n", line_number);
            result = -1;
            break;
        }
        event_reset(&host->events);
        if (process_line(host, line, line_number) != 0) {
            result = -1;
            break;
        }
    }
    if (ferror(file)) {
        fprintf(stderr, "r1_host: read error on %s\n", path);
        result = -1;
    }
    if (fclose(file) != 0 && result == 0) {
        fprintf(stderr, "r1_host: close failed on %s\n", path);
        result = -1;
    }
    if (result == 0) {
        size_t index;
        for (index = 0; index < host->runtime_count; ++index) {
            if (host->runtimes[index].alive) {
                fprintf(stderr, "r1_host: scenario ended with live runtimes; destroy every runtime explicitly\n");
                result = -1;
                break;
            }
        }
    }
    cleanup_host(host);
    return result;
}

int main(int argc, char *argv[])
{
    Host *host;
    int result;
    size_t live_after_cleanup;

    if (argc != 2) {
        fprintf(stderr, "usage: r1_host <scenario>\n");
        return 2;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    host = (Host *)calloc(1, sizeof(*host));
    if (host == NULL) {
        fprintf(stderr, "r1_host: out of host memory\n");
        return 1;
    }
    host->current = -1;
    event_reset(&host->events);
    result = run_scenario(host, argv[1]);
    live_after_cleanup = host->tracker.count;
    if (live_after_cleanup != 0) {
        fprintf(stderr, "r1_host: %zu allocations still live\n", live_after_cleanup);
        result = -1;
    }
    tracker_report(&host->tracker);
    free(host);
    return result == 0 ? 0 : 1;
}
