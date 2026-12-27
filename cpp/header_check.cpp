// Compile the public C ABI header as C++20 and link one exported symbol.
#include "kernway.h"
#include "kernway_isolated.h"
#include "kernway_worker.h"

#include <cstdio>
#include <cstring>
#include <type_traits>

int main()
{
    kw_plugin_desc desc{};
    desc.struct_size = sizeof(desc);
    desc.abi_version = KW_ABI_VERSION;
    desc.required_services = nullptr;
    desc.required_services_count = 0;
    desc.promised_services = nullptr;
    desc.promised_services_count = 0;
    desc.start = nullptr;
    desc.user_data = nullptr;

    kw_identity_config identity{};
    identity.struct_size = sizeof(identity);
    identity.api_version = KW_MANAGED_API_VERSION;
    identity.next_instance_id = 1;
    identity.next_activation_id = 1;
    identity.next_handle_id = 1;

    kw_policy_request request{};
    request.caller = 1;
    request.instance = "example";
    request.instance_id = 1;
    request.activation_id = 1;
    request.service = 1;
    request.operation = 1;
    request.phase = KW_POLICY_CALL;

    kw_instance_identity observed{};
    kw_call_ref reference{};
    static_assert(std::is_copy_assignable<kw_call_ref>::value, "references are host-owned values");
    static_assert(std::is_standard_layout<kw_call_ref>::value, "opaque reference storage stays plain");
    kw_iso_plugin_desc isolated{};
    isolated.struct_size = sizeof(isolated);
    isolated.api_version = KW_ISOLATED_API_VERSION;
    isolated.instance_id = "consumer";
    isolated.worker_path = "consumer.exe";
    isolated.scope = 0;
    isolated.required_services = nullptr;
    isolated.required_services_count = 0;
    isolated.optional_services = nullptr;
    isolated.optional_services_count = 0;
    isolated.promised_services = nullptr;
    isolated.promised_services_count = 0;
    isolated.operations = nullptr;
    isolated.operations_count = 0;
    kw_iso_instance_info instance{};
    kw_iso_stats statistics{};
    kw_worker_api worker_api{};
    kw_worker_plugin worker_plugin{};
    static_assert(std::is_standard_layout<kw_iso_plugin_desc>::value, "isolated descriptor is a plain C value");
    static_assert(sizeof(decltype(kw_iso_instance_info::exit_code)) == sizeof(unsigned), "exit status is observable");

    if (desc.struct_size != sizeof(kw_plugin_desc) || identity.api_version != 1u ||
        request.phase != KW_POLICY_CALL ||
        std::strcmp(kw_status_name(KW_OK), "ok") != 0 ||
        std::strcmp(kw_status_name(KW_ERR_STALE_REFERENCE), "stale-reference") != 0 ||
        std::strcmp(kw_status_name(KW_ERR_BINDING_MISMATCH), "binding-mismatch") != 0 ||
        std::strcmp(kw_status_name(KW_ERR_CALLER_MISMATCH), "caller-mismatch") != 0 ||
        std::strcmp(kw_status_name(KW_ERR_POLICY_DENIED), "policy-denied") != 0 ||
        std::strcmp(kw_status_name(KW_ERR_POLICY_ERROR), "policy-error") != 0 ||
        std::strcmp(kw_status_name(KW_ERR_TARGET_FAILED), "target-failed") != 0 ||
        std::strcmp(kw_status_name(KW_ERR_IDENTITY_EXHAUSTED), "identity-exhausted") != 0 ||
        std::strcmp(kw_status_name(KW_ERR_OUTPUT_PENDING), "output-pending") != 0 ||
        std::strcmp(kw_status_name(KW_ERR_PERMISSION_REVOKED), "permission-revoked") != 0 ||
        std::strcmp(kw_status_name(KW_ERR_AMBIGUOUS_PROVIDER), "ambiguous-provider") != 0 ||
        std::strcmp(kw_iso_backend_name(), "windows-appcontainer-job-overlapped-pipe-v1") != 0 ||
        kw_iso_create(nullptr) != KW_ERR_INVALID_ARGUMENT ||
        kw_iso_get_stats(nullptr, &statistics) != KW_ERR_INVALID_ARGUMENT ||
        kw_iso_providers(nullptr, 0, 1, nullptr, 0, nullptr) != KW_ERR_INVALID_ARGUMENT ||
        worker_api.api_version != 0u || worker_plugin.struct_size != 0u ||
        instance.state != KW_ISO_STOPPED || sizeof(isolated) == 0 ||
        kw_runtime_set_policy(nullptr, nullptr, nullptr) != KW_ERR_INVALID_ARGUMENT ||
        kw_runtime_acquire(nullptr, 1, "example", 1, 1, &reference) != KW_ERR_INVALID_ARGUMENT ||
        kw_runtime_identity(nullptr, "example", &observed) != KW_ERR_INVALID_ARGUMENT) {
        return 1;
    }
    std::puts("PASS C++20 header and C ABI link check");
    return 0;
}
