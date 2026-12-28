// Only the Linux interoperability test links this file. Production time(),
// wallet RPC and P2P validation stay unchanged. Run the wallet clock just
// before the historical PoS kernel at 1787203467, advancing in real seconds.
#include <ctime>
#include <util/args.h>

extern "C" std::time_t __real_time(std::time_t *);
extern "C" std::time_t __wrap_time(std::time_t *out) {
    const std::time_t now = __real_time(nullptr);
    if (!args_bool::fTestNet) return out ? (*out = now) : now;
    static const std::time_t start = now;
    const std::time_t result = 1787201667 + (now - start);
    if (out) *out = result;
    return result;
}
