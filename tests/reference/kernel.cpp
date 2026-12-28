// Public chain data only. Exercise both production search directions.
#include <kernel.h>
#include <kernel_worker.h>
#include <iostream>

static void check(bool testnet, const char *prefix, uint32_t source, int64_t value,
                  uint32_t time, const char *proof) {
    args_bool::fTestNet = testnet;
    auto kernel = strenc::ParseHex(prefix);
    if (kernel.size() != 24) throw std::runtime_error("invalid kernel");
    const uint32_t bits = 0x1d1fffff;
    std::pair<uint32_t, uint32_t> interval(time, time-1);
    std::pair<uint256, uint32_t> hit;
    if (!KernelWorker::ScanKernelBackward(kernel.data(), bits, source, value, interval, hit) ||
        hit.second != time || hit.first.GetHex() != proof)
        throw std::runtime_error("backward stake search disagrees with validated block");
    KernelWorker forward(kernel.data(), bits, source, value, time, time+1);
    forward.Do();
    if (forward.GetSolutions().size() != 1 || forward.GetSolutions()[0] != hit)
        throw std::runtime_error("forward stake search disagrees with validated block");
    std::cout << (testnet ? "Testnet" : "Mainnet") << " stake kernel OK " << proof << std::endl;
}

int main() try {
    // First Mainnet stake at height 720 and the isolated Rust fixture at height 176.
    check(false, "159fd5100fb39ad84c1e685b51000000ca1d685b00000000", 1533550026, 860000000000LL,
          1533581635, "00020f0f96168cf571bc56e5b295495af32821a4ba5e1500fefc2947cabc8394");
    check(true, "0d000000000000004805ee69510000004805ee6900000000", 1777206600, 3000000,
          1785385353, "00000217010fc874d0fbe09a930c8cd3b82945714bc80a52b998c2911dc40988");
    return 0;
} catch (const std::exception &e) {
    std::cerr << e.what() << std::endl;
    return 1;
}
