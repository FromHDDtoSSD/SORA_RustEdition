// Local interoperability test only. Use the real C++ wallet, kernel search,
// signing, block validation and P2P stack with a historical search interval.
#include <txdb.h>
#include <miner.h>
#include <kernel_worker.h>
#include <block/block_process.h>
#include <miner/diff.h>
#include <file_operate/iofs.h>
#include <fstream>

static void require(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

void miner::ThreadStakeMiner(void *arg) try {
    if (!args_bool::fTestNet || !map_arg::GetBoolArg("-interop")) return;
    const fs::path dir = iofs::GetDataDir();
    while (!args_bool::fShutdown && !fs::exists(dir / "mint.once")) util::Sleep(50);
    if (args_bool::fShutdown) return;
    LOCK(block_process::cs_main);
    CBlockIndex *prev = block_info::pindexBest;
    require(prev && prev->get_nHeight() == 177 && prev->get_nTime() == 1787124880, "wrong chain");
    CBlock received;
    require(received.ReadFromDisk(prev) && received.IsProofOfStake() && received.CheckBlockSignature(),
            "Rust block signature");
    received.set_vchBlockSig().back() ^= 1;
    require(!received.CheckBlockSignature(), "modified Rust block signature accepted");

    CWallet &wallet = *static_cast<CWallet *>(arg);
    CFirmKey fixture;
    fixture.SetSecret(CSecret(32, 1), true);
    require(wallet.LoadKey(fixture), "load test key");
    require(wallet.ScanForWalletTransactions(block_info::pindexGenesisBlock, true) > 0, "scan wallet");
    std::pair<uint32_t, uint32_t> interval(1787340880, 1787124880);
    MidstateMap inputs;
    require(FillMap(&wallet, interval.first, inputs) && !inputs.empty(), "eligible inputs");
    uint32_t bits = diff::spacing::GetNextTargetRequired(prev, true);
    for (auto &item : inputs) {
        auto &kernel = item.second.first;
        auto &coin = item.second.second;
        std::pair<uint256, uint32_t> hit;
        require(kernel.size() == 24, "bad kernel");
        if (!KernelWorker::ScanKernelBackward(kernel.data(), bits, coin.first, coin.second, interval, hit))
            continue;
        KernelWorker forward(kernel.data(), bits, coin.first, coin.second, hit.second, hit.second+1);
        forward.Do();
        require(forward.GetSolutions().size() == 1 && forward.GetSolutions()[0] == hit, "scan directions disagree");
        CFirmKey key;
        CTransaction stake;
        uint256 txid = item.first.first;
        require(wallet.CreateCoinStake(txid, item.first.second, hit.second, bits, stake, key), "create coinstake");
        std::unique_ptr<CBlock> block(CreateNewBlock(&wallet, &stake));
        require(bool(block), "create block");
        unsigned int nonce = 0;
        IncrementExtraNonce(block.get(), prev, nonce);
        require(key.Sign(block->GetPoHash(), block->set_vchBlockSig()), "sign block");
        require(CheckStake(block.get(), wallet), "check stake");
        std::ofstream((dir / "mint.result").string()) << block->GetPoHash().GetHex() << std::endl;
        return;
    }
    throw std::runtime_error("no kernel");
} catch (const std::exception &err) {
    std::ofstream((iofs::GetDataDir() / "mint.result").string()) << "ERROR " << err.what() << std::endl;
}
