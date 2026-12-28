// Generate two isolated address book fixtures. No networking or wallet.
// Use the same object files as src/test/v4.cpp in src/Makefile.sqm1.
// Pass a fresh, empty directory and use it as HOME.
#include <db_addr.h>
#include <block/block_info.h>
#include <fstream>
#include <iostream>

int main(int argc, char **argv) try {
    if (argc != 2 || !fs::is_directory(argv[1]) || !fs::is_empty(argv[1])) return 1;
    args_bool::fTestNet = false;
    map_arg::SoftSetArg("-datadir", argv[1]);
    if (!CSqliteDBEnv::get_instance().Open(argv[1])) return 2;
    CAddrMan peers;
    auto add = [&](const char *ip, unsigned short port, uint64_t services, bool tried) {
        in_addr v4{};
        if (inet_pton(AF_INET, ip, &v4) != 1) throw std::runtime_error("IPv4");
        CAddress addr(CService(v4, port), services, 1700000000U);
        if (!peers.Add(addr, addr)) throw std::runtime_error("Add");
        if (tried) peers.Good(addr, 1700000010);
    };
    add("202.229.112.55", 21587, 1, true);
    add("45.77.170.232", 6350, 1, false);
    add("49.212.13.134", 21588, 1, false); // RPC must be excluded
    add("133.167.96.111", 21587, 0, false); // no full-node service
    {
        CAddrDB db;
        CAddrMan copy;
        if (!db.Write(peers) || !db.Read(copy) || copy.size() != peers.size()) return 3;
    }
    // Flat format from the former src/db_addr.cpp at 94985b94e.
    CDataStream flat(0, 0);
    flat << FLATDATA(block_info::gpchMessageStart) << peers;
    const uint256 sum = hash_basis::Hash(flat.begin(), flat.end());
    flat << sum;
    std::ofstream out(std::string(argv[1]) + "/peers.dat", std::ios::binary);
    out.write(&flat[0], flat.size());
    return out.good() ? 0 : 4;
} catch (const std::exception &err) {
    std::cerr << err.what() << std::endl;
    return 5;
}
