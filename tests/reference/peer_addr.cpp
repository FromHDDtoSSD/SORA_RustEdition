// Reproduce tests/data/cpp-addr.bin with the C++ node serializer.
// Link like src/test/v4.cpp in src/Makefile.sqm1 and pass an output path.
#include <block/transaction.h>
#include <block/block.h>
#include <protocol.h>
#include <fstream>

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    CDataStream stream(SER_NETWORK, version::PROTOCOL_VERSION);
    std::vector<CAddress> peers;
    for (const char *ip : {"8.8.8.8", "127.0.0.1"}) {
        in_addr v4{};
        if (inet_pton(AF_INET, ip, &v4) != 1) return 1;
        peers.emplace_back(CService(v4, 21587), protocol::NODE_NETWORK, 1700000000U);
    }
    stream << peers;
    std::ofstream out(argv[1], std::ios::binary);
    out.write(&stream[0], stream.size());
    return out.good() ? 0 : 1;
}
