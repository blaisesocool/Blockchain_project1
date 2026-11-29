#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <random>
#include <vector>

#include "des.h"

int main(int argc, char** argv)
{


    using clock = std::chrono::steady_clock;

    constexpr uint64_t key = 0x133457799BBCDFF1ULL;
    std::mt19937_64 rng(42);
    const char* csv_path = (argc > 1) ? argv[1] : "des_benchmark.csv";
    std::ofstream csv(csv_path);
    if (!csv) {
        std::fprintf(stderr, "cannot open %s for writing\n", csv_path);
        return 1;
    }
    csv << "exp,bytes,blocks,seconds,throughput_MBps,ns_per_block\n";

    std::printf("%4s %12s %10s %12s %14s %14s\n",
                "exp", "bytes", "blocks", "time (s)", "MB/s", "ns/block");

    uint64_t sink = 0;   // keeps the compiler from optimizing the work away

    for (int exp = 10; exp <= 26; ++exp)
    {
        const size_t bytes  = size_t(1) << exp;
        const size_t blocks = bytes / 8;

        std::vector<uint64_t> data(blocks);
        for (auto& b : data) b = rng();

        // Repeat small messages so the measured time isn't dominated by clock resolution.
        const size_t reps = std::max<size_t>(1, (size_t(1) << 20) / bytes);

        // Warm-up (not timed).
        for (size_t b = 0; b < std::min<size_t>(blocks, 1000); ++b)
            sink ^= des::encrypt_block(data[b], key);

        auto start = clock::now();
        for (size_t r = 0; r < reps; ++r)
            for (size_t b = 0; b < blocks; ++b)
                data[b] = des::encrypt_block(data[b], key);
        auto end = clock::now();

        for (auto b : data) sink ^= b;

        const double seconds = std::chrono::duration<double>(end - start).count() / reps;
        const double mbps    = bytes / 1e6 / seconds;
        const double ns_blk  = seconds * 1e9 / blocks;

        std::printf("%4d %12zu %10zu %12.6f %14.2f %14.1f\n",
                    exp, bytes, blocks, seconds, mbps, ns_blk);
        csv << exp << ',' << bytes << ',' << blocks << ',' << seconds << ','
            << mbps << ',' << ns_blk << '\n';
    }

    std::printf("\n(checksum %llx)\n", (unsigned long long)sink);
    std::printf("\nwrote %s\n", csv_path);
    csv.close();   // make sure everything is flushed before Python reads it

    std::string cmd = std::string("python3 \"") + PLOT_SCRIPT + "\" \"" + csv_path + "\"";
    std::printf("\nrunning: %s\n", cmd.c_str());
    int rc = std::system(cmd.c_str());
    if (rc != 0)
        std::printf("plot script failed (exit code %d)\n", rc);
    return 0;
}