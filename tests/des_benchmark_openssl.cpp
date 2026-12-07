#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <functional>
#include <random>
#include <string>
#include <vector>

#include "../DES/des.h"
#include "../DES/keys.h"

static const auto g_subkeys = keys::generate_all_subkeys(0x133457799BBCDFF1ULL);

static inline uint64_t my_encrypt_block(uint64_t block)
{
    return des::encrypt_block(block, g_subkeys);
}

static OSSL_PROVIDER *g_legacy, *g_default;
static EVP_CIPHER* g_cipher;
static EVP_CIPHER_CTX* g_ctx;

static inline uint64_t bswap64(uint64_t x)
{
    x = ((x & 0x00FF00FF00FF00FFULL) << 8)  | ((x >> 8)  & 0x00FF00FF00FF00FFULL);
    x = ((x & 0x0000FFFF0000FFFFULL) << 16) | ((x >> 16) & 0x0000FFFF0000FFFFULL);
    return (x << 32) | (x >> 32);
}

static inline uint64_t lib_encrypt_block(uint64_t block)
{
    int outl = 0;
    EVP_EncryptUpdate(g_ctx, reinterpret_cast<unsigned char*>(&block), &outl,
                      reinterpret_cast<const unsigned char*>(&block), 8);
    return block;
}

struct Impl {
    const char* name;
    bool library;
    std::function<void(std::vector<uint64_t>&)> run;
};

static const char* verdict(bool ok) { return ok ? "PASS" : "FAIL"; }

int main(int argc, char** argv)
{
    using clock = std::chrono::steady_clock;

    const char* csv_path = (argc > 1) ? argv[1] : "des_comparison.csv";
    const int   trials   = (argc > 2) ? std::max(1, std::atoi(argv[2])) : 7;

    std::ofstream csv(csv_path);
    if (!csv) { std::fprintf(stderr, "cannot open %s for writing\n", csv_path); return 1; }

    const std::string equiv_path = std::string(csv_path).substr(0, std::string(csv_path).rfind('.')) + "_equiv.csv";
    std::ofstream equiv(equiv_path);
    if (!equiv) { std::fprintf(stderr, "cannot open %s for writing\n", equiv_path.c_str()); return 1; }

    g_legacy  = OSSL_PROVIDER_load(nullptr, "legacy");
    g_default = OSSL_PROVIDER_load(nullptr, "default");
    if (!g_legacy || !g_default) {
        std::fprintf(stderr, "could not load OpenSSL providers\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }
    g_cipher = EVP_CIPHER_fetch(nullptr, "des-ECB", nullptr);
    g_ctx    = EVP_CIPHER_CTX_new();
    const unsigned char key_bytes[8] = {0x13,0x34,0x57,0x79,0x9B,0xBC,0xDF,0xF1};
    if (!g_cipher || !EVP_EncryptInit_ex2(g_ctx, g_cipher, key_bytes, nullptr, nullptr)) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    EVP_CIPHER_CTX_set_padding(g_ctx, 0);

    {
        const unsigned char pt[8]       = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF};
        const unsigned char expected[8] = {0x85,0xE8,0x13,0x54,0x0F,0x0A,0xB4,0x05};
        unsigned char out[16]; int outl = 0;
        EVP_EncryptUpdate(g_ctx, out, &outl, pt, 8);
        if (outl != 8 || std::memcmp(out, expected, 8) != 0) {
            std::fprintf(stderr, "library sanity check FAILED\n");
            return 1;
        }
    }
    if (my_encrypt_block(0x0123456789ABCDEFULL) != 0x85E813540F0AB405ULL) {
        std::fprintf(stderr, "YOUR implementation fails the standard test vector\n");
        return 1;
    }
    std::printf("standard test vector: both implementations PASS\n\n");

    {
        std::ofstream tex("des_samples.tex");
        if (!tex) { std::fprintf(stderr, "cannot open des_samples.tex\n"); return 1; }

        std::vector<uint64_t> samples = {0x0123456789ABCDEFULL};
        std::mt19937_64 sample_rng(42);
        for (int i = 0; i < 7; ++i) samples.push_back(sample_rng());

        tex << "\\begin{table}[ht]\n\\centering\n"
            << "\\caption{des-ECB ciphertexts, key \\texttt{133457799BBCDFF1}}\n"
            << "\\label{tab:des-samples}\n"
            << "\\begin{tabular}{lll}\n\\hline\n"
            << "Plaintext & Own implementation & OpenSSL \\\\\n\\hline\n";
        std::printf("%-16s  %-16s  %-16s\n", "plaintext", "custom", "openssl");

        for (uint64_t p : samples) {
            const unsigned long long pt   = p;
            const unsigned long long custom = my_encrypt_block(p);
            const unsigned long long lib  = bswap64(lib_encrypt_block(bswap64(p)));
            std::printf("%016llX  %016llX  %016llX\n", pt, custom, lib);
            char row[128];
            std::snprintf(row, sizeof row,
                "\\texttt{%016llX} & \\texttt{%016llX} & \\texttt{%016llX} \\\\\n", pt, custom, lib);
            tex << row;
        }
        tex << "\\hline\n\\end{tabular}\n\\end{table}\n";
        std::printf("\nwrote des_samples.tex\n\n");
    }

    std::vector<Impl> impls = {
        {"custom", false, [](std::vector<uint64_t>& d) {
            for (auto& b : d) b = my_encrypt_block(b); }},
        {"openssl_per_block", true, [](std::vector<uint64_t>& d) {
            for (auto& b : d) b = lib_encrypt_block(b); }},
        {"openssl_bulk", true, [](std::vector<uint64_t>& d) {
            int outl = 0;
            auto* p = reinterpret_cast<unsigned char*>(d.data());
            EVP_EncryptUpdate(g_ctx, p, &outl, p, static_cast<int>(d.size() * 8)); }},
    };

    csv   << "impl,exp,bytes,blocks,trial,seconds\n";
    equiv << "exp,bytes,blocks,single_pass_per_block,single_pass_bulk,after_timing_per_block,after_timing_bulk,mismatched_blocks\n";

    std::printf("%-18s %4s %12s %6s %12s %12s\n", "impl", "exp", "bytes", "reps", "median s", "median MB/s");

    std::mt19937_64 rng(42);
    uint64_t sink = 0;
    bool all_ok = true;

    struct EquivRow { int exp; size_t bytes; bool a, b, c, d; size_t bad; };
    std::vector<EquivRow> equiv_rows;

    for (int exp = 10; exp <= 26; ++exp)
    {
        const size_t bytes  = size_t(1) << exp;
        const size_t blocks = bytes / 8;
        const size_t reps   = std::max<size_t>(1, (size_t(1) << 20) / bytes);

        std::vector<uint64_t> base(blocks);
        for (auto& b : base) b = rng();

        size_t bad = 0;
        bool sp_pb, sp_bulk;
        {
            std::vector<uint64_t> custom = base, pb = base, bulk = base;
            for (auto& b : pb)   b = bswap64(b);
            for (auto& b : bulk) b = bswap64(b);
            impls[0].run(custom);
            impls[1].run(pb);
            impls[2].run(bulk);
            size_t bad_pb = 0, bad_bulk = 0;
            for (size_t i = 0; i < blocks; ++i) {
                if (bswap64(pb[i])   != custom[i]) ++bad_pb;
                if (bswap64(bulk[i]) != custom[i]) ++bad_bulk;
            }
            sp_pb = (bad_pb == 0); sp_bulk = (bad_bulk == 0);
            bad = bad_pb + bad_bulk;
        }

        std::vector<std::vector<uint64_t>> bufs(impls.size(), base);
        for (size_t i = 0; i < impls.size(); ++i)
            if (impls[i].library) for (auto& b : bufs[i]) b = bswap64(b);
        std::vector<std::vector<double>> times(impls.size());

        for (size_t i = 0; i < impls.size(); ++i) {
            std::vector<uint64_t> w(base.begin(), base.begin() + std::min<size_t>(blocks, 1000));
            impls[i].run(w);
            for (auto b : w) sink ^= b;
        }

        for (int t = 0; t < trials; ++t)
            for (size_t i = 0; i < impls.size(); ++i) {
                auto start = clock::now();
                for (size_t r = 0; r < reps; ++r) impls[i].run(bufs[i]);
                auto end = clock::now();
                const double sec = std::chrono::duration<double>(end - start).count() / reps;
                times[i].push_back(sec);
                csv << impls[i].name << ',' << exp << ',' << bytes << ',' << blocks << ','
                    << t << ',' << sec << '\n';
            }

        size_t bad_pb2 = 0, bad_bulk2 = 0;
        for (size_t i = 0; i < blocks; ++i) {
            if (bswap64(bufs[1][i]) != bufs[0][i]) ++bad_pb2;
            if (bswap64(bufs[2][i]) != bufs[0][i]) ++bad_bulk2;
        }
        bad += bad_pb2 + bad_bulk2;
        const bool at_pb = (bad_pb2 == 0), at_bulk = (bad_bulk2 == 0);

        const bool ok = sp_pb && sp_bulk && at_pb && at_bulk;
        all_ok = all_ok && ok;
        equiv_rows.push_back({exp, bytes, sp_pb, sp_bulk, at_pb, at_bulk, bad});
        equiv << exp << ',' << bytes << ',' << blocks << ','
              << verdict(sp_pb) << ',' << verdict(sp_bulk) << ','
              << verdict(at_pb) << ',' << verdict(at_bulk) << ',' << bad << '\n';

        for (size_t i = 0; i < impls.size(); ++i) {
            for (auto b : bufs[i]) sink ^= b;
            auto v = times[i];
            std::sort(v.begin(), v.end());
            const double med = v[v.size() / 2];
            std::printf("%-18s %4d %12zu %6zu %12.6f %12.2f\n",
                        impls[i].name, exp, bytes, reps, med, bytes / 1e6 / med);
        }
    }

    std::printf("\nCiphertext equivalence (own des vs OpenSSL, same key and plaintext)\n");
    std::printf("%4s %12s %12s %12s %14s %12s\n", "exp", "bytes", "1-pass/blk", "1-pass/bulk", "after-timing", "mismatches");
    for (auto& r : equiv_rows)
        std::printf("%4d %12zu %12s %12s %14s %12zu\n", r.exp, r.bytes, verdict(r.a), verdict(r.b),
                    verdict(r.c && r.d), r.bad);
    std::printf("\nOVERALL: %s\n", all_ok ? "all ciphertexts identical" : "MISMATCH FOUND - results invalid");

    std::printf("\n(checksum %llx)\n", (unsigned long long)sink);
    std::printf("\nwrote %s and %s\n", csv_path, equiv_path.c_str());
    csv.close();
    equiv.close();

    EVP_CIPHER_CTX_free(g_ctx);
    EVP_CIPHER_free(g_cipher);
    OSSL_PROVIDER_unload(g_legacy);
    OSSL_PROVIDER_unload(g_default);

    std::string cmd = std::string("python3 \"") + PLOT_SCRIPT + "\" \"" + csv_path + "\"";
    std::printf("\nrunning: %s\n", cmd.c_str());
    int rc = std::system(cmd.c_str());
    if (rc != 0) std::printf("plot script failed (exit code %d)\n", rc);
    return all_ok ? 0 : 2;
}