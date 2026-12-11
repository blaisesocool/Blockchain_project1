#include "ecc.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

using Clock = std::chrono::steady_clock;

enum class Operation { keygen, encrypt, decrypt };

static const char* name(Operation operation) {
    switch (operation) {
        case Operation::keygen: return "key_generation";
        case Operation::encrypt: return "encryption";
        case Operation::decrypt: return "decryption";
    }
    throw std::logic_error("unknown operation");
}

static bool samePoint(const Point& p, const Point& q) {
    return p.infinity || q.infinity ? p.infinity == q.infinity : p.x == q.x && p.y == q.y;
}

static std::size_t parseCount(const char* argument, std::size_t minimum, std::size_t maximum) {
    std::string text(argument);
    std::size_t value = 0;
    auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size() ||
        value < minimum || value > maximum) {
        throw std::invalid_argument("count must be between " + std::to_string(minimum) +
                                    " and " + std::to_string(maximum));
    }
    return value;
}

struct Sample {
    std::string suite;
    Operation operation;
    std::size_t messagePoints;
    std::size_t operations;
    std::size_t repeat;
    double totalNs;
};

// Every returned value is checked and consumed after the clock stops.
// Buffers and decryption inputs are allocated/prepared before measurement.
struct Benchmark {
    Curve curve{0, -4, 257, Point(2, 2), 129};
    KeyPair bob = generateKeys(101, curve);
    std::vector<Point> messages;
    std::vector<Ciphertext> decryptionInputs;
    std::vector<KeyPair> keys;
    std::vector<Ciphertext> ciphertexts;
    std::vector<Point> plaintexts;
    std::uint64_t checksum = 0;
    std::size_t verifiedOperations = 0;

    explicit Benchmark(std::size_t capacity)
        : keys(capacity), ciphertexts(capacity), plaintexts(capacity) {
        messages.reserve(capacity);
        decryptionInputs.reserve(capacity);
        for (std::size_t i = 0; i < capacity; ++i) {
            Point message = scalarMultiply(1 + static_cast<Integer>(i % 128), curve.G, curve);
            Integer k = 1 + static_cast<Integer>((i * 37) % 128);
            messages.push_back(message);
            decryptionInputs.push_back(encryptWithK(message, bob.publicKey, k, curve));
        }
    }

    void consume(const Point& point) {
        std::uint64_t value = point.infinity ? 0 :
            1 + static_cast<std::uint64_t>(point.x) * 257 + static_cast<std::uint64_t>(point.y);
        checksum = checksum * 1099511628211ULL + value;
    }

    double measure(Operation operation, std::size_t count) {
        auto start = Clock::now();
        switch (operation) {
            case Operation::keygen:
                for (std::size_t i = 0; i < count; ++i) keys[i] = generateKeys(curve);
                break;
            case Operation::encrypt:
                for (std::size_t i = 0; i < count; ++i)
                    ciphertexts[i] = encrypt(messages[i], bob.publicKey, curve);
                break;
            case Operation::decrypt:
                for (std::size_t i = 0; i < count; ++i)
                    plaintexts[i] = decrypt(decryptionInputs[i], bob.privateKey, curve);
                break;
        }
        auto end = Clock::now();

        for (std::size_t i = 0; i < count; ++i) {
            switch (operation) {
                case Operation::keygen:
                    if (keys[i].privateKey < 1 || keys[i].privateKey >= curve.n ||
                        !samePoint(keys[i].publicKey, generatePublicKey(keys[i].privateKey, curve)))
                        throw std::runtime_error("key-generation verification failed");
                    consume(keys[i].publicKey);
                    break;
                case Operation::encrypt:
                    if (!samePoint(decrypt(ciphertexts[i], bob.privateKey, curve), messages[i]))
                        throw std::runtime_error("encryption round-trip verification failed");
                    consume(ciphertexts[i].C1);
                    consume(ciphertexts[i].C2);
                    break;
                case Operation::decrypt:
                    if (!samePoint(plaintexts[i], messages[i]))
                        throw std::runtime_error("decryption verification failed");
                    consume(plaintexts[i]);
                    break;
            }
        }
        verifiedOperations += count;
        return std::chrono::duration<double, std::nano>(end - start).count();
    }
};

static std::ofstream outputFile(const std::filesystem::path& path) {
    std::ofstream stream(path);
    stream.exceptions(std::ios::failbit | std::ios::badbit);
    stream << std::fixed << std::setprecision(9);
    return stream;
}

// Linear interpolation at rank p*(N-1), applied across repeated measurements.
static double percentile(const std::vector<double>& sorted, double p) {
    double rank = p * static_cast<double>(sorted.size() - 1);
    auto lower = static_cast<std::size_t>(rank);
    auto upper = std::min(lower + 1, sorted.size() - 1);
    return sorted[lower] + (sorted[upper] - sorted[lower]) * (rank - static_cast<double>(lower));
}

static void writeSamples(const std::filesystem::path& directory, const std::vector<Sample>& samples) {
    auto raw = outputFile(directory / "raw_samples.csv");
    raw << "suite,operation,message_points,operations,repeat,total_ns,ns_per_operation\n";
    using Group = std::tuple<std::string, std::string, std::size_t, std::size_t>;
    std::map<Group, std::vector<double>> groups;
    for (const Sample& sample : samples) {
        double operations = static_cast<double>(sample.operations);
        raw << sample.suite << ',' << name(sample.operation) << ',' << sample.messagePoints << ','
            << sample.operations << ',' << sample.repeat << ',' << sample.totalNs << ','
            << sample.totalNs / operations << '\n';
        groups[{sample.suite, name(sample.operation), sample.messagePoints, sample.operations}]
            .push_back(sample.totalNs);
    }
    raw.close();

    auto summary = outputFile(directory / "summary.csv");
    summary << "suite,operation,message_points,operations_per_sample,samples,median_total_ms,"
               "p10_total_ms,p90_total_ms,median_us_per_operation,p10_us_per_operation,"
               "p90_us_per_operation,operations_per_second\n";
    for (auto& [group, values] : groups) {
        std::sort(values.begin(), values.end());
        const auto& [suite, operation, points, count] = group;
        double median = percentile(values, 0.5);
        double p10 = percentile(values, 0.1);
        double p90 = percentile(values, 0.9);
        if (median <= 0) throw std::runtime_error("measurement below clock resolution");
        double operations = static_cast<double>(count);
        summary << suite << ',' << operation << ',' << points << ',' << count << ',' << values.size()
                << ',' << median / 1e6 << ',' << p10 / 1e6 << ',' << p90 / 1e6
                << ',' << median / operations / 1e3 << ',' << p10 / operations / 1e3
                << ',' << p90 / operations / 1e3 << ',' << operations * 1e9 / median << '\n';
    }
    summary.close();
}

static std::string utcTimestamp() {
    std::time_t now = std::time(nullptr);
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &now);
#else
    gmtime_r(&now, &utc);
#endif
    char text[32];
    std::strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return text;
}

static std::string processorIdentifier() {
#ifdef _MSC_VER
    char* value = nullptr;
    std::size_t length = 0;
    _dupenv_s(&value, &length, "PROCESSOR_IDENTIFIER");
    std::string result = value ? value : "not supplied";
    std::free(value);
    return result;
#else
    const char* value = std::getenv("PROCESSOR_IDENTIFIER");
    return value ? value : "not supplied";
#endif
}

static void writeMetadata(const std::filesystem::path& directory, const Benchmark& benchmark,
                          std::size_t repeats, std::size_t batch, const std::string& started) {
    auto metadata = outputFile(directory / "metadata.csv");
    metadata << "key,value\n";
    auto entry = [&](const std::string& key, const std::string& value) {
        metadata << key << ",\"";
        for (char c : value) {
            if (c == '"') metadata << '"';
            metadata << c;
        }
        metadata << "\"\n";
    };
    entry("started_utc", started);
    entry("compiler", ECC_BENCH_COMPILER);
    entry("build_config", ECC_BENCH_BUILD_CONFIG);
#ifdef _MSVC_LANG
    entry("cxx_standard", std::to_string(_MSVC_LANG));
#else
    entry("cxx_standard", std::to_string(__cplusplus));
#endif
#ifdef _WIN32
    entry("platform", "Windows");
#elif defined(__APPLE__)
    entry("platform", "macOS");
#else
    entry("platform", "Unix");
#endif
    entry("processor_identifier", processorIdentifier());
    entry("logical_processors", std::to_string(std::thread::hardware_concurrency()));
    entry("curve", "E257(0,-4), G=(2,2), n=129");
    entry("recipient", "private scalar 101, public point (197,167)");
    entry("repeats", std::to_string(repeats));
    entry("latency_batch_size", std::to_string(batch));
    entry("warmup_operations_per_function", "128");
    entry("workload_sizes", "1;4;16;64;256;1024");
    entry("clock", "std::chrono::steady_clock");
    entry("clock_period_ns", std::to_string(1e9 * Clock::period::num / Clock::period::den));
    entry("schedule_seed", "42 (measurement ordering only)");
    entry("random_source", "std::random_device for timed key generation and encryption");
    entry("timed_work", "public function calls and writes into preallocated result buffers; validation included");
    entry("excluded_work", "input preparation; allocations; warm-up; result checks; checksum; console and file I/O");
    entry("percentiles", "linear interpolation at p*(N-1); p10 to p90 is a spread, not a confidence interval");
    entry("latency_statistic", "median and percentiles of batch-average times, not individual-call latency percentiles");
    entry("verified_operations_including_warmup", std::to_string(benchmark.verifiedOperations));
    entry("checksum", std::to_string(benchmark.checksum));
    metadata.close();
}

int main(int argc, char** argv) {
    try {
        if (argc > 4 || (argc == 2 && std::string(argv[1]) == "--help")) {
            std::cout << "Usage: ecc_bench [output_directory] [repeats: 3..1000] "
                         "[latency_batch_size: 1..100000]\n";
            return argc > 4 ? 1 : 0;
        }
        std::filesystem::path directory = argc > 1 ? argv[1] : "ECC/results";
        std::size_t repeats = argc > 2 ? parseCount(argv[2], 3, 1000) : 30;
        std::size_t batch = argc > 3 ? parseCount(argv[3], 1, 100000) : 512;
        std::filesystem::create_directories(directory);
        std::string started = utcTimestamp();
        Benchmark benchmark(std::max<std::size_t>(1024, batch));
        const std::array<Operation, 3> operations{
            Operation::keygen, Operation::encrypt, Operation::decrypt};
        for (Operation operation : operations) benchmark.measure(operation, 128);

        std::vector<std::pair<Operation, std::size_t>> workloads;
        for (std::size_t count : {1U, 4U, 16U, 64U, 256U, 1024U}) {
            workloads.emplace_back(Operation::encrypt, count);
            workloads.emplace_back(Operation::decrypt, count);
        }
        std::mt19937 schedule(42); // Measurement ordering, never keys or encryption scalars.
        std::vector<Sample> samples;
        samples.reserve(repeats * (operations.size() + workloads.size()));
        std::cout << "ECC benchmark: " << ECC_BENCH_BUILD_CONFIG << ", " << ECC_BENCH_COMPILER
                  << ", " << repeats << " repeats, " << batch << " operations per latency sample.\n";
        for (std::size_t repeat = 0; repeat < repeats; ++repeat) {
            // Rotate operation order and shuffle workload order to reduce timing-order bias.
            for (std::size_t i = 0; i < operations.size(); ++i) {
                Operation operation = operations[(repeat + i) % operations.size()];
                samples.push_back({"latency", operation, 1, batch, repeat + 1,
                                   benchmark.measure(operation, batch)});
            }
            std::shuffle(workloads.begin(), workloads.end(), schedule);
            for (const auto& [operation, count] : workloads)
                samples.push_back({"workload", operation, count, count, repeat + 1,
                                   benchmark.measure(operation, count)});
            std::cout << "Completed repeat " << repeat + 1 << '/' << repeats << '\n';
        }
        writeSamples(directory, samples);
        writeMetadata(directory, benchmark, repeats, batch, started);
        std::cout << "Saved " << samples.size() << " timing samples to " << directory.string()
                  << ". Verified " << benchmark.verifiedOperations << " operations, checksum "
                  << benchmark.checksum << ".\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "ECC benchmark failed: " << error.what() << '\n';
        return 1;
    }
}
