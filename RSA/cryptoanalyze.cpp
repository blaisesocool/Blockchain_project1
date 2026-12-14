// Educational trial-division attack against locally generated custom RSA keys.
// The 70-bit cap is deliberate: this is not a tool for external or real RSA keys.
//
// Usage:
//   ./rsa_factor_attack
//   ./rsa_factor_attack --max-bits 64 --trials 3 --time-limit 2 --csv RSA/factor_results.csv

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rsa.h"

using namespace std;
using rsa::PrivateKey;
using rsa::PublicKey;
using Clock = chrono::steady_clock;

namespace {

constexpr int MAX_MODULUS_BITS = 128;
constexpr uint64_t SIEVE_SEGMENT_SIZE = 1U << 20;

struct Row {
    int bits;
    int completedTrials;
    int requestedTrials;
    double meanSeconds;
    double minSeconds;
    double maxSeconds;
    bool allRecovered;
};

struct TimeoutError : runtime_error {
    using runtime_error::runtime_error;
};

unsigned parseUnsigned(string_view value, const string& option) {
    unsigned parsed = 0;
    const auto result = from_chars(value.data(), value.data() + value.size(), parsed);
    if (result.ec != errc{} || result.ptr != value.data() + value.size()) {
        throw invalid_argument("invalid value for " + option + ": " + string(value));
    }
    return parsed;
}

double parsePositiveDouble(string_view value, const string& option) {
    size_t parsedLength = 0;
    const string text(value);
    double parsed;
    try {
        parsed = stod(text, &parsedLength);
    } catch (const exception&) {
        throw invalid_argument("invalid value for " + option + ": " + text);
    }
    if (parsedLength != text.size() || !isfinite(parsed) || parsed <= 0.0 ||
        parsed > 3600.0) {
        throw invalid_argument(option + " must be greater than 0 and at most 3600 seconds");
    }
    return parsed;
}

void printUsage(const char* executable) {
    cerr << "Usage: " << executable
         << " [--start-bits N] [--max-bits N] [--trials N]"
            " [--time-limit SECONDS] [--csv PATH]\n"
         << "Generates and attacks local toy RSA keys; modulus size is capped at "
         << MAX_MODULUS_BITS << " bits.\n";
}

void parseArguments(int argc, char* argv[], int& startBits, int& maxBits,
                    int& trials, double& timeLimit, string& csvPath) {
    for (int i = 1; i < argc; ++i) {
        const string option = argv[i];
        if (option == "--help") {
            printUsage(argv[0]);
            exit(0);
        }
        if (i + 1 >= argc) {
            throw invalid_argument("missing value for " + option);
        }
        const string value = argv[++i];
        if (option == "--start-bits") {
            startBits = static_cast<int>(parseUnsigned(value, option));
        } else if (option == "--max-bits") {
            maxBits = static_cast<int>(parseUnsigned(value, option));
        } else if (option == "--trials") {
            trials = static_cast<int>(parseUnsigned(value, option));
        } else if (option == "--time-limit") {
            timeLimit = parsePositiveDouble(value, option);
        } else if (option == "--csv") {
            csvPath = value;
        } else {
            throw invalid_argument("unknown option: " + option);
        }
    }

    if (startBits < 4 || maxBits < startBits || maxBits > MAX_MODULUS_BITS) {
        throw invalid_argument("require 4 <= --start-bits <= --max-bits <= " +
                               to_string(MAX_MODULUS_BITS));
    }
    if (trials < 1 || trials > 100) {
        throw invalid_argument("--trials must be between 1 and 100");
    }
}

void makeKeyWithExactModulusBits(int bits, PublicKey& pub, PrivateKey& priv) {
    do {
        rsa::generateKeys(bits, pub, priv);
    } while (mpz_sizeinbase(pub.n.get_mpz_t(), 2) != static_cast<size_t>(bits));
}

pair<mpz_class, mpz_class> factorByTrialDivision(const mpz_class& n,
                                                 double timeLimitSeconds) {
    const auto start = Clock::now();
    const auto exceededTimeLimit = [&]() {
        return chrono::duration<double>(Clock::now() - start).count() >
               timeLimitSeconds;
    };
    if (n % 2 == 0) return {2, n / 2};
    if (n % 3 == 0) return {3, n / 3};

    mpz_class root;
    mpz_sqrt(root.get_mpz_t(), n.get_mpz_t());
    const uint64_t limit = root.get_ui();
    const uint64_t baseLimit = static_cast<uint64_t>(
        sqrt(static_cast<long double>(limit)));

    // Sieve small primes, then use them to sieve bounded chunks up to sqrt(n).
    vector<bool> baseIsPrime(baseLimit + 1, true);
    if (!baseIsPrime.empty()) baseIsPrime[0] = false;
    if (baseIsPrime.size() > 1) baseIsPrime[1] = false;
    for (uint64_t p = 2; p * p <= baseLimit; ++p) {
        if (baseIsPrime[p]) {
            for (uint64_t multiple = p * p; multiple <= baseLimit; multiple += p) {
                baseIsPrime[multiple] = false;
            }
        }
    }

    vector<uint64_t> basePrimes;
    for (uint64_t p = 2; p <= baseLimit; ++p) {
        if (baseIsPrime[p]) basePrimes.push_back(p);
    }

    size_t checks = 0;
    for (uint64_t low = 2; low <= limit;) {
        const uint64_t high = min(low + SIEVE_SEGMENT_SIZE - 1, limit);
        vector<bool> segment(high - low + 1, true);

        for (uint64_t p : basePrimes) {
            if (p * p > high) break;
            const uint64_t remainder = low % p;
            uint64_t first = remainder == 0 ? low : low + (p - remainder);
            first = max(first, p * p);
            for (uint64_t multiple = first; multiple <= high; multiple += p) {
                segment[multiple - low] = false;
            }
            if (++checks % 1024 == 0 && exceededTimeLimit()) {
                throw TimeoutError("factorization exceeded the time limit");
            }
        }

        for (uint64_t offset = 0; offset < segment.size(); ++offset) {
            if (!segment[offset]) continue;
            const uint64_t candidate = low + offset;
            mpz_class candidateValue;
            mpz_import(candidateValue.get_mpz_t(), 1, 1, sizeof(candidate), 0, 0,
                       &candidate);
            if (n % candidateValue == 0) {
                if (exceededTimeLimit()) {
                    throw TimeoutError("factorization exceeded the time limit");
                }
                return {candidateValue, n / candidateValue};
            }
            if (++checks % 1024 == 0 && exceededTimeLimit()) {
                throw TimeoutError("factorization exceeded the time limit");
            }
        }

        if (exceededTimeLimit()) {
            throw TimeoutError("factorization exceeded the time limit");
        }
        if (high == limit) break;
        low = high + 1;
    }
    throw runtime_error("generated modulus was not composite");
}

Row runSize(int bits, int trials, double timeLimitSeconds) {
    vector<double> samples;
    bool allRecovered = true;

    for (int trial = 0; trial < trials; ++trial) {
        PublicKey pub;
        PrivateKey priv;
        makeKeyWithExactModulusBits(bits, pub, priv);

        pair<mpz_class, mpz_class> factors;
        const auto start = Clock::now();
        try {
            factors = factorByTrialDivision(pub.n, timeLimitSeconds);
        } catch (const TimeoutError&) {
            allRecovered = false;
            break;
        }
        const double elapsed = chrono::duration<double>(Clock::now() - start).count();
        if (elapsed > timeLimitSeconds) {
            allRecovered = false;
            break;
        }

        PublicKey recoveredPub;
        PrivateKey recoveredPriv;
        rsa::makeKeys(factors.first, factors.second, pub.e, recoveredPub, recoveredPriv);
        const mpz_class message = 2;
        if (factors.first * factors.second != pub.n ||
            rsa::decrypt(rsa::encrypt(message, recoveredPub), recoveredPriv) != message ||
            recoveredPriv.d != priv.d) {
            throw runtime_error("custom RSA recovery verification failed");
        }
        samples.push_back(elapsed);
    }

    const double mean = samples.empty()
        ? numeric_limits<double>::quiet_NaN()
        : accumulate(samples.begin(), samples.end(), 0.0) / samples.size();
    const double minTime = samples.empty()
        ? numeric_limits<double>::quiet_NaN()
        : *min_element(samples.begin(), samples.end());
    const double maxTime = samples.empty()
        ? numeric_limits<double>::quiet_NaN()
        : *max_element(samples.begin(), samples.end());
    return {bits, static_cast<int>(samples.size()), trials, mean, minTime, maxTime,
            allRecovered && samples.size() == static_cast<size_t>(trials)};
}

void writeCsv(const string& path, const vector<Row>& rows) {
    ofstream output(path);
    if (!output) {
        throw runtime_error("cannot open CSV output: " + path);
    }
    output << "modulus_bits,completed_trials,requested_trials,mean_factor_seconds,"
              "min_factor_seconds,max_factor_seconds,all_recovered\n";
    for (const Row& row : rows) {
        output << row.bits << ',' << row.completedTrials << ',' << row.requestedTrials << ',';
        if (isfinite(row.meanSeconds)) output << row.meanSeconds;
        output << ',';
        if (isfinite(row.minSeconds)) output << row.minSeconds;
        output << ',';
        if (isfinite(row.maxSeconds)) output << row.maxSeconds;
        output << ',' << (row.allRecovered ? 1 : 0) << '\n';
    }
    if (!output) {
        throw runtime_error("failed while writing CSV output: " + path);
    }
}

} // namespace

int main(int argc, char* argv[]) {
    int startBits = 22;
    int maxBits = MAX_MODULUS_BITS;
    int trials = 3;
    double timeLimitSeconds = 600.0;
    string csvPath = "factor_results.csv";

    try {
        parseArguments(argc, argv, startBits, maxBits, trials, timeLimitSeconds, csvPath);
        rsa::seedRandom(20261213);

        vector<Row> rows;
        cout << "bits trials mean (ms) min (ms) max (ms) recovered\n";
        for (int bits = startBits; bits <= maxBits; ++bits) {
            Row row = runSize(bits, trials, timeLimitSeconds);
            rows.push_back(row);

            if (row.completedTrials == 0) {
                cout << bits << " 0 timeout - - no\n";
            } else {
                cout << row.bits << ' ' << row.completedTrials << ' '
                     << row.meanSeconds * 1000.0 << ' '
                     << row.minSeconds * 1000.0 << ' '
                     << row.maxSeconds * 1000.0 << ' '
                     << (row.allRecovered ? "yes" : "no") << '\n';
            }

            if (!row.allRecovered) {
                cout << "Stopping at " << bits << " bits: at least one key exceeded "
                     << timeLimitSeconds << " seconds.\n";
                break;
            }
        }

        writeCsv(csvPath, rows);
        cout << "Results written to " << csvPath << '\n';
    } catch (const exception& error) {
        cerr << "Error: " << error.what() << '\n';
        printUsage(argv[0]);
        return 1;
    }
    return 0;
}
