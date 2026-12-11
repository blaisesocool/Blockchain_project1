#pragma once
#include <array>
#include "sha.h"

using Words = std::array<uint64_t, 80>;

Words prepare_words(const Sha512* block);

