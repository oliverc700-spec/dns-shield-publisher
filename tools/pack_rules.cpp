// Host-only selection of optional suffixes for the existing DNSDB002 decoder.
// The first key of each 32-key group is stored in full. Inserting a rule can
// move a very long key off that boundary, reducing total storage.
#include <array>
#include <cstdint>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace {
constexpr int group = 32;
constexpr int states = group * 2;  // group position and half-byte alignment
constexpr int max_gap = 32;
constexpr int scale = 4096;
constexpr int64_t infinity = std::numeric_limits<int64_t>::max() / 2;

struct Key {
    std::string text;
    bool required;
};

struct Cost {
    int64_t score = infinity;
    int nibbles = 0;
};

struct Step {
    uint8_t distance;
    uint8_t state;
};

int continuation(const std::string &previous, const std::string &key,
                 const std::array<int, 256> &width) {
    size_t shared = 0;
    while (shared < previous.size() && shared < key.size() &&
           previous[shared] == key[shared]) ++shared;
    int cost = (shared < 15 ? 1 : 3) + width[0];
    for (size_t j = shared; j < key.size(); ++j)
        cost += width[static_cast<unsigned char>(key[j])];
    return cost;
}

// Minimize encoded size minus a reward for each retained optional key.
// Every edge starts at an earlier selected key and may skip only optional
// rows. Costs need a rolling window, traceback needs two bytes per state.
std::optional<std::vector<int>> select_keys(const std::vector<Key> &keys,
                                            const std::array<int, 256> &width,
                                            int reward, int budget) {
    std::array<std::array<Cost, states>, max_gap + 2> costs{};
    std::vector<std::array<Step, states>> history(keys.size());
    costs[0][0] = {0, 0};
    int required = 0;
    const int end = static_cast<int>(keys.size());
    for (int i = 1; i < end; ++i) {
        auto &row = costs[i % costs.size()];
        row.fill(Cost{});
        const auto &key = keys[i];
        const int anchor = 2 * (8 + static_cast<int>(key.text.size()) + 1);
        // Split equal-cost choices deterministically at sub-nibble precision.
        const int bonus = key.required ? 0 : reward + (i * 73 % 127);
        for (int j = required; j < i; ++j) {
            const int delta = continuation(keys[j].text, key.text, width);
            const auto &prior = costs[j % costs.size()];
            for (int state = 0; state < states; ++state) {
                const auto &before = prior[state];
                if (before.score == infinity) continue;
                const int position = state / 2;
                const int extra = position == 0 ? anchor + (state & 1) : delta;
                const int length = before.nibbles + extra;
                const int next = 2 * ((position + 1) % group) + (length & 1);
                const int64_t score = before.score + extra * scale - bonus;
                if (score < row[next].score) {
                    row[next] = {score, length};
                    history[i][next] = {static_cast<uint8_t>(i - j), static_cast<uint8_t>(state)};
                }
            }
        }
        if (key.required) required = i;
    }
    int last = 0, state = 0;
    Cost best;
    for (int i = required; i < end; ++i) {
        const auto &row = costs[i % costs.size()];
        for (int s = 0; s < states; ++s) {
            const int64_t score = row[s].score + (s & 1) * scale;
            if (score < best.score) {
                last = i;
                state = s;
                best = {score, row[s].nibbles + (s & 1)};
            }
        }
    }
    if (best.nibbles > budget) return std::nullopt;
    std::vector<int> selected;
    while (last > 0) {
        if (!keys[last].required) selected.push_back(last);
        const Step back = history[last][state];
        state = back.state;
        last -= back.distance;
    }
    return selected;
}
}  // namespace

int main() {
    int budget;
    std::string line;
    if (!(std::cin >> budget) || budget < 0 || budget > 978944) return 2;
    std::cin.ignore();
    if (!std::getline(std::cin, line) || line.size() > 14) return 2;
    std::array<int, 256> width;
    width.fill(2);
    for (unsigned char c : line) width[c] = 1;
    std::vector<Key> keys = {{"", true}};
    int gap = 0;
    while (std::getline(std::cin, line)) {
        if (line.size() < 5 || line.size() > 255 || (line[0] != '+' && line[0] != '=')) return 2;
        const bool required = line[0] == '=';
        gap = required ? 0 : gap + 1;
        if (gap > max_gap || keys.size() > 2000000 || line.substr(1) <= keys.back().text) return 2;
        keys.push_back({line.substr(1), required});
    }
    // Increasing the reward increases or preserves the selected count.
    // The Python encoder performs the final independent size and coverage checks.
    int low = 0, high = 530 * scale;
    std::vector<int> best;
    while (low <= high) {
        const int mid = low + (high - low) / 2;
        auto selected = select_keys(keys, width, mid, 2 * budget);
        if (!selected) {
            high = mid - 1;
        } else {
            if (selected->size() > best.size()) best.swap(*selected);
            low = mid + 1;
        }
    }
    for (int i : best) std::cout << keys[i].text << '\n';
}
