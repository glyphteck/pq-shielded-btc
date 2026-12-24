// The Rust example supplies only public verification inputs from pinned files.
// One record has four byte strings, each preceded by a little-endian u32 size.
#include <crypto/common.h>
#include <crypto/shrincs.h>

#include <array>
#include <iostream>
#include <vector>

int main()
{
    while (std::cin.peek() != std::char_traits<char>::eof()) {
        std::array<std::vector<unsigned char>, 4> fields;
        for (auto& field : fields) {
            unsigned char length[4];
            if (!std::cin.read(reinterpret_cast<char*>(length), sizeof(length))) return 1;
            const auto size = ReadLE32(length);
            if (size > 1024 * 1024) return 1;
            field.resize(size);
            if (size && !std::cin.read(reinterpret_cast<char*>(field.data()), size)) return 1;
        }
        const auto& [key, message, context, signature] = fields;
        std::cout.put(shrincs::Verify(message, signature, context, key) ? '1' : '0');
    }
    return std::cin.bad() || !std::cout.flush();
}
