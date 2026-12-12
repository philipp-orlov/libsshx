// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// verifySignature against keys and signatures of Python's cryptography module (OpenSSL), in the SSH forms.
#include <string>

#include "base/encoding.hpp"
#include "mini_test.hpp"
#include "sshx/host_key.hpp"

namespace {

using ByteVector = std::vector<std::uint8_t>;

ByteVector unhex(const std::string& text)
{
    ByteVector out(text.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = std::uint8_t(std::stoi(text.substr(2 * i, 2), nullptr, 16));
    return out;
}

bool verify(const std::string& algorithm, const ByteVector& key, const ByteVector& signature, const std::string& data)
{
    return sshx::verifySignature(algorithm, {key.data(), key.size()}, {signature.data(), signature.size()},
                                 {reinterpret_cast<const std::uint8_t*>(data.data()), data.size()});
}

const std::string kData = "the exchange hash of the test...";

// A row: the algorithm, the public key blob, the signature blob over kData.
const char* const kRows[][3] = {
    {"rsa-sha2-512",
     "000000077373682d727361000000030100010000010100bd4156c274aa10b0dc8b322ec90ade8bf1ad5de7531892bd76c5cd"
     "623e0f81ee864ca18caaec75b89390f8aba10a2d675fdda7396136a37a528075da0d2a545f5f150bc0ab5e5b3409245ee9c6"
     "a15079bb43809667f265792840c9e7dc591f520c0bddea0f9e5783f65ba55d6cc75f5fe26789bdf793488983d458fcfb60e2"
     "02aceca8303ce939110a629211a668a786610731d45c69b8b3131e62ae535aeb2467d8539ef644ab5450d96b40b6e613492e"
     "37fd1c58ae284fb7c82ef9321e862d08a6d804793c2eb48af869252e9a89c6a67bcd2c8e1f28e1f3bfbf540ba73ed59e7b6b"
     "36c74358bbd8c6a72dedaf84efba68ba9437653d62329fcf2e6f22f529",
     "0000000c7273612d736861322d3531320000010025efd86e3059f1dfa094b7084c94f52f915807739795c7182711dcc15ced"
     "93ffbe9f958a0b842528ca51cf83319fab48caa8fb5ee6f2a5604fa4e995195faf0ed7b94dd64483ca01237c9f3088adfce0"
     "5d9691cb917642423834775633eb22702b495339773ec97d82234534f85a04b8241903b739e821c883e67d47b117e63652ee"
     "28c9a28698cd098b69ed22679a5101927d0f06a31b45868d1d605ca7a5ca985e1e19f8d18769864a8c2c77fe77c5049001b2"
     "2e6d116f6ee4d96e07a90184afe90e7b05c697cc5f1441bb82694d701ff1fadd4a87b0e69c6b795491a4185501c1f015275b"
     "9d308d8dca5a8c8b5cfb26435c0f9df104e28f390c1e80e2566f"},
    {"rsa-sha2-256",
     "000000077373682d727361000000030100010000010100bd4156c274aa10b0dc8b322ec90ade8bf1ad5de7531892bd76c5cd"
     "623e0f81ee864ca18caaec75b89390f8aba10a2d675fdda7396136a37a528075da0d2a545f5f150bc0ab5e5b3409245ee9c6"
     "a15079bb43809667f265792840c9e7dc591f520c0bddea0f9e5783f65ba55d6cc75f5fe26789bdf793488983d458fcfb60e2"
     "02aceca8303ce939110a629211a668a786610731d45c69b8b3131e62ae535aeb2467d8539ef644ab5450d96b40b6e613492e"
     "37fd1c58ae284fb7c82ef9321e862d08a6d804793c2eb48af869252e9a89c6a67bcd2c8e1f28e1f3bfbf540ba73ed59e7b6b"
     "36c74358bbd8c6a72dedaf84efba68ba9437653d62329fcf2e6f22f529",
     "0000000c7273612d736861322d323536000001009765d74f5d7562dd3d2f44ede01e8d04e2b39d4d8bfd7cf92102e4b99557"
     "184c367f6b7ad847f898a6107417666ffabb6ac58b46b184dc34ce3b2c97a3e4d311a6e8ee04a1589b7ffa76eac32ad7a33e"
     "06cd21cce87c59d40b41d9626ac2015f4c2150b25264604e9473128f121b16c42e5e0a337bb141a043c323ab34b0761539fb"
     "673715b12a5dfe0e080d811e6bed38f82474639f44f672dad19c26999df82ac9019e154c80ca530e3475b922a18026ab4862"
     "e97f5476fc996725cb80cc89157ce11a216eea0f0f386f696612b7fb77e2de438d098ca766307e6fb06c3766fdec122a95ca"
     "e155b1fd814681d6659696d47d465eae3449bb5267958d47801b"},
    {"ecdsa-sha2-nistp256",
     "0000001365636473612d736861322d6e69737470323536000000086e697374703235360000004104dc840a9feb6c4d58e284"
     "6e874d8c866acc08e1193ab3d5702226b7a361407f3a66040f1d9a1b8cad1e5c659578983ba425081f00a5fe8d860645b766"
     "ee523439",
     "0000001365636473612d736861322d6e697374703235360000004a00000021009f9b8d95cbacd0be0238f47d70cd8637bcd0"
     "6a4475e48b96bf730d8f46e84ac50000002100facbbe4f867c93c1d7c59d4a2c28af49c7b3d01ffaae07bd179956d7798d9f"
     "c2"},
    {"ssh-ed25519",
     "0000000b7373682d6564323535313900000020d6ddeee9d887a7ea04297357e8cc4b441ffdb5d4b525800d9924bece3b9474"
     "9c",
     "0000000b7373682d6564323535313900000040497df41e2800add054eae40c69ae114fd2a900b3741aeb65011d57393c9355"
     "534fa84a5ec7156839b9711d9156737c3b3f13bf40b0527e285f128e16178d8a0c"},
};

}  // namespace

TEST(signatures)
{
    for (const auto& row : kRows) {
        const std::string algorithm = row[0];
        const ByteVector key = unhex(row[1]), signature = unhex(row[2]);
        CHECK(verify(algorithm, key, signature, kData));
        CHECK(!verify(algorithm, key, signature, kData + "x"));
        // Each other algorithm refuses the same blobs.
        for (const char* other : {"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", ""})
            if (algorithm != other)
                CHECK(!verify(other, key, signature, kData));
        // One changed bit in each byte of the signature blob and of the key blob.
        for (std::size_t i = 0; i < signature.size(); ++i) {
            ByteVector bad = signature;
            bad[i] ^= 0x20;
            CHECK(!verify(algorithm, key, bad, kData));
        }
        for (std::size_t i = 0; i < key.size(); ++i) {
            ByteVector bad = key;
            bad[i] ^= 0x20;
            CHECK(!verify(algorithm, bad, signature, kData));
        }
        // A blob that is cut, and a blob with a byte after its end.
        for (std::size_t size = 0; size < signature.size(); size += 7)
            CHECK(!verify(algorithm, key, ByteVector(signature.begin(), signature.begin() + std::ptrdiff_t(size)), kData));
        for (std::size_t size = 0; size < key.size(); size += 7)
            CHECK(!verify(algorithm, ByteVector(key.begin(), key.begin() + std::ptrdiff_t(size)), signature, kData));
        ByteVector longer = signature;
        longer.push_back(0);
        CHECK(!verify(algorithm, key, longer, kData));
        longer = key;
        longer.push_back(0);
        CHECK(!verify(algorithm, longer, signature, kData));
        // A key of another row.
        const auto& next = kRows[(&row - kRows + 1) % (sizeof kRows / sizeof kRows[0])];
        if (std::string(next[1]) != row[1])
            CHECK(!verify(algorithm, unhex(next[1]), signature, kData));
    }
}

TEST(rsaDetails)
{
    // A signature whose first byte is zero, sent without that byte (RFC 8332, section 3).
    CHECK(verify("rsa-sha2-256",
                 unhex("000000077373682d727361000000030100010000010100bd4156c274aa10b0dc8b322ec90ade8bf1ad5de7531892bd76c5cd"
                       "623e0f81ee864ca18caaec75b89390f8aba10a2d675fdda7396136a37a528075da0d2a545f5f150bc0ab5e5b3409245ee9c6"
                       "a15079bb43809667f265792840c9e7dc591f520c0bddea0f9e5783f65ba55d6cc75f5fe26789bdf793488983d458fcfb60e2"
                       "02aceca8303ce939110a629211a668a786610731d45c69b8b3131e62ae535aeb2467d8539ef644ab5450d96b40b6e613492e"
                       "37fd1c58ae284fb7c82ef9321e862d08a6d804793c2eb48af869252e9a89c6a67bcd2c8e1f28e1f3bfbf540ba73ed59e7b6b"
                       "36c74358bbd8c6a72dedaf84efba68ba9437653d62329fcf2e6f22f529"),
                 unhex("0000000c7273612d736861322d323536000000ffb84db1d52297acfca5cb2d488fe7760e5cf8c9d86b7d56ea94e7761a1f06"
                       "33c6d7668ac77bc3a5362e1a0730c61abf8edb9511cf3d1c810c0a783a7ebed2dd036e0161dcc4cdd33e89be91a6031e8000"
                       "289db7190b9ac1425b2dc3e1615fdd20730f43241a194b6819711d4f1d703ae6fe851f9284389f71134bfcbd02b591261098"
                       "ce3cf1a2f61722083e8cfae669ff42977912e6bc4a0f090b5a54bf6ac533496d7c1abb0969b6fcda151c2cdfabd565862a50"
                       "067a25a8d84f60234f7e4af9fbd6bff3265848a9583171a290c099a86fa3e5eab1dc1248c7b472b0df09a4ffa487bd7eaec3"
                       "b0536ed11b61d3f561e3b8ff42ba7ef264973aa3975effdf53"),
                 "the exchange hash of the test... 56"));
    // A good signature of a key of 1024 bits: refused.
    CHECK(!verify("rsa-sha2-256",
                  unhex("000000077373682d727361000000030100010000008100d6e6ffabd9680103123a6a6b24827640efea1259199c0388dddbe5"
                        "399685000048a2959501f1992471fd257278d4d3314422895d840dce1ea9e6c6e8ac364a2df03d7e95a2954cf622ab0006cc"
                        "206bd4f4667aaedd25f9bec68f36959bfc5b82ae0eb60d964afce7622611f4529dcd19544d4823d08265396ed567aa775ca2"
                        "99"),
                  unhex("0000000c7273612d736861322d3235360000008072a5b6d247b447112c721c53e8d4d06f25220781eac4e5de6c9df6f3c8c8"
                        "cd9e6e3877905b559e4f84450c54267be9134e27d947a345c1e9422dfb6b75c9a4723fbfb493fb0cb830bc669de5a1b13c1b"
                        "6dc2b1024c177b2fbfde9bfc7d1694cc0ab169c7e29f99f4071f9a6f16dce0fc168baa0b7658c633714684218aa7d666"),
                  kData));
}

TEST(ecdsaDetails)
{
    // r with its top bit set and no zero byte before it is a negative number: refused.
    CHECK(!verify("ecdsa-sha2-nistp256",
                  unhex("0000001365636473612d736861322d6e69737470323536000000086e697374703235360000004104dc840a9feb6c4d58e284"
                        "6e874d8c866acc08e1193ab3d5702226b7a361407f3a66040f1d9a1b8cad1e5c659578983ba425081f00a5fe8d860645b766"
                        "ee523439"),
                  unhex("0000001365636473612d736861322d6e6973747032353600000049000000209f9b8d95cbacd0be0238f47d70cd8637bcd06a"
                        "4475e48b96bf730d8f46e84ac50000002100facbbe4f867c93c1d7c59d4a2c28af49c7b3d01ffaae07bd179956d7798d9fc2"),
                  kData));
}

TEST(names)
{
    const ByteVector key = unhex(kRows[0][1]);
    CHECK_EQ(std::string(sshx::keyBlobType({key.data(), key.size()})), std::string("ssh-rsa"));
    CHECK_EQ(std::string(sshx::keyBlobType({key.data(), 3})), std::string());
    CHECK_EQ(std::string(sshx::algorithmsOfKeyType("ssh-rsa")), std::string("rsa-sha2-512,rsa-sha2-256"));
    CHECK_EQ(std::string(sshx::algorithmsOfKeyType("ssh-ed25519")), std::string("ssh-ed25519"));
    CHECK_EQ(std::string(sshx::algorithmsOfKeyType("ecdsa-sha2-nistp256")), std::string("ecdsa-sha2-nistp256"));
    CHECK_EQ(std::string(sshx::algorithmsOfKeyType("ssh-dss")), std::string());
}

int main()
{
    return tst::runAll("sshx_host_key");
}
