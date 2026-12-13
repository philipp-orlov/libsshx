// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// verifySignature against keys and signatures of Python's cryptography module (OpenSSL), in the SSH forms.
#include <string>

#include "base/encoding.hpp"
#include "fake_server.hpp"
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

TEST(largerCurves)
{
    // Signatures of the openssl program. A row: the algorithm, the curve, the point, the message, r, s.
    const char* const rows[][6] = {
    {"ecdsa-sha2-nistp384", "nistp384",
     "042928621c91c59ce875fe8ca13a1953a0b6c536dc796a8ffde096c563d591d747a2441e2880358205db3283f3bd17db3936"
     "941555dc2fee8e5a7e3f048c9ac23e1917c23a90da82cc69b248838f8906661e0ef0bb417d8a7cc712cf8b55d61ba0",
     "libcrypt p384 test 0",
     "c391c8bb8d7eeeb2fdcbc56a63339a184d957c99a49d24f3dfaf866ddac2b97451cf363eeb310acfb82e7827c2548802",
     "85dd0b800635efbcc8e1d313daefe6510686953412a3fb5efb148a1d756158aaf1071139becaf4ea39ae541def866188"},
    {"ecdsa-sha2-nistp384", "nistp384",
     "0446e13580a9dea4d4d0f74d0259aa00ebd16a6ffac6ebb79aadf56d3f3bcb00b61dc1c32ab2063d614e1dda5b5ba052c4fd"
     "36b6eec61326ad68e273c4981593c4172a357caaf59259e0a369fa5c3c16bae8f8cdf1d6262eb03fb316a505f2409c",
     "libcrypt p384 test 1",
     "c39ed0d4f7c12ab647eaa31d1dab50f67ca00a1f475bd7706a9deff078b54407aae2ad1a56481b3e465baffd2b913d84",
     "f2ff5d3ba5859ab08b8f754294963e88338b7df68de3e1979a4aef51359933d63f4aea4638dd9047555f92d6bfbdc650"},
    {"ecdsa-sha2-nistp384", "nistp384",
     "04ab9cd8ad8ee38d144eddfd9c86dfb9ffcca372fe2de043ac16a50d00f8649f23e6bf6dccaae16004dd748078583ccd1cd7"
     "9c1b2e1ec1c84a168bee2caab9fb240fc5349e16d7b9c7f1a26bc30ac5b636a7b077f4103c016f941b681b3e4f4837",
     "libcrypt p384 test 2",
     "d0928b5c352edc2e3783036e8ad894bd472001a917a1fad452382a7e420deeb7923fd593a752cb0a932350b7884ef5b7",
     "df01978251fe825b02db505b572ca83661f55e3062769c5c38b35fe43435e7c02cc7a35669a63527212a232db9337f05"},
    {"ecdsa-sha2-nistp521", "nistp521",
     "0400ebb945823245426b26ef98346acb06cf944ec9eb0a2df975316c5101de6fd62ce094ae140bfb9be11d37ea64ada07b29"
     "8a4aa92e825dafccdfa8ec4e6e0388260401ef9f032c531a3ba3d1adbc1b6ea71650331f91d58c69fe69b3b67d767a0f4733"
     "db77bf04814ae75e26ddc222bfecebc1b72eb5af708a70ed1e85d0a89871506d3d",
     "libcrypt p521 test 0",
     "01aa86997a1d424761c1e929c477603639f99d66a5df4fd2e1eccdba2e633c6e7984a423650d6e2338d1c9d9a3415b07be3c"
     "328c9f98031a4b89eb584ae3e60215ce",
     "01029129ec136959e2a711ff88155497c4e671b174f20ac9105cc6e0865346da5f9eda82a602b546989f16645f8190b024f7"
     "d961a6408e0706edaa598981b102b290"},
    {"ecdsa-sha2-nistp521", "nistp521",
     "0401ace93a822dd92f1d9a15357d5691a9187cba6f509cab9b535ce9a7b5ab598c75f83841aa03cb965ef5ded4f1130c68dc"
     "733c6ccba96fef865a8a710cf395a317f30154bb45d421fcad321460cd4590762ed637f52234cdef522d6273ba2a75042544"
     "3fc67c6df10f00bf8a41559f9c24e8d84ddb82ac9d6a8cc3b95c866515feb0502e",
     "libcrypt p521 test 1",
     "01a9212d59f69b9e4a5fcf0a0325f438162bf78885cbc86beb3996693ebc9b26357c5fd0362952a9d77cff9255e94f6df225"
     "ae92329022ad66dd09d40daf88e897d6",
     "01970a8e023e6d96ecdb06873cf61a96c74b5ba50fc40b7ad25610a16eac7f9209c4e8a5162d33ba6b9583ead8b04a8377c9"
     "218f3e10c399e1cb6c9b05c1f7b3ee91"},
    {"ecdsa-sha2-nistp521", "nistp521",
     "0401016aa95ed8972ef503bbcb3b472dbe347f2a1893987317d85a7613f81d25d91cbb670a6476000b778012b9c7aa6ee309"
     "7fa173d9257cffe3d4c73719389185d948013d6f029a710a1a749d967ba4b48608e791c60dd0ae1583b9ef0a8049b56a707c"
     "a82aa4262b0fdc2b1ed7a916896db9700b660bde99df5770fbf53f47f8cee37bf9",
     "libcrypt p521 test 2",
     "011b181e5c5d3638c3e15c03d8f7d3101ad4e9006ba73959b927ecbd3144073626538f7b565085ee2116a0d5e16ffecff569"
     "a02ab748e63f3cca3dc476d7c673ef2a",
     "012c57ef3cdda16be44b00dd5755a04b60ad3aa2751b0abbdc839f15bd4374acd22ef00e755fa695453b4e7b16de37c9fc36"
     "452224b629fea0f3962af0a1b5c97bb2"},
    };
    for (const auto& row : rows) {
        const ByteVector point = unhex(row[2]), r = unhex(row[4]), s = unhex(row[5]);
        std::uint8_t buffer[512], inner[256];
        sshx::Writer key(buffer, sizeof buffer);
        key.string(row[0]);
        key.string(row[1]);
        key.string(point.data(), point.size());
        const ByteVector keyBlob(buffer, buffer + key.size());
        sshx::Writer numbers(inner, sizeof inner);
        numbers.mpint(r.data(), r.size());
        numbers.mpint(s.data(), s.size());
        sshx::Writer signature(buffer, sizeof buffer);
        signature.string(row[0]);
        signature.string(inner, numbers.size());
        ByteVector signatureBlob(buffer, buffer + signature.size());
        CHECK(verify(row[0], keyBlob, signatureBlob, row[3]));
        CHECK(!verify(row[0], keyBlob, signatureBlob, std::string(row[3]) + "x"));
        CHECK(!verify("ecdsa-sha2-nistp256", keyBlob, signatureBlob, row[3]));
        signatureBlob.back() ^= 1;
        CHECK(!verify(row[0], keyBlob, signatureBlob, row[3]));
        CHECK_EQ(std::string(sshx::algorithmsOfKeyType(row[0])), std::string(row[0]));
    }
}

TEST(certificate)
{
    using sshx_test::CertificateOptions;
    const crypto::Ed25519Key authority = sshx_test::FakeServer::authority();
    std::uint8_t seed[32] = {9, 8, 7};
    const crypto::Ed25519Key hostKey(seed);
    CertificateOptions options;
    options.principals = {"alpha.example.com", "beta.example.com"};
    options.validAfter = 10;
    options.validBefore = 20;
    const ByteVector blob = sshx_test::makeCertificate(hostKey.publicKey(), authority, options);

    CHECK(sshx::isCertificateType("ssh-ed25519-cert-v01@openssh.com"));
    CHECK(!sshx::isCertificateType("ssh-ed25519"));
    CHECK(!sshx::isCertificateType("-cert-v01@openssh.com"));
    CHECK_EQ(std::string(sshx::keyBlobType({blob.data(), blob.size()})), std::string("ssh-ed25519-cert-v01@openssh.com"));

    sshx::Certificate certificate;
    CHECK(sshx::readCertificate({blob.data(), blob.size()}, certificate));
    CHECK_EQ(std::string(certificate.keyType), std::string("ssh-ed25519"));
    CHECK_EQ(certificate.serial, std::uint64_t(7));
    CHECK_EQ(certificate.type, sshx::kHostCertificate);
    CHECK_EQ(std::string(certificate.keyId.text()), std::string("test certificate"));
    CHECK_EQ(certificate.validAfter, std::uint64_t(10));
    CHECK_EQ(certificate.validBefore, std::uint64_t(20));
    CHECK(sshx::verifyCertificate(certificate));
    const ByteVector authorityBlob = sshx_test::ed25519Blob(authority.publicKey());
    CHECK(ByteVector(certificate.authority.data, certificate.authority.data + certificate.authority.size) == authorityBlob);
    std::uint8_t plain[64];
    const std::size_t size = sshx::certificateKeyBlob(certificate, plain, sizeof plain);
    CHECK(ByteVector(plain, plain + size) == sshx_test::ed25519Blob(hostKey.publicKey()));
    CHECK_EQ(sshx::certificateKeyBlob(certificate, plain, 20), std::size_t(0));

    // The key in the certificate signs for the certificate algorithm.
    std::uint8_t signature[64], buffer[128];
    hostKey.sign(signature, kData.data(), kData.size());
    sshx::Writer writer(buffer, sizeof buffer);
    writer.string("ssh-ed25519");
    writer.string(signature, sizeof signature);
    const ByteVector signatureBlob(buffer, buffer + writer.size());
    CHECK(verify("ssh-ed25519-cert-v01@openssh.com", blob, signatureBlob, kData));
    CHECK(!verify("ssh-ed25519-cert-v01@openssh.com", blob, signatureBlob, kData + "x"));
    CHECK(!verify("ssh-ed25519", blob, signatureBlob, kData));
    CHECK(!verify("rsa-sha2-512-cert-v01@openssh.com", blob, signatureBlob, kData));
    CHECK(!verify("ssh-ed25519-cert-v01@openssh.com", sshx_test::ed25519Blob(hostKey.publicKey()), signatureBlob, kData));

    // Each shorter blob is not a certificate, and each changed byte breaks the signature of the authority or the form.
    for (std::size_t cut = 0; cut < blob.size(); ++cut)
        CHECK(!sshx::readCertificate({blob.data(), cut}, certificate));
    for (std::size_t at = 0; at < blob.size(); ++at) {
        ByteVector changed = blob;
        changed[at] ^= 0x20;
        CHECK(!sshx::readCertificate({changed.data(), changed.size()}, certificate) || !sshx::verifyCertificate(certificate));
    }
    // A certificate with the signature of a certificate: refused.
    options.badSignature = true;
    const ByteVector bad = sshx_test::makeCertificate(hostKey.publicKey(), authority, options);
    CHECK(sshx::readCertificate({bad.data(), bad.size()}, certificate));
    CHECK(!sshx::verifyCertificate(certificate));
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
