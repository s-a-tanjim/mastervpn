// What a profile's revocation lists refuse, in Core's own TLS handshake: both
// ends run in memory with certificates made here.
#include "adapter.cpp"
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "Revocation check failed at line %d: %s\n", __LINE__, #expr); std::exit(1); } } while (false)

namespace {
using namespace openvpn;
constexpr long day = 24 * 60 * 60;

std::string pem(const std::function<int(BIO *)> &write) {
    std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new(BIO_s_mem()), BIO_free);
    CHECK(write(out.get()));
    char *data = nullptr;
    const long size = BIO_get_mem_data(out.get(), &data);
    return {data, static_cast<size_t>(size)};
}

struct Identity {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{EVP_EC_gen("P-256"), EVP_PKEY_free};
    std::unique_ptr<X509, decltype(&X509_free)> certificate{X509_new(), X509_free};

    // Without an issuer it is a root.
    Identity(const char *name, long serial, bool ca, const Identity *issuer) {
        X509 *cert = certificate.get();
        const Identity &signer = issuer ? *issuer : *this;
        CHECK(X509_set_version(cert, X509_VERSION_3) && ASN1_INTEGER_set(X509_get_serialNumber(cert), serial));
        CHECK(X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char *>(name), -1, -1, 0));
        CHECK(X509_set_issuer_name(cert, X509_get_subject_name(signer.certificate.get())) && X509_set_pubkey(cert, key.get()));
        CHECK(X509_gmtime_adj(X509_getm_notBefore(cert), -day) && X509_gmtime_adj(X509_getm_notAfter(cert), day));
        for (const auto &[kind, value] : {std::pair{NID_basic_constraints, ca ? "critical,CA:TRUE" : "critical,CA:FALSE"},
                std::pair{NID_key_usage, ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature"}}) {
            std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> extension(
                X509V3_EXT_conf_nid(nullptr, nullptr, kind, value), X509_EXTENSION_free);
            CHECK(extension && X509_add_ext(cert, extension.get(), -1));
        }
        CHECK(X509_sign(cert, signer.key.get(), EVP_sha256()));
    }
    std::string text() const { return pem([&](BIO *out) { return PEM_write_bio_X509(out, certificate.get()); }); }
    std::string key_text() const {
        return pem([&](BIO *out) { return PEM_write_bio_PrivateKey(out, key.get(), nullptr, nullptr, 0, nullptr, nullptr); });
    }
    // This CA's list, valid for `seconds` more, by its own key or another's.
    std::string list(long seconds, const Identity *revoked = nullptr, const Identity *signer = nullptr) const {
        std::unique_ptr<X509_CRL, decltype(&X509_CRL_free)> crl(X509_CRL_new(), X509_CRL_free);
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> from(X509_gmtime_adj(nullptr, -day), ASN1_TIME_free);
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> until(X509_gmtime_adj(nullptr, seconds), ASN1_TIME_free);
        CHECK(X509_CRL_set_version(crl.get(), X509_CRL_VERSION_2));
        CHECK(X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(certificate.get())));
        CHECK(X509_CRL_set1_lastUpdate(crl.get(), from.get()) && X509_CRL_set1_nextUpdate(crl.get(), until.get()));
        if (revoked) {
            X509_REVOKED *entry = X509_REVOKED_new();
            CHECK(X509_REVOKED_set_serialNumber(entry, X509_get_serialNumber(revoked->certificate.get())));
            CHECK(X509_REVOKED_set_revocationDate(entry, from.get()) && X509_CRL_add0_revoked(crl.get(), entry));
        }
        CHECK(X509_CRL_sign(crl.get(), (signer ? signer : this)->key.get(), EVP_sha256()));
        return pem([&](BIO *out) { return PEM_write_bio_X509_CRL(out, crl.get()); });
    }
};

SSLFactoryAPI::Ptr factory(bool server, const std::string &authorities, const std::string &lists,
    const std::string &chain, const Identity &own) {
    SSLLib::SSLAPI::Config::Ptr config = new SSLLib::SSLAPI::Config();
    config->set_mode(Mode(server ? Mode::SERVER : Mode::CLIENT));
    config->set_frame(new Frame(Frame::Context(128, 378, 128, 0, 16, 0)));
    config->set_rng(new SSLLib::RandomAPI());
    config->set_tls_version_min(TLSVersion::Type::V1_2);
    config->load_ca(authorities, true);
    if (!lists.empty()) config->load_crl(lists);
    config->load_cert(own.text(), chain);
    config->load_private_key(own.key_text());
    if (server) config->set_flags(SSLConst::NO_VERIFY_PEER);
    return config->new_factory();
}

// Why the client refuses the server; empty when it does not.
std::string handshake(const SSLFactoryAPI::Ptr &client_factory, const SSLFactoryAPI::Ptr &server_factory) {
    const auto client = client_factory->ssl(), server = server_factory->ssl();
    client->start_handshake();
    server->start_handshake();
    const std::string message = "synthetic";
    char data[64];
    // Each side takes in what has arrived; the client's message goes through
    // once it has accepted the server.
    for (int round = 0; round < 10; ++round) {
        try {
            client->read_cleartext(data, sizeof(data));
            client->write_cleartext_unbuffered(message.data(), message.size());
        } catch (const ExceptionCode &error) {
            // The adapter reports this as a rejected certificate.
            CHECK(error.code() == Error::CERT_VERIFY_FAIL);
            return error.what();
        }
        while (client->read_ciphertext_ready()) server->write_ciphertext(client->read_ciphertext());
        const auto size = server->read_cleartext(data, sizeof(data));
        if (size > 0) {
            CHECK(std::string(data, static_cast<size_t>(size)) == message);
            return {};
        }
        while (server->read_ciphertext_ready()) client->write_ciphertext(server->read_ciphertext());
    }
    CHECK(!"the handshake ends");
    return {};
}
}

int main() {
    initialize();
    const Identity root("synthetic root", 1, true, nullptr), stranger("synthetic root", 1, true, nullptr);
    const Identity middle("synthetic intermediate", 2, true, &root);
    const Identity direct("vpn.example.com", 3, false, &root), below("vpn.example.com", 4, false, &middle);
    const auto refusal = [&](const Identity &server, const std::string &lists, const std::string &chain = "") {
        return handshake(factory(false, root.text(), lists, "", direct), factory(true, root.text(), "", chain, server));
    };
    const auto names = [](const std::string &why, const char *cause) { return why.find(cause) != std::string::npos; };

    CHECK(refusal(direct, "").empty() && refusal(direct, root.list(day)).empty());
    CHECK(names(refusal(direct, root.list(day, &direct)), "certificate revoked"));
    // A list in the root's name that another key signed.
    CHECK(names(refusal(direct, root.list(day, nullptr, &stranger)), "CRL signature failure"));
    // A list of an authority that has nothing to do with the server.
    CHECK(names(refusal(direct, middle.list(day)), "unable to get certificate CRL"));
    CHECK(names(refusal(direct, root.list(-60)), "CRL has expired"));

    // With any list, every authority of the chain needs one.
    CHECK(refusal(below, "", middle.text()).empty());
    CHECK(names(refusal(below, root.list(day), middle.text()), "unable to get certificate CRL"));
    CHECK(names(refusal(below, middle.list(day), middle.text()), "unable to get certificate CRL"));
    CHECK(refusal(below, root.list(day) + middle.list(day), middle.text()).empty());
    CHECK(names(refusal(below, root.list(day, &middle) + middle.list(day), middle.text()), "certificate revoked"));

    // A list that runs out during a session refuses the next key renewal,
    // which is a new handshake from the same settings.
    const auto client = factory(false, root.text(), root.list(2), "", direct), server = factory(true, root.text(), "", "", direct);
    CHECK(handshake(client, server).empty());
    std::this_thread::sleep_for(std::chrono::seconds(4));
    CHECK(names(handshake(client, server), "CRL has expired"));
    std::puts("OpenVPN revocation lists: signature, dates, revoked certificates and a list for every authority are enforced.");
}
