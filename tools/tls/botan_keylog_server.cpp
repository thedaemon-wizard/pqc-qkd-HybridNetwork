// A TLS 1.3 server made with Botan, for the page's TLS code to reach: checklist rows 4.4g.14 and 4.4g.17. The CI job
// enterprise-pki links it to two builds of Botan: 3.14.1 (submodules/botan) and the commit of Botan's master that
// added ML-DSA to its TLS, db695112 (randombit/botan#4723, ahead of its 3.15.0 release), fetched apart from the
// submodule. The same source builds against both.
//
// Usage: botan_keylog_server PORT KEYLOG [CERTFILE KEYFILE]
//
// It listens on 127.0.0.1:PORT, accepts the three hybrids of RFC 10024 (X25519MLKEM768, SecP256r1MLKEM768 and
// SecP384r1MLKEM1024) and nothing else, and writes each handshake's secrets to KEYLOG in the NSS key log format (Botan's
// Callbacks::tls_ssl_key_log_data, which its Policy::allow_ssl_key_log_file turns on), the hex in lower case.
//
// With PORT and KEYLOG alone it authenticates with an ECDSA P-256 certificate it makes for itself at start: a
// self-signed test certificate whose key is never written anywhere. Botan 3.14.1's TLS signs with ECDSA, EdDSA and RSA
// but not with ML-DSA (its TLS has no signature scheme 0x0904 to 0x0906), and the certificate's scheme does not enter
// the handshake traffic secrets, which src/lib/tls/opensslKeylog.test.ts compares; the CI step gives the test this
// server's port and log, names Botan as the peer and turns on the ECDSA offer (TLS_ALSO_OFFER_ECDSA).
//
// With CERTFILE and KEYFILE it authenticates with the certificate and the PKCS #8 private key it is given, both PEM
// (the CI job makes an ML-DSA-65 test certificate with OpenSSL for the run, as for Erlang and GnuTLS), and refuses to
// start if the key is not the one the certificate certifies. Botan's master at db695112 signs with ML-DSA in TLS 1.3
// (draft-ietf-tls-mldsa; "ML-DSA" is among its default signature methods), so the page's TLS code, offering the ML-DSA
// schemes only, completes the handshake with it: src/lib/tls/serverFlight.test.ts sends a Finished and one line of
// application data, which this sends back after "Botan heard: ", so that both application traffic keys are used as
// Botan derived them.
//
// It prints Botan's full version string (with the revision it was built from, where the build knows it), then its
// short version and "listening" once it accepts connections, and serves one connection at a time until it is stopped.

#include <botan/auto_rng.h>
#include <botan/credentials_manager.h>
#include <botan/data_src.h>
#include <botan/ec_group.h>
#include <botan/ecdsa.h>
#include <botan/hex.h>
#include <botan/pkcs8.h>
#include <botan/tls_callbacks.h>
#include <botan/tls_policy.h>
#include <botan/tls_server.h>
#include <botan/tls_session_manager_noop.h>
#include <botan/version.h>
#include <botan/x509cert.h>
#include <botan/x509self.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

class Hybrids_Only final : public Botan::TLS::Policy {
   public:
      std::vector<Botan::TLS::Group_Params> key_exchange_groups() const override {
         return {Botan::TLS::Group_Params_Code::HYBRID_X25519_ML_KEM_768,
                 Botan::TLS::Group_Params_Code::HYBRID_SECP256R1_ML_KEM_768,
                 Botan::TLS::Group_Params_Code::HYBRID_SECP384R1_ML_KEM_1024};
      }

      bool allow_tls12() const override { return false; }

      bool allow_tls13() const override { return true; }

      bool allow_ssl_key_log_file() const override { return true; }
};

class One_Certificate final : public Botan::Credentials_Manager {
   public:
      One_Certificate(Botan::X509_Certificate cert, std::shared_ptr<Botan::Private_Key> key) :
            m_cert(std::move(cert)), m_key(std::move(key)) {}

      std::vector<Botan::X509_Certificate> find_cert_chain(const std::vector<std::string>& cert_key_types,
                                                           const std::vector<Botan::AlgorithmIdentifier>& /*schemes*/,
                                                           const std::vector<Botan::X509_DN>& /*acceptable_CAs*/,
                                                           const std::string& /*type*/,
                                                           const std::string& /*context*/) override {
         for(const auto& t : cert_key_types) {
            if(t == m_key->algo_name()) {
               return {m_cert};
            }
         }
         return {};
      }

      std::shared_ptr<Botan::Private_Key> private_key_for(const Botan::X509_Certificate& /*cert*/,
                                                          const std::string& /*type*/,
                                                          const std::string& /*context*/) override {
         return m_key;
      }

   private:
      Botan::X509_Certificate m_cert;
      std::shared_ptr<Botan::Private_Key> m_key;
};

class Connection final : public Botan::TLS::Callbacks {
   public:
      Connection(int fd, std::ofstream& keylog) : m_fd(fd), m_keylog(keylog) {}

      void tls_emit_data(std::span<const uint8_t> data) override {
         size_t sent = 0;
         while(sent < data.size()) {
            const ssize_t n = ::send(m_fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
            if(n <= 0) {
               // The client reads the ServerHello and goes: what it does not read is not sent.
               return;
            }
            sent += static_cast<size_t>(n);
         }
      }

      // Application data is kept here and answered once Botan has returned from received_data.
      void tls_record_received(uint64_t /*seq_no*/, std::span<const uint8_t> data) override {
         m_heard.append(data.begin(), data.end());
      }

      void tls_alert(Botan::TLS::Alert alert) override {
         if(alert.type() != Botan::TLS::Alert::CloseNotify) {
            std::cout << "alert from the client: " << alert.type_string() << std::endl;
         }
      }

      void tls_ssl_key_log_data(std::string_view label,
                                std::span<const uint8_t> client_random,
                                std::span<const uint8_t> secret) const override {
         m_keylog << label << ' ' << Botan::hex_encode(client_random.data(), client_random.size(), false) << ' '
                  << Botan::hex_encode(secret.data(), secret.size(), false) << '\n';
         m_keylog.flush();
      }

      std::string take_heard() { return std::exchange(m_heard, std::string()); }

   private:
      int m_fd;
      std::ofstream& m_keylog;
      std::string m_heard;
};

std::string read_file(const char* path) {
   std::ifstream in(path, std::ios::binary);
   if(!in) {
      throw std::runtime_error(std::string("cannot read ") + path);
   }
   return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

}  // namespace

int main(int argc, char* argv[]) {
   if(argc != 3 && argc != 5) {
      std::cerr << "usage: botan_keylog_server PORT KEYLOG [CERTFILE KEYFILE]\n";
      return 2;
   }
   const int port = std::atoi(argv[1]);
   std::ofstream keylog(argv[2], std::ios::out | std::ios::app);
   if(!keylog) {
      std::cerr << "cannot open the key log " << argv[2] << "\n";
      return 1;
   }

   auto rng = std::make_shared<Botan::AutoSeeded_RNG>();
   std::shared_ptr<One_Certificate> creds;
   if(argc == 5) {
      try {
         Botan::DataSource_Memory cert_pem(read_file(argv[3]));
         Botan::X509_Certificate cert(cert_pem);
         Botan::DataSource_Memory key_pem(read_file(argv[4]));
         std::shared_ptr<Botan::Private_Key> key = Botan::PKCS8::load_key(key_pem);
         if(key->public_key_bits() != cert.subject_public_key()->public_key_bits()) {
            std::cerr << "the key in " << argv[4] << " is not the one the certificate in " << argv[3] << " certifies\n";
            return 1;
         }
         creds = std::make_shared<One_Certificate>(cert, key);
      } catch(const std::exception& e) {
         std::cerr << "cannot load the certificate and key: " << e.what() << "\n";
         return 1;
      }
   } else {
      auto key = std::make_shared<Botan::ECDSA_PrivateKey>(*rng, Botan::EC_Group::from_name("secp256r1"));
      Botan::X509_Cert_Options opts;
      opts.common_name = "Botan TLS test server (simulated)";
      opts.dns = "localhost";
      const auto cert = Botan::X509::create_self_signed_cert(opts, *key, "SHA-256", *rng);
      creds = std::make_shared<One_Certificate>(cert, key);
   }

   auto policy = std::make_shared<Hybrids_Only>();
   auto sessions = std::make_shared<Botan::TLS::Session_Manager_Noop>();

   const int listener = ::socket(AF_INET, SOCK_STREAM, 0);
   const int one = 1;
   ::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
   sockaddr_in addr{};
   addr.sin_family = AF_INET;
   addr.sin_port = htons(static_cast<uint16_t>(port));
   addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   if(::bind(listener, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(listener, 8) != 0) {
      std::cerr << "cannot listen on 127.0.0.1:" << port << "\n";
      return 1;
   }
   std::cout << Botan::version_string() << std::endl;
   std::cout << Botan::short_version_string() << ", listening" << std::endl;

   for(;;) {
      const int fd = ::accept(listener, nullptr, nullptr);
      if(fd < 0) {
         continue;
      }
      auto callbacks = std::make_shared<Connection>(fd, keylog);
      try {
         Botan::TLS::Server server(callbacks, sessions, creds, policy, rng);
         std::vector<uint8_t> buf(16 * 1024);
         for(;;) {
            const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
            if(n <= 0) {
               break;
            }
            server.received_data(std::span(buf.data(), static_cast<size_t>(n)));
            if(server.is_closed()) {
               break;
            }
            // A line the client sent once the handshake is done goes back under the server's application traffic key.
            if(const std::string heard = callbacks->take_heard(); !heard.empty() && server.is_active()) {
               server.send("Botan heard: " + heard);
            }
         }
      } catch(const std::exception& e) {
         std::cout << "connection ended: " << e.what() << std::endl;
      }
      ::close(fd);
   }
}
