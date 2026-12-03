// A TLS 1.3 server made with Botan 3.14.1 (submodules/botan, built from source in the CI job enterprise-pki), for the
// page's TLS code to reach: checklist row 4.4g.14.
//
// Usage: botan_keylog_server PORT KEYLOG
//
// It listens on 127.0.0.1:PORT, accepts the three hybrids of RFC 10024 (X25519MLKEM768, SecP256r1MLKEM768 and
// SecP384r1MLKEM1024) and nothing else, and writes each handshake's secrets to KEYLOG in the NSS key log format (Botan's
// Callbacks::tls_ssl_key_log_data, which its Policy::allow_ssl_key_log_file turns on). Botan 3.14.1's TLS signs with
// ECDSA, EdDSA and RSA but not with ML-DSA (its TLS has no signature scheme 0x0904 to 0x0906), so it authenticates with
// an ECDSA P-256 certificate it makes for itself at start: a self-signed test certificate whose key is never written
// anywhere. The certificate's scheme does not enter the handshake traffic secrets, which the test compares.
// src/lib/tls/opensslKeylog.test.ts sends it a ClientHello for each hybrid; the CI step gives the test this server's
// port and log, names Botan as the peer and turns on the ECDSA offer (TLS_ALSO_OFFER_ECDSA). It prints "listening"
// once it accepts connections and serves one connection at a time until it is stopped.

#include <botan/auto_rng.h>
#include <botan/credentials_manager.h>
#include <botan/ec_group.h>
#include <botan/ecdsa.h>
#include <botan/hex.h>
#include <botan/tls_callbacks.h>
#include <botan/tls_policy.h>
#include <botan/tls_server.h>
#include <botan/tls_session_manager_noop.h>
#include <botan/version.h>
#include <botan/x509self.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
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

      void tls_record_received(uint64_t /*seq_no*/, std::span<const uint8_t> /*data*/) override {}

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

   private:
      int m_fd;
      std::ofstream& m_keylog;
};

}  // namespace

int main(int argc, char* argv[]) {
   if(argc != 3) {
      std::cerr << "usage: botan_keylog_server PORT KEYLOG\n";
      return 2;
   }
   const int port = std::atoi(argv[1]);
   std::ofstream keylog(argv[2], std::ios::out | std::ios::app);
   if(!keylog) {
      std::cerr << "cannot open the key log " << argv[2] << "\n";
      return 1;
   }

   auto rng = std::make_shared<Botan::AutoSeeded_RNG>();
   auto key = std::make_shared<Botan::ECDSA_PrivateKey>(*rng, Botan::EC_Group::from_name("secp256r1"));
   Botan::X509_Cert_Options opts;
   opts.common_name = "Botan TLS test server (simulated)";
   opts.dns = "localhost";
   const auto cert = Botan::X509::create_self_signed_cert(opts, *key, "SHA-256", *rng);

   auto creds = std::make_shared<One_Certificate>(cert, key);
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
         }
      } catch(const std::exception& e) {
         std::cout << "connection ended: " << e.what() << std::endl;
      }
      ::close(fd);
   }
}
