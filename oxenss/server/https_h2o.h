#pragma once

#include "https.h"

#include <memory>

namespace oxenss::server {

// HTTPS listener implemented on H2O, serving HTTP/1.1 and HTTP/2 (chosen per connection by ALPN).
//
// H2O runs on its own event loop in a thread of its own, and nothing about a connection may be
// touched outside that thread.  Responses produced on OMQ worker threads are handed to the loop
// through H2O's inter-thread queue.
class HTTPS_H2O : public HTTPS {
  public:
    HTTPS_H2O(
            snode::ServiceNode& sn,
            rpc::RequestHandler& rh,
            rpc::RateLimiter& rl,
            std::vector<std::tuple<std::string, uint16_t, bool>> bind,
            const std::filesystem::path& ssl_cert,
            const std::filesystem::path& ssl_key,
            crypto::legacy_keypair legacy_keys);

    ~HTTPS_H2O() override;

    void start() override;
    void shutdown(bool join = false) override;
    HttpsBackend backend() const override { return HttpsBackend::h2o; }
    std::vector<uint16_t> listening_ports() const override;

    // Everything that touches H2O, kept out of this header so that H2O's headers stay private to
    // the backend.
    struct Impl;

  private:
    std::unique_ptr<Impl> impl_;
};

}  // namespace oxenss::server
