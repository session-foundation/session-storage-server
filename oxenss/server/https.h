#pragma once

#include <oxenss/common/formattable.h>
#include <oxenss/crypto/keys.h>
#include <oxenss/rpc/rate_limiter.h>
#include <oxenss/rpc/request_handler.h>
#include <oxenss/version.h>
#include "utils.h"

#include <oxen/quic/address.hpp>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

struct sockaddr;
struct sockaddr_storage;

namespace oxenmq {
class OxenMQ;
}

namespace oxenss::server {
using namespace std::literals;

// The library implementing the HTTPS listener.  Which of these are available is decided at build
// time (see the HTTPS_BACKEND_* cmake options); which one is used is decided at startup.
enum class HttpsBackend {
    uwebsockets,
    microhttpd,
    h2o,
};

std::string_view to_string(HttpsBackend b);
std::optional<HttpsBackend> parse_https_backend(std::string_view name);

// The backends compiled into this binary.
std::span<const HttpsBackend> available_https_backends();

// The addresses an HTTPS server listens on, as {address, port, required}; see make_https().
using BindAddresses = std::vector<std::tuple<std::string, uint16_t, bool>>;

// Opens a listener on each of `bind` by calling `open(address, port, dual_stack)`, which throws if
// it cannot.  Every backend's binding is logged the same way through this, and it throws the error
// that aborts startup if a required address fails or nothing could be bound at all.  `dual_stack`
// says whether an IPv6 listener should take IPv4 connections too, which is only possible when
// nothing in `bind` is binding the IPv4 side.
void bind_all(
        const BindAddresses& bind,
        const std::function<void(const std::string& addr, uint16_t port, bool dual_stack)>& open);

// Fills `out` with the socket address for `port` on `addr` (an IPv4 or IPv6 address), returning its
// length.  Throws std::invalid_argument if `addr` is neither.
size_t to_sockaddr(const std::string& addr, uint16_t port, sockaddr_storage& out);

// The TLS 1.2 cipher list for the backends built on OpenSSL.  It is chosen for speed, not
// strength: the client cannot verify our certificate, so the TLS layer protects nothing that the
// payload's own encryption to our X25519 key does not already cover.  It only constrains TLS 1.2;
// TLS 1.3 suites are set by SSL_CTX_set_ciphersuites, which neither backend calls.
//
// AES-256 is omitted as it is ~7% slower than AES-128 here for strength we have no use for.  Both
// AES-128-GCM and ChaCha20 are offered because neither is faster in general: ChaCha20 wins on small
// payloads and on clients without AES hardware, AES on larger ones.  The client should pick (no
// SSL_OP_CIPHER_SERVER_PREFERENCE), since it is the side that knows whether it has AES
// acceleration.
inline constexpr const char* OPENSSL_TLS12_CIPHERS =
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305";

// Request bodies have to keep arriving at an average of at least 16 KiB/s: a connection gets
// BODY_RECEIVE_WINDOW from the start of a body to deliver BODY_RECEIVE_WINDOW_BYTES of body, and
// another BODY_RECEIVE_WINDOW each time it does.  This is uWebSockets' own slow-loris rule (see its
// HttpContext.h), applied by every backend: without it, a client trickling its body in a byte at a
// time keeps resetting the libraries' inactivity timeouts, and so holds a connection (and a growing
// body buffer) indefinitely.  A client that stops sending altogether is still left to those
// inactivity timeouts, since this is only checked as data arrives.
inline constexpr auto BODY_RECEIVE_WINDOW = 10s;
inline constexpr size_t BODY_RECEIVE_WINDOW_BYTES = 16 * 1024 * 10;

// The minimum upload rate above, kept for one connection.  Over HTTP/1.1 a connection carries one
// request body at a time, but over HTTP/2 it can carry many, and the rule applies to all of them
// together: a client sending several requests at once over a slow link is sharing its bandwidth
// between them and is not cut off for it, while a client trickling into many streams at once is
// still too slow in total.  Not thread-safe; a backend only uses it from its own event loop thread.
class UploadClock {
  public:
    using clock = std::chrono::steady_clock;

    // Notes that a request body has started arriving on the connection, starting the window if no
    // other body was arriving already.
    void begin(clock::time_point now = clock::now());

    // Notes that a body has finished arriving, or will no longer be read.  Returns true if no body
    // is arriving any more.
    bool end();

    // Records `bytes` more of a body arriving at `now`.  Returns false if the connection's bodies
    // have been arriving too slowly.
    bool received(size_t bytes, clock::time_point now = clock::now());

  private:
    int arriving_ = 0;
    clock::time_point deadline_;
    size_t window_bytes_ = 0;
};

// A request as seen by the backend-independent core: the backend fills in everything except
// `body` when the request line and headers have arrived, then appends to `body` as it streams
// in.
struct HttpsRequest {
    std::string method;
    std::string uri;
    http::headers headers;
    // The remote address formatted for logging, e.g. `1.2.3.4` or `[2001:db8::1]`.
    std::string remote_addr;
    // The remote address as an IPv6 address (IPv4-mapped if the client connected over IPv4), for
    // rate limiting.  Unset if the backend gave us something that is neither 4 nor 16 bytes.
    std::optional<oxen::quic::ipv6> remote_ip;
    std::string body;

    // Sets `remote_addr` and `remote_ip` from a raw network-order address of 4 (IPv4) or 16
    // (IPv6) bytes.  An IPv4-mapped IPv6 address (how an IPv4 client appears on a dual-stack
    // socket) is reported as the IPv4 address it is.
    void set_remote(std::span<const uint8_t> raw);

    // Sets `remote_addr` and `remote_ip` from a socket address, as set_remote() above; anything but
    // an IPv4 or IPv6 address (including nullptr) leaves them unknown.
    void set_remote(const sockaddr* sa);
};

class HTTPS;

// Per-request state shared between the core and a backend.  A backend creates one (of its own
// subclass) once it has decided the request needs its body read, hands it to HTTPS::dispatch()
// when the body is complete, and receives the eventual response through `send()`.
//
// Ownership is shared between whatever the backend needs to keep it alive and the OMQ job that
// processes it; if that job is dropped without ever replying (OMQ overloaded) the destructor is
// the only hook left, and the backend's destructor is responsible for sending
// HTTPS::busy_response() so that the client gets an error instead of a hung connection.
struct HttpsCall : std::enable_shared_from_this<HttpsCall> {
    HTTPS& https;
    HttpsRequest request;
    // Set by the backend if the client went away; once set the response is never sent.
    std::atomic<bool> aborted{false};
    // Set (once) when a response has been handed to the backend.
    std::atomic<bool> replied{false};

    // The backend creates the call once the request's headers are in, which is when its body starts
    // arriving.
    explicit HttpsCall(HTTPS& https) : https{https} { upload_clock_->begin(); }
    virtual ~HttpsCall() = default;

    // Whether a piece of the body could be added.
    enum class BodyResult { ok, too_large, too_slow };

    // Adds `chunk` to `request.body`, unless that would take the body over MAX_REQUEST_BODY_SIZE or
    // the connection's bodies are arriving too slowly (see UploadClock).  A rejection is logged,
    // and the backend then answers with HTTPS::body_rejected_response(), or drops the connection if
    // it cannot answer mid-upload.  Called by the backend, on its loop thread, as each piece of the
    // body arrives.
    BodyResult append_body(std::string_view chunk);

    // Counts this call's body against `clock`, which a backend serving HTTP/2 shares between the
    // requests of one connection, instead of against a clock of the call's own.  Must be called
    // before any body is appended; the backend calls begin() and end() on the shared clock itself.
    void use_upload_clock(std::shared_ptr<UploadClock> clock) { upload_clock_ = std::move(clock); }

    HttpsCall(const HttpsCall&) = delete;
    HttpsCall(HttpsCall&&) = delete;
    HttpsCall& operator=(const HttpsCall&) = delete;
    HttpsCall& operator=(HttpsCall&&) = delete;

    // Sends the response for this request, exactly once; later calls are ignored.  May be
    // called from any thread.
    void reply(rpc::Response response, bool force_close = false);

  protected:
    // Backend implementation of reply(): deliver `response` to the client, closing the
    // connection afterwards if `force_close` or if the server is shutting down.  Must be safe to
    // call from any thread; will be called at most once.
    virtual void send(rpc::Response response, bool force_close) = 0;

  private:
    std::shared_ptr<UploadClock> upload_clock_ = std::make_shared<UploadClock>();
};

// A response ready to be written by a backend: the status, the complete header list (including
// the Server header and a Content-Type defaulted from the body type when the response did not
// supply one), and the body.  `body` refers into either `body_storage` (a serialized json body)
// or the rpc::Response it was rendered from, which must outlive this.  The storage is held by
// pointer so that moving a RenderedResponse never moves the string: a short string keeps its
// characters inside the object, and a view of them would not survive the move.
struct RenderedResponse {
    http::response_code status;
    std::vector<std::pair<std::string, std::string>> headers;
    std::unique_ptr<std::string> body_storage;
    std::string_view body;
};

// HTTPS listener.  The backend-independent parts of handling a request -- routing, body size
// limits, rate limiting, handing work to OMQ, and turning an rpc::Response into status, headers
// and body -- live here; talking to the network lives in a subclass, one per HttpsBackend.
class HTTPS {
  public:
    virtual ~HTTPS() = default;

    /// Starts the server: binds and begins accepting requests.  Core must have been initialized
    /// and OxenMQ started.  Throws if binding fails.
    virtual void start() = 0;

    /// Closes the http server connection.  Can safely be called multiple times, or to abort a
    /// startup if called before start().
    ///
    /// \param join - if true, wait for the server thread to exit.  If false then joining will
    /// occur during destruction.
    virtual void shutdown(bool join = false) = 0;

    virtual HttpsBackend backend() const = 0;

    // The ports actually being listened on, one per bound address; only meaningful after start().
    // (Mainly useful when binding to port 0.)
    virtual std::vector<uint16_t> listening_ports() const = 0;

    // Backend entry point once the request line and headers are in (`req.body` is still empty).
    // Returns a response to send immediately, in which case the backend must not read the body
    // and must send the response (closing afterwards if `force_close`); or nullopt, in which
    // case the backend reads the body into an HttpsCall and calls dispatch() when it is complete.
    struct Immediate {
        rpc::Response response;
        bool force_close = false;
    };
    std::optional<Immediate> on_headers(HttpsRequest& req);

    // Backend entry point once the request body is complete.  Takes over the call: the response
    // is delivered through `call->reply()`, possibly much later and from another thread.
    void dispatch(std::shared_ptr<HttpsCall> call);

    // Turns a response into what the backend has to put on the wire.
    RenderedResponse render(const rpc::Response& res) const;

    // The response a backend sends for a call that was dropped without being processed.
    static rpc::Response busy_response();

    // The response to a request whose body HttpsCall::append_body() rejected with `why`.
    static rpc::Response body_rejected_response(HttpsCall::BodyResult why);

    // Builds the response for a plain error: text/plain with `body`, or the status reason if no
    // body is given.
    static rpc::Response error_response(
            http::response_code code, std::optional<std::string_view> body = std::nullopt);

    const std::string& server_header() const { return server_header_; }

    // True once shutdown has begun; responses sent after this close the connection.
    bool closing() const { return closing_.load(std::memory_order_relaxed); }

    snode::ServiceNode& service_node() { return service_node_; }

  protected:
    HTTPS(snode::ServiceNode& sn,
          rpc::RequestHandler& rh,
          rpc::RateLimiter& rl,
          crypto::legacy_keypair legacy_keys);

    void set_closing() { closing_.store(true, std::memory_order_relaxed); }

    // Cached string we send for the Server header
    std::string server_header_ =
            "Oxen Storage Server/" + std::string{STORAGE_SERVER_VERSION_STRING};
    // Our owning service node
    snode::ServiceNode& service_node_;
    // OMQ reference (from service_node_)
    oxenmq::OxenMQ& omq_;
    // Request handler
    rpc::RequestHandler& request_handler_;
    // Rate limiter for direct client requests
    rpc::RateLimiter& rate_limiter_;
    // Keys for signing responses
    crypto::legacy_keypair legacy_keys_;

  private:
    // Checks whether the snode is ready; if not, returns the 503 to send.
    std::optional<rpc::Response> check_ready();

    /// handles cors headers by adding any needed headers to the request's header map
    void handle_cors(HttpsRequest& req);

    void process_storage_rpc_req(std::shared_ptr<HttpsCall> call);
    void process_onion_req_v2(std::shared_ptr<HttpsCall> call);

    // Access-Control-Allow-Origin header values; if one of these match the incoming Origin
    // header we return it in the ACAO header; otherwise (or if this is empty) we omit the
    // header entirely.
    std::unordered_set<std::string> cors_;
    // If true then always reply with 'Access-Control-Allow-Origin: *' to allow anything.
    bool cors_any_ = false;
    std::atomic<bool> closing_{false};
};

// Constructs the HTTPS server for the given backend, listening on one or more addresses.
//
// \param bind {address,port,required} tuples to bind to.  If `required` is set then start() will
// throw if binding fails, if not then startup will succeed as long as at least one bind address
// works.
//
// Throws std::invalid_argument if `backend` was not compiled in.
std::unique_ptr<HTTPS> make_https(
        HttpsBackend backend,
        snode::ServiceNode& sn,
        rpc::RequestHandler& rh,
        rpc::RateLimiter& rl,
        BindAddresses bind,
        const std::filesystem::path& ssl_cert,
        const std::filesystem::path& ssl_key,
        crypto::legacy_keypair legacy_keys);

}  // namespace oxenss::server

template <>
inline constexpr bool oxenss::to_string_formattable<oxenss::server::HttpsBackend> = true;
