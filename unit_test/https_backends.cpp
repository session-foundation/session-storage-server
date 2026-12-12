// End-to-end tests of the HTTPS listener, run against every backend compiled in, over every HTTP
// version it serves.  The point is parity: the same requests must produce the same status, headers
// and bodies whichever library is underneath, so that switching backends at runtime is invisible
// to clients.

#include <catch2/catch_test_macros.hpp>

#include <oxenss/crypto/channel_encryption.hpp>
#include <oxenss/crypto/keys.h>
#include <oxenss/rpc/rate_limiter.h>
#include <oxenss/rpc/request_handler.h>
#include <oxenss/server/https.h>
#include <oxenss/server/omq.h>
#include <oxenss/server/server_certificates.h>
#include <oxenss/snode/service_node.h>
#include <oxenss/version.h>

#include <cpr/cpr.h>
#include <curl/curl.h>
#include <nlohmann/json.hpp>
#include <oxenc/base64.h>
#include <oxenc/hex.h>
#include <sodium.h>

#include <oxenss/common/format.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <future>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

extern "C" {
#include <netinet/in.h>
#include <sys/socket.h>
}

#ifdef OXENSS_HTTPS_UWEBSOCKETS
#include <oxenss/server/https_uws.h>
#endif

#if defined(OXENSS_HTTPS_MICROHTTPD) && defined(__linux__)
#include <gnutls/gnutls.h>

#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <fstream>
#include <optional>
#include <sstream>
#endif

using namespace oxenss;
using namespace std::literals;

namespace {

struct temp_dir {
    std::filesystem::path path;
    temp_dir() :
            path{std::filesystem::temp_directory_path() /
                 "oxenss-https-test-{}"_format(std::random_device{}())} {
        std::filesystem::remove_all(path);
        std::filesystem::create_directories(path);
    }
    ~temp_dir() { std::filesystem::remove_all(path); }
};

struct test_keys {
    crypto::legacy_keypair legacy;
    crypto::ed25519_keypair ed25519;
    crypto::x25519_keypair x25519;

    test_keys() {
        unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES];
        crypto_sign_keypair(pk, sk);
        std::string_view sk_view{reinterpret_cast<const char*>(sk), sizeof(sk)};
        // A legacy key is the 32-byte seed half of an ed25519 secret key.
        legacy = crypto::legacy_keypair::from_secret_bytes(sk_view.substr(0, 32));
        ed25519 = crypto::ed25519_keypair::from_secret_bytes(sk_view);
        unsigned char xsk[crypto_scalarmult_curve25519_BYTES];
        crypto_sign_ed25519_sk_to_curve25519(xsk, sk);
        x25519 = crypto::x25519_keypair::from_secret_bytes(
                {reinterpret_cast<const char*>(xsk), sizeof(xsk)});
    }
};

// Everything an HTTPS listener needs, wired up the way the daemon does it but with no oxend: the
// OxenMQ instance is started bare (so that inject_task() has worker threads) rather than through
// OMQ::init(), and force_start makes snode_ready() true.
struct test_node {
    temp_dir dir;
    test_keys keys;
    server::OMQ omq;
    snode::ServiceNode sn;
    crypto::ChannelEncryption ce;
    rpc::RequestHandler rh;
    rpc::RateLimiter rl;
    std::unique_ptr<server::HTTPS> https;
    uint16_t port;
    // The HTTP version the test's requests use.
    cpr::HttpVersion http_version{cpr::HttpVersionCode::VERSION_1_1};

    explicit test_node(server::HttpsBackend backend) :
            omq{keys.x25519, {}},
            sn{keys.legacy,
               snode::contact{
                       oxen::quic::ipv4{127, 0, 0, 1},
                       1,
                       2,
                       STORAGE_SERVER_VERSION,
                       keys.ed25519.pub,
                       keys.x25519.pub},
               omq,
               dir.path,
               /*db_slow_query=*/0ms,
               /*force_start=*/true,
               /*skip_bootstrap=*/true},
            ce{keys.x25519},
            rh{sn, ce, keys.ed25519.sec},
            rl{*omq} {
        auto cert = dir.path / "cert.pem", key = dir.path / "key.pem";
        generate_cert(cert, key);
        https = server::make_https(
                backend, sn, rh, rl, {{"127.0.0.1", 0, true}}, cert, key, keys.legacy);
        (*omq).start();
        https->start();
        port = https->listening_ports().at(0);
    }

    ~test_node() { https->shutdown(true); }

    std::string url(std::string_view path) const {
        return "https://127.0.0.1:{}{}"_format(port, path);
    }

    bool http2() const { return http_version.code != cpr::HttpVersionCode::VERSION_1_1; }

    // The status line a response with `code` should arrive with.  HTTP/2 has no reason phrase, so
    // checking this also confirms that HTTP/2 really was negotiated.
    std::string status_line(int code, std::string_view reason) const {
        return http2() ? "HTTP/2 {}"_format(code) : "HTTP/1.1 {} {}"_format(code, reason);
    }
};

// Whether the libcurl the tests are built against can speak HTTP/2 at all.  (A static build's
// isn't: session-deps builds it without nghttp2.)  Without it, curl quietly falls back to HTTP/1.1.
bool client_has_http2() {
    return curl_version_info(CURLVERSION_NOW)->features & CURL_VERSION_HTTP2;
}

// The HTTP versions to test each backend over: every version it serves that the test client can
// speak.
std::vector<cpr::HttpVersion> http_versions(server::HttpsBackend backend) {
    std::vector<cpr::HttpVersion> versions{cpr::HttpVersion{cpr::HttpVersionCode::VERSION_1_1}};
    if (backend == server::HttpsBackend::h2o) {
        if (client_has_http2())
            versions.emplace_back(cpr::HttpVersionCode::VERSION_2_0);
        else
            WARN("libcurl here has no HTTP/2 support; testing " << to_string(backend)
                                                                << " over HTTP/1.1 only");
    }
    return versions;
}

std::string_view version_name(const cpr::HttpVersion& v) {
    return v.code == cpr::HttpVersionCode::VERSION_1_1 ? "HTTP/1.1" : "HTTP/2";
}

// Our certificate is self-signed and not something a client can verify (see server_certificates);
// real clients turn verification off the same way.
const cpr::SslOptions no_verify =
        cpr::Ssl(cpr::ssl::VerifyHost{false}, cpr::ssl::VerifyPeer{false});

cpr::Response post(
        const test_node& node,
        std::string_view path,
        std::string body = "",
        cpr::Header headers = {}) {
    return cpr::Post(
            cpr::Url{node.url(path)},
            cpr::Body{std::move(body)},
            std::move(headers),
            no_verify,
            node.http_version);
}

cpr::Response get(const test_node& node, std::string_view path) {
    return cpr::Get(cpr::Url{node.url(path)}, no_verify, node.http_version);
}

const std::string info_request = R"({"method":"info","params":{}})";

}  // namespace

TEST_CASE("https remote addresses", "[https]") {
    server::HttpsRequest req;

    SECTION("an IPv4 client on a dual-stack socket is reported as IPv4") {
        const std::array<uint8_t, 16> mapped{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4};
        req.set_remote(mapped);
        CHECK(req.remote_addr == "1.2.3.4");
        REQUIRE(req.remote_ip);
        CHECK(req.remote_ip->to_string() == "::ffff:1.2.3.4");
    }

    SECTION("from a socket address") {
        sockaddr_storage ss;
        CHECK(server::to_sockaddr("2001:db8::1", 443, ss) == sizeof(sockaddr_in6));
        req.set_remote(reinterpret_cast<const sockaddr*>(&ss));
        CHECK(req.remote_addr == "[2001:db8::1]");
        CHECK(server::to_sockaddr("1.2.3.4", 443, ss) == sizeof(sockaddr_in));
        req.set_remote(reinterpret_cast<const sockaddr*>(&ss));
        CHECK(req.remote_addr == "1.2.3.4");
        req.set_remote(static_cast<const sockaddr*>(nullptr));
        CHECK_FALSE(req.remote_ip);
    }

    SECTION("an invalid bind address is rejected") {
        sockaddr_storage ss;
        CHECK_THROWS_AS(server::to_sockaddr("not.an.address", 443, ss), std::invalid_argument);
    }
}

TEST_CASE("https binding", "[https]") {
    std::vector<std::string> opened;
    std::vector<bool> dual_stack;
    auto open = [&](const std::string& addr, uint16_t, bool dual) {
        // An IPv6 form, so that it does not count as something binding the IPv4 side.
        if (addr == "::bad")
            throw std::runtime_error{"nope"};
        opened.push_back(addr);
        dual_stack.push_back(dual);
    };

    SECTION("a failed optional address is tolerated") {
        server::bind_all({{"::", 1, true}, {"::bad", 1, false}}, open);
        CHECK(opened == std::vector<std::string>{"::"});
        // Nothing binds the IPv4 side, so the IPv6 listener can take it too.
        CHECK(dual_stack == std::vector<bool>{true});
    }

    SECTION("an IPv6 listener alongside an IPv4 one is IPv6 only") {
        server::bind_all({{"0.0.0.0", 1, true}, {"::", 1, true}}, open);
        CHECK(dual_stack == std::vector<bool>{false, false});
    }

    SECTION("a failed required address aborts startup") {
        CHECK_THROWS_AS(
                server::bind_all({{"::", 1, false}, {"::bad", 1, true}}, open), std::runtime_error);
    }

    SECTION("binding nothing at all aborts startup") {
        CHECK_THROWS_AS(server::bind_all({{"::bad", 1, false}}, open), std::runtime_error);
    }
}

TEST_CASE("https upload clock", "[https]") {
    using server::BODY_RECEIVE_WINDOW;
    using server::BODY_RECEIVE_WINDOW_BYTES;
    const auto t0 = server::UploadClock::clock::now();

    SECTION("a body must deliver a window's worth of bytes within the window") {
        server::UploadClock c;
        c.begin(t0);
        CHECK(c.received(1000, t0 + 5s));
        CHECK(c.received(1000, t0 + BODY_RECEIVE_WINDOW));
        CHECK_FALSE(c.received(1, t0 + BODY_RECEIVE_WINDOW + 1ms));
    }

    SECTION("each window's worth of bytes extends the deadline from when it arrived") {
        server::UploadClock c;
        c.begin(t0);
        CHECK(c.received(BODY_RECEIVE_WINDOW_BYTES, t0 + 3s));
        CHECK(c.received(1, t0 + 3s + BODY_RECEIVE_WINDOW));
        CHECK_FALSE(c.received(1, t0 + 3s + BODY_RECEIVE_WINDOW + 1ms));
    }

    SECTION("the bodies of one connection count together") {
        // Two requests sharing a slow connection: neither alone delivers a window's worth, but
        // together they do, so neither is cut off.
        server::UploadClock c;
        c.begin(t0);
        c.begin(t0 + 1s);
        CHECK(c.received(BODY_RECEIVE_WINDOW_BYTES / 2, t0 + 4s));
        CHECK(c.received(BODY_RECEIVE_WINDOW_BYTES / 2, t0 + 5s));
        CHECK(c.received(1, t0 + 5s + BODY_RECEIVE_WINDOW));
        CHECK_FALSE(c.end());
        CHECK(c.end());
    }

    SECTION("an idle connection starts a fresh window with its next body") {
        server::UploadClock c;
        c.begin(t0);
        CHECK(c.end());
        auto t1 = t0 + 60s;
        c.begin(t1);
        CHECK(c.received(1, t1 + BODY_RECEIVE_WINDOW));
        CHECK_FALSE(c.received(1, t1 + BODY_RECEIVE_WINDOW + 1ms));
    }
}

TEST_CASE("https backends", "[https]") {
    for (auto backend : server::available_https_backends()) {
        for (const auto& version : http_versions(backend)) {
            DYNAMIC_SECTION("backend " << to_string(backend) << " over " << version_name(version)) {
                test_node node{backend};
                node.http_version = version;
                REQUIRE(node.port != 0);

                SECTION("ping") {
                    auto r = post(node, "/ping_test/v1");
                    CHECK(r.status_code == 200);
                    CHECK(r.status_line == node.status_line(200, "OK"));
                    CHECK(r.header["X-Oxen-Snode-Pubkey"] ==
                          oxenc::to_base64(node.keys.legacy.pub.view()));
                    CHECK(r.header["Server"] ==
                          "Oxen Storage Server/" + std::string{STORAGE_SERVER_VERSION_STRING});
                    CHECK(r.header["Content-Type"] == "text/plain");
                    CHECK(r.text.empty());
                    // An immediate reply (no body read) must not cost the client its connection.
                    CHECK(r.header["Connection"] != "close");
                }

                SECTION("deprecated stats endpoint") {
                    auto r = get(node, "/get_stats/v1");
                    CHECK(r.status_code == 200);
                    CHECK(r.header["Content-Type"] == "application/json");
                    auto j = nlohmann::json::parse(r.text);
                    CHECK(j["version"] == STORAGE_SERVER_VERSION_STRING);
                }

                SECTION("unknown routes") {
                    auto r = get(node, "/nope");
                    CHECK(r.status_code == 404);
                    CHECK(r.status_line == node.status_line(404, "Not Found"));
                    CHECK(r.header["Content-Type"] == "text/plain");
                    CHECK(r.text == "GET /nope Not Found");

                    // Right path, wrong method:
                    r = get(node, "/storage_rpc/v1");
                    CHECK(r.status_code == 404);
                    CHECK(r.text == "GET /storage_rpc/v1 Not Found");
                }

                SECTION("storage rpc round trip through OMQ") {
                    auto r = post(node, "/storage_rpc/v1", info_request);
                    CHECK(r.status_code == 200);
                    CHECK(r.header["Content-Type"] == "application/json");
                    auto j = nlohmann::json::parse(r.text);
                    CHECK(j.count("version"));
                }

                SECTION("short json body survives moving the rendered response") {
                    // A body of 15 bytes or fewer fits inside the std::string object itself, so a
                    // view of it does not survive the string being moved; longer bodies live in a
                    // separate buffer that moves with the string and so never showed the problem.
                    // Both backends move what render() returns before writing it.  (No round trip:
                    // a client request whose reply is that short needs the swarm, which this node
                    // doesn't have.)
                    rpc::Response resp{
                            http::OK, nlohmann::json{{"expiries", nlohmann::json::object()}}};
                    auto rendered = node.https->render(resp);
                    server::RenderedResponse moved = std::move(rendered);
                    CHECK(moved.body == R"({"expiries":{}})");
                    server::RenderedResponse assigned;
                    assigned = node.https->render(resp);
                    CHECK(assigned.body == R"({"expiries":{}})");
                }

                SECTION("obsolete long-poll header") {
                    auto r = post(
                            node, "/storage_rpc/v1", info_request, {{"X-Loki-Long-Poll", "1"}});
                    CHECK(r.status_code == 410);
                }

                SECTION("onion request that does not parse") {
                    auto r = post(node, "/onion_req/v2", "this is not an onion request");
                    CHECK(r.status_code == 400);
                    CHECK(r.text.starts_with("Error parsing onion request"));
                }

                SECTION("body size limit applies to uploads of unknown length") {
                    // A body of unknown length is sent without a Content-Length (chunked over
                    // HTTP/1.1, plain DATA frames over HTTP/2), so there is nothing for the
                    // pre-body check to see, and this exercises the running-total enforcement while
                    // the body streams in.
                    std::string big(server::MAX_REQUEST_BODY_SIZE + 1, 'x');
                    size_t sent = 0;
                    auto r = cpr::Post(
                            cpr::Url{node.url("/onion_req/v2")},
                            cpr::ReadCallback{[&](char* buf, size_t& size, intptr_t) {
                                size = std::min(size, big.size() - sent);
                                std::memcpy(buf, big.data() + sent, size);
                                sent += size;
                                return true;
                            }},
                            no_verify,
                            node.http_version);
                    CHECK(r.status_code == 413);
                }

                SECTION("a body trickled in too slowly is cut off") {
                    // One byte every half second never goes quiet for long enough to trip an
                    // inactivity timeout, but falls far short of the minimum upload rate. Depending
                    // on the backend the client gets a 408, or (when the library's own timer gets
                    // there first, or it cannot answer mid-upload) its connection dropped.
                    auto started = std::chrono::steady_clock::now();
                    auto r = cpr::Post(
                            cpr::Url{node.url("/onion_req/v2")},
                            cpr::ReadCallback{[&](char* buf, size_t& size, intptr_t) {
                                // The client side gives up eventually, so that a backend that never
                                // cuts it off fails the test rather than hanging it.
                                if (std::chrono::steady_clock::now() - started > 30s)
                                    return false;
                                std::this_thread::sleep_for(500ms);
                                buf[0] = 'x';
                                size = 1;
                                return true;
                            }},
                            no_verify,
                            node.http_version);
                    auto took = std::chrono::steady_clock::now() - started;
                    CHECK((r.status_code == 408 || r.status_code == 0));
                    CHECK(took >= server::BODY_RECEIVE_WINDOW);
                    CHECK(took < server::BODY_RECEIVE_WINDOW + 6s);
                }

                SECTION("keep-alive") {
                    cpr::Session s;
                    s.SetUrl(cpr::Url{node.url("/storage_rpc/v1")});
                    s.SetSslOptions(no_verify);
                    s.SetHttpVersion(node.http_version);
                    s.SetBody(cpr::Body{info_request});
                    for (int i = 0; i < 3; i++) {
                        auto r = s.Post();
                        CHECK(r.status_code == 200);
                        CHECK(r.header["Connection"] != "close");
                    }
                }

                SECTION("many requests in flight from one client") {
                    // Over HTTP/2 these share one multiplexed connection, which is what the HTTP/2
                    // backend is for; over HTTP/1.1 the client opens as many connections as it
                    // needs.
                    constexpr int requests = 20;
                    cpr::MultiPerform multi;
                    std::vector<std::shared_ptr<cpr::Session>> sessions;
                    for (int i = 0; i < requests; i++) {
                        auto& s = sessions.emplace_back(std::make_shared<cpr::Session>());
                        s->SetUrl(cpr::Url{node.url("/storage_rpc/v1")});
                        s->SetSslOptions(no_verify);
                        s->SetHttpVersion(node.http_version);
                        s->SetBody(cpr::Body{info_request});
                        multi.AddSession(s);
                    }
                    auto responses = multi.Post();
                    REQUIRE(responses.size() == requests);
                    for (const auto& r : responses) {
                        CHECK(r.status_code == 200);
                        CHECK(r.status_line == node.status_line(200, "OK"));
                    }
                }

                SECTION("concurrent requests") {
                    constexpr int threads = 8, per_thread = 10;
                    std::atomic<int> ok{0}, total{0};
                    std::vector<std::thread> pool;
                    for (int t = 0; t < threads; t++)
                        pool.emplace_back([&] {
                            for (int i = 0; i < per_thread; i++) {
                                auto r = post(node, "/storage_rpc/v1", info_request);
                                total++;
                                if (r.status_code == 200)
                                    ok++;
                            }
                        });
                    for (auto& t : pool)
                        t.join();
                    CHECK(total == threads * per_thread);
                    CHECK(ok == threads * per_thread);
                }
            }
        }
    }
}

#ifdef OXENSS_HTTPS_UWEBSOCKETS

// uWebSockets keeps its event loop in a thread_local, freed when the server thread exits, but a
// response to a request still in flight at shutdown (an onion request forwarded to another node,
// say) arrives afterwards on an OMQ worker and is handed to that loop.  It must be dropped rather
// than queued into freed memory.
TEST_CASE("https backend - uWebSockets drops work handed to it after shutdown", "[https]") {
    test_node node{server::HttpsBackend::uwebsockets};
    auto& uws = dynamic_cast<server::HTTPS_uWS&>(*node.https);
    node.https->shutdown(true);

    bool ran = false;
    uws.run_on_loop([&ran] { ran = true; });
    CHECK_FALSE(ran);
}

#endif

#ifdef OXENSS_HTTPS_H2O

// A request still uploading its body when the server shuts down holds its connection open; H2O
// must not wait on it forever, nor free the request while we still refer to it.  The client gets
// a 503 (or its connection closed) once the shutdown grace period runs out.
TEST_CASE("https backend - H2O shuts down with a request still uploading", "[https]") {
    for (const auto& version : http_versions(server::HttpsBackend::h2o)) {
        DYNAMIC_SECTION("over " << version_name(version)) {
            test_node node{server::HttpsBackend::h2o};
            node.http_version = version;

            std::promise<void> uploading;
            std::atomic<bool> stop{false};
            std::thread client{[&] {
                bool first = true;
                auto r = cpr::Post(
                        cpr::Url{node.url("/onion_req/v2")},
                        cpr::ReadCallback{[&](char* buf, size_t& size, intptr_t) {
                            if (first) {
                                first = false;
                                uploading.set_value();
                            }
                            if (stop)
                                return false;
                            std::this_thread::sleep_for(10ms);
                            buf[0] = 'x';
                            size = 1;
                            return true;
                        }},
                        no_verify,
                        node.http_version);
                CHECK(r.status_code != 200);
            }};

            uploading.get_future().wait();
            std::this_thread::sleep_for(200ms);
            auto started = std::chrono::steady_clock::now();
            node.https->shutdown(true);
            auto took = std::chrono::steady_clock::now() - started;
            stop = true;
            client.join();
            CHECK(took < 10s);
        }
    }
}

#endif

#if defined(OXENSS_HTTPS_MICROHTTPD) && defined(__linux__)

namespace {

// CPU time consumed so far, in milliseconds, by the thread of this process named `name`.
std::optional<long> thread_cpu_ms(std::string_view name) {
    for (const auto& task : std::filesystem::directory_iterator{"/proc/self/task"}) {
        std::string comm;
        std::getline(std::ifstream{task.path() / "comm"}, comm);
        if (comm != name)
            continue;
        std::string stat;
        std::getline(std::ifstream{task.path() / "stat"}, stat);
        // The fields after the parenthesised name are whitespace separated, starting at field 3;
        // utime and stime are fields 14 and 15.
        std::istringstream fields{stat.substr(stat.rfind(')') + 2)};
        std::string tok;
        long ticks = 0;
        for (int field = 3; fields >> tok && field <= 15; field++)
            if (field >= 14)
                ticks += std::stol(tok);
        return ticks * 1000 / sysconf(_SC_CLK_TCK);
    }
    return std::nullopt;
}

}  // namespace

// libmicrohttpd's epoll mode left a connection whose TLS handshake was waiting on the client on
// its ready list, so it polled with a zero timeout and re-ran the handshake continuously until
// the client's next flight arrived; a client that never finished kept it spinning until the
// connection timeout.  session-deps carries a patch for it; this makes sure it stays fixed.
TEST_CASE("https backend - a stalled TLS handshake does not spin libmicrohttpd", "[https]") {
    test_node node{server::HttpsBackend::microhttpd};

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(node.port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    REQUIRE(fcntl(fd, F_SETFL, O_NONBLOCK) == 0);

    // Send the ClientHello and then never send anything else: the server answers with its flight
    // and is left waiting for our Finished.
    gnutls_certificate_credentials_t cred;
    REQUIRE(gnutls_certificate_allocate_credentials(&cred) == 0);
    gnutls_session_t session;
    REQUIRE(gnutls_init(&session, GNUTLS_CLIENT | GNUTLS_NONBLOCK) == 0);
    REQUIRE(gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, cred) == 0);
    REQUIRE(gnutls_set_default_priority(session) == 0);
    gnutls_transport_set_int(session, fd);
    REQUIRE(gnutls_handshake(session) == GNUTLS_E_AGAIN);
    std::this_thread::sleep_for(200ms);

    auto before = thread_cpu_ms("MHD-single");
    REQUIRE(before);
    std::this_thread::sleep_for(500ms);
    auto after = thread_cpu_ms("MHD-single");
    REQUIRE(after);
    // Waiting on the client costs nothing; the spin burns the whole interval.
    CHECK(*after - *before < 50);

    gnutls_deinit(session);
    gnutls_certificate_free_credentials(cred);
    close(fd);
}

#endif

// Throughput/latency comparison of the backends on loopback.  Everything but the HTTP/TLS layer
// is identical between them, so this isolates exactly the thing the runtime switch changes.
// Hidden from normal runs; invoke with:  ./Test "[https-bench]"
TEST_CASE("https backend benchmark", "[.][https-bench]") {
    using clock = std::chrono::steady_clock;
    using namespace std::chrono;

    struct scenario {
        const char* name;
        std::string_view path;
        std::string body;
        int threads;
        int requests;    // total, split across threads
        bool keepalive;  // one connection per thread, or a fresh TLS handshake per request
    };
    const std::vector<scenario> scenarios{
            {"ping, keep-alive, 1 thread", "/ping_test/v1", "", 1, 2000, true},
            {"ping, keep-alive, 16 threads", "/ping_test/v1", "", 16, 8000, true},
            {"info via OMQ, keep-alive, 16 threads",
             "/storage_rpc/v1",
             info_request,
             16,
             8000,
             true},
            {"ping, new connection each, 8 threads", "/ping_test/v1", "", 8, 800, false},
    };

    fmt::print(
            stderr,
            "\n{:<40} {:>20} {:>10} {:>10} {:>10}\n",
            "scenario",
            "backend",
            "req/s",
            "p50 ms",
            "p99 ms");

    for (auto backend : server::available_https_backends()) {
        for (const auto& version : http_versions(backend)) {
            test_node node{backend};
            node.http_version = version;
            // Everything comes from 127.0.0.1, which the per-IP limiter would otherwise cut off.
            node.rl.set_client_limiting(false);
            for (const auto& sc : scenarios) {
                std::mutex mu;
                std::vector<double> latencies;
                latencies.reserve(sc.requests);
                std::atomic<int> failures{0};
                const int per_thread = sc.requests / sc.threads;

                auto worker = [&] {
                    std::vector<double> mine;
                    mine.reserve(per_thread);
                    std::optional<cpr::Session> session;
                    if (sc.keepalive) {
                        session.emplace();
                        session->SetUrl(cpr::Url{node.url(sc.path)});
                        session->SetSslOptions(no_verify);
                        session->SetHttpVersion(node.http_version);
                        session->SetBody(cpr::Body{sc.body});
                    }
                    for (int i = 0; i < per_thread; i++) {
                        auto t0 = clock::now();
                        auto r = session ? session->Post() : post(node, sc.path, sc.body);
                        mine.push_back(duration<double, std::milli>(clock::now() - t0).count());
                        if (r.status_code != 200)
                            failures++;
                    }
                    std::lock_guard lock{mu};
                    latencies.insert(latencies.end(), mine.begin(), mine.end());
                };

                auto start = clock::now();
                std::vector<std::thread> pool;
                for (int t = 0; t < sc.threads; t++)
                    pool.emplace_back(worker);
                for (auto& t : pool)
                    t.join();
                auto elapsed = duration<double>(clock::now() - start).count();

                std::ranges::sort(latencies);
                auto pct = [&](double p) {
                    return latencies[std::min(latencies.size() - 1, size_t(p * latencies.size()))];
                };
                fmt::print(
                        stderr,
                        "{:<40} {:>20} {:>10.0f} {:>10.2f} {:>10.2f}{}\n",
                        sc.name,
                        "{} {}"_format(to_string(backend), version_name(version)),
                        latencies.size() / elapsed,
                        pct(0.50),
                        pct(0.99),
                        failures ? fmt::format("   ({} failed!)", failures.load()) : "");
                CHECK(failures == 0);
            }
        }
    }
}
