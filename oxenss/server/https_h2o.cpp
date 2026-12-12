#include "https_h2o.h"

#include <oxenss/logging/oxen_logger.h>
#include <oxenss/utils/string_utils.hpp>

#include <h2o.h>
#include <h2o/multithread.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <fmt/format.h>

#include <atomic>
#include <chrono>
#include <future>
#include <mutex>
#include <new>
#include <system_error>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>

extern "C" {
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
}

namespace oxenss::server {

static auto logcat = log::Cat("server");

namespace {

    using namespace std::literals;

    // How long shutdown lets in-flight requests finish before failing whatever is left, and then
    // how long it gives those failures (and connection closes) to reach the wire.
    constexpr auto shutdown_grace = 5s;
    constexpr auto shutdown_flush = 1s;

    struct h2o_call;

    // The state of one request that needs its body read, shared between the request (which H2O
    // frees when the request completes or the client goes away) and the HttpsCall (which can
    // outlive it, if the client leaves while a worker is still busy).  Everything here except the
    // shared_ptr's own reference count is touched only on the loop thread.
    struct request_state {
        HTTPS_H2O::Impl& impl;
        // The H2O request, or nullptr once H2O has freed it.
        h2o_req_t* req;
        // Owns the call while its body is being read; once the body is complete the call is
        // handed to the core and this is empty.
        std::shared_ptr<h2o_call> reading;
        // The call, for marking it aborted if the request goes away first.
        std::weak_ptr<h2o_call> call;
        // Set once a response has been written to `req`.
        bool responded = false;
        // The connection's upload clock, while this request's body counts against it.
        std::shared_ptr<UploadClock> upload_clock;
        // H2O's id for the request's connection, which keys the connection's upload clock.
        uint64_t conn_id;

        request_state(HTTPS_H2O::Impl& impl, h2o_req_t* req) :
                impl{impl}, req{req}, conn_id{req->conn->id} {}
    };

    // A response, and what render() made of it, kept in the request's memory pool for as long as
    // the request lives, so that H2O can send the body and headers straight from it rather than
    // from copies.
    struct held_response {
        rpc::Response response;
        RenderedResponse rendered;
    };

    struct h2o_call : HttpsCall {
        std::shared_ptr<request_state> state;

        h2o_call(HTTPS& https, std::shared_ptr<request_state> state) :
                HttpsCall{https}, state{std::move(state)} {}

        // Dropped without a reply (OMQ overloaded): make sure the client gets an error rather than
        // a request left waiting forever.
        ~h2o_call() override;

      protected:
        void send(rpc::Response response, bool force_close) override;
    };

    // What travels through H2O's inter-thread queue.  The queue links messages through the
    // h2o_multithread_message_t, which must come first so that a pointer to it is a pointer to the
    // message; the payload is kept behind a pointer so that this stays a standard-layout type.
    struct reply_payload {
        std::shared_ptr<request_state> state;
        rpc::Response response;
        bool force_close;
    };
    struct reply_message {
        h2o_multithread_message_t super;
        reply_payload* payload;
    };
    static_assert(std::is_standard_layout_v<reply_message>);

    // Lives in the request's memory pool, so that H2O tells us (by disposing of it) when the
    // request is gone.
    struct request_hook {
        std::shared_ptr<request_state> state;
    };

    std::system_error sys_error(std::string_view what) {
        return std::system_error{errno, std::generic_category(), std::string{what}};
    }

    std::string openssl_error() {
        std::string err;
        while (auto code = ERR_get_error()) {
            char buf[256];
            ERR_error_string_n(code, buf, sizeof(buf));
            if (!err.empty())
                err += "; ";
            err += buf;
        }
        return err.empty() ? "unknown error"s : err;
    }

    // Opens a listening socket on `addr`:`port`.  An IPv6 socket also takes IPv4 connections
    // when `dual_stack` is set; that is only possible if nothing else is binding the IPv4 side.
    int open_listener(const std::string& addr, uint16_t port, bool dual_stack) {
        sockaddr_storage ss{};
        socklen_t len;
        bool v6 = addr.find(':') != std::string::npos;
        if (v6) {
            auto* in6 = reinterpret_cast<sockaddr_in6*>(&ss);
            in6->sin6_family = AF_INET6;
            in6->sin6_port = htons(port);
            if (inet_pton(AF_INET6, addr.c_str(), &in6->sin6_addr) != 1)
                throw std::runtime_error{"invalid IPv6 address '" + addr + "'"};
            len = sizeof(sockaddr_in6);
        } else {
            auto* in = reinterpret_cast<sockaddr_in*>(&ss);
            in->sin_family = AF_INET;
            in->sin_port = htons(port);
            if (inet_pton(AF_INET, addr.c_str(), &in->sin_addr) != 1)
                throw std::runtime_error{"invalid IPv4 address '" + addr + "'"};
            len = sizeof(sockaddr_in);
        }

        int fd = socket(ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd == -1)
            throw sys_error("socket");
        int on = 1, v6only = dual_stack ? 0 : 1;
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0 ||
            (v6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) != 0) ||
            bind(fd, reinterpret_cast<sockaddr*>(&ss), len) != 0 || listen(fd, SOMAXCONN) != 0) {
            auto err = sys_error("bind");
            close(fd);
            throw err;
        }
        return fd;
    }

    uint16_t local_port(int fd) {
        sockaddr_storage ss{};
        socklen_t len = sizeof(ss);
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len) != 0)
            return 0;
        if (ss.ss_family == AF_INET6)
            return ntohs(reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port);
        return ntohs(reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
    }

    void set_remote(HttpsRequest& request, h2o_req_t* req) {
        sockaddr_storage ss{};
        auto len = req->conn->callbacks->get_peername(req->conn, reinterpret_cast<sockaddr*>(&ss));
        if (len != 0 && ss.ss_family == AF_INET) {
            const auto* in = reinterpret_cast<const sockaddr_in*>(&ss);
            request.set_remote({reinterpret_cast<const uint8_t*>(&in->sin_addr), 4});
        } else if (len != 0 && ss.ss_family == AF_INET6) {
            const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&ss);
            std::span<const uint8_t> addr{reinterpret_cast<const uint8_t*>(&in6->sin6_addr), 16};
            // On a dual-stack socket IPv4 clients show up as ::ffff:a.b.c.d; report them as the
            // IPv4 address they are, as the other backends do.
            if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr))
                addr = addr.subspan(12);
            request.set_remote(addr);
        } else {
            request.set_remote({});
        }
    }

}  // namespace

struct HTTPS_H2O::Impl {
    HTTPS_H2O& https;
    std::vector<std::tuple<std::string, uint16_t, bool>> bind;
    SSL_CTX* ssl_ctx = nullptr;

    h2o_globalconf_t globalconf;

    // H2O's handler, with a way back to us.  H2O allocates it (at the size we ask for) and hands
    // us back the h2o_handler_t, so the handler must come first.
    struct handler {
        h2o_handler_t super;
        Impl* impl;
    };
    static_assert(std::is_standard_layout_v<handler>);

    // Listening sockets, opened by start() and handed to the loop thread.
    std::vector<int> listen_fds;

    // Owned by the loop thread once it is running.
    h2o_evloop_t* loop = nullptr;
    h2o_context_t ctx;
    h2o_accept_ctx_t accept_ctx{};
    std::vector<h2o_socket_t*> listeners;
    // Every request still waiting for its response, so that shutdown can fail them.
    std::unordered_set<request_state*> live;
    // The upload clock of each connection with a request body arriving (see UploadClock), keyed by
    // H2O's connection id; an entry goes once the last of its connection's bodies has arrived.
    std::unordered_map<uint64_t, std::shared_ptr<UploadClock>> upload_clocks;

    // Our receiver on the context's inter-thread queue.  `receiving` is cleared (under the mutex)
    // once the loop thread stops taking messages; anything posted after that is dropped, since
    // the request it answers no longer has a connection.
    struct receiver {
        h2o_multithread_receiver_t super;
        Impl* impl;
    };
    static_assert(std::is_standard_layout_v<receiver>);
    receiver replies{{}, this};
    std::mutex replies_mutex;
    bool receiving = false;

    std::atomic<bool> stop_requested{false};
    std::thread thread;
    bool started = false, stopped = false;

    Impl(HTTPS_H2O& https,
         std::vector<std::tuple<std::string, uint16_t, bool>> bind_,
         const std::filesystem::path& ssl_cert,
         const std::filesystem::path& ssl_key) :
            https{https}, bind{std::move(bind_)} {
        setup_tls(ssl_cert, ssl_key);

        h2o_config_init(&globalconf);
        // H2O sends this as the Server header itself, so render()'s copy is skipped in write().
        globalconf.server_name =
                h2o_iovec_init(https.server_header().data(), https.server_header().size());
        // The body size limit is enforced by the core, on Content-Length and on what actually
        // arrives (HttpsCall::append_body()), exactly as for the other backends, so that an
        // over-size request gets the same response whichever backend is running.  H2O never reads
        // more of a body than we ask it for, so its own limit is not needed to bound memory.
        globalconf.max_request_entity_size = SIZE_MAX;

        // Routing is done by HTTPS::on_headers(), so every request goes to the one handler.
        auto* host =
                h2o_config_register_host(&globalconf, h2o_iovec_init(H2O_STRLIT("default")), 65535);
        auto* path = h2o_config_register_path(host, "/", 0);
        auto* h = reinterpret_cast<handler*>(h2o_create_handler(path, sizeof(handler)));
        h->super.on_req = [](h2o_handler_t* self, h2o_req_t* req) {
            reinterpret_cast<handler*>(self)->impl->on_request(req);
            return 0;
        };
        h->super.supports_request_streaming = 1;
        h->impl = this;
    }

    ~Impl() {
        h2o_config_dispose(&globalconf);
        if (ssl_ctx)
            SSL_CTX_free(ssl_ctx);
    }

    void setup_tls(const std::filesystem::path& cert, const std::filesystem::path& key) {
        ssl_ctx = SSL_CTX_new(TLS_server_method());
        if (!ssl_ctx)
            throw std::runtime_error{"Failed to create TLS context: " + openssl_error()};
        // The same policy as uSockets applies for the uWebSockets backend.
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
        SSL_CTX_set_mode(ssl_ctx, SSL_MODE_RELEASE_BUFFERS);
        if (SSL_CTX_set_cipher_list(ssl_ctx, OPENSSL_TLS12_CIPHERS) != 1)
            throw std::runtime_error{"Failed to set TLS ciphers: " + openssl_error()};
        if (SSL_CTX_use_certificate_chain_file(ssl_ctx, cert.c_str()) != 1)
            throw std::runtime_error{"Failed to load TLS certificate: " + openssl_error()};
        if (SSL_CTX_use_PrivateKey_file(ssl_ctx, key.c_str(), SSL_FILETYPE_PEM) != 1)
            throw std::runtime_error{"Failed to load TLS key: " + openssl_error()};
        h2o_ssl_register_alpn_protocols(ssl_ctx, h2o_http2_alpn_protocols);
    }

    // Hands a response to the loop thread for `state`'s request.  Safe from any thread.
    void post(std::shared_ptr<request_state> state, rpc::Response response, bool force_close) {
        auto* msg = new reply_message{
                {}, new reply_payload{std::move(state), std::move(response), force_close}};
        std::lock_guard lock{replies_mutex};
        if (!receiving) {
            delete msg->payload;
            delete msg;
            return;
        }
        h2o_multithread_send_message(&replies.super, &msg->super);
    }

    static void on_replies(h2o_multithread_receiver_t* r, h2o_linklist_t* messages) {
        auto& impl = *reinterpret_cast<receiver*>(r)->impl;
        while (!h2o_linklist_is_empty(messages)) {
            auto* msg = reinterpret_cast<reply_message*>(messages->next);
            h2o_linklist_unlink(&msg->super.link);
            std::unique_ptr<reply_payload> payload{msg->payload};
            delete msg;
            auto& state = *payload->state;
            if (!state.req || state.responded)
                continue;
            state.responded = true;
            impl.write(state.req, std::move(payload->response), payload->force_close);
        }
    }

    // Writes `response` as the response to `req`.  Loop thread only.
    void write(h2o_req_t* req, rpc::Response response, bool force_close) {
        auto* held = static_cast<held_response*>(
                h2o_mem_alloc_shared(&req->pool, sizeof(held_response), [](void* p) {
                    static_cast<held_response*>(p)->~held_response();
                }));
        new (held) held_response{std::move(response), {}};
        held->rendered = https.render(held->response);
        const auto& rendered = held->rendered;

        req->res.status = rendered.status.first;
        // The reason has to be NUL-terminated, which the view need not be.
        req->res.reason =
                h2o_strdup(&req->pool, rendered.status.second.data(), rendered.status.second.size())
                        .base;
        for (const auto& [name, value] : rendered.headers) {
            if (util::string_iequal(name, "server"))
                continue;
            auto lower = util::lowercase_ascii_string(name);
            auto lname = h2o_strdup(&req->pool, lower.data(), lower.size());
            h2o_add_header_by_str(
                    &req->pool,
                    &req->res.headers,
                    lname.base,
                    lname.len,
                    1,
                    name.c_str(),
                    value.data(),
                    value.size());
        }
        if (force_close || https.closing())
            req->http1_is_persistent = 0;
        req->res.content_length = rendered.body.size();

        static h2o_generator_t generator{nullptr, nullptr};
        h2o_start_response(req, &generator);
        if (h2o_memis(req->input.method.base, req->input.method.len, H2O_STRLIT("HEAD"))) {
            h2o_send(req, nullptr, 0, H2O_SEND_STATE_FINAL);
        } else {
            auto body = h2o_iovec_init(rendered.body.data(), rendered.body.size());
            h2o_send(req, &body, 1, H2O_SEND_STATE_FINAL);
        }
    }

    // Starts counting `state`'s body against its connection's upload clock.
    void begin_body(request_state& state, HttpsCall& call) {
        auto& clock = upload_clocks[state.conn_id];
        if (!clock)
            clock = std::make_shared<UploadClock>();
        clock->begin();
        call.use_upload_clock(clock);
        state.upload_clock = clock;
    }

    // Stops counting `state`'s body against its connection's upload clock, once its body has
    // arrived or will no longer be read.  Safe to call more than once.
    void end_body(request_state& state) {
        if (!state.upload_clock)
            return;
        if (state.upload_clock->end())
            upload_clocks.erase(state.conn_id);
        state.upload_clock.reset();
    }

    // Adds `chunk` to the call's body, or (returning false) answers and stops reading the request
    // if the body is too large or arriving too slowly.
    bool append(request_state& state, h2o_call& call, h2o_iovec_t chunk) {
        auto result = call.append_body({chunk.base, chunk.len});
        if (result == HttpsCall::BodyResult::ok)
            return true;
        end_body(state);
        state.reading.reset();
        call.reply(HTTPS::body_rejected_response(result), true);
        return false;
    }

    void on_request(h2o_req_t* req) {
        HttpsRequest request;
        request.method = std::string{req->method.base, req->method.len};
        // The path without its query string, as the other backends give it.
        auto path_len = std::min(req->input.path.len, req->input.query_at);
        request.uri = std::string{req->input.path.base, path_len};
        for (size_t i = 0; i < req->headers.size; i++) {
            const auto& h = req->headers.entries[i];
            request.headers[std::string{h.name->base, h.name->len}] =
                    std::string{h.value.base, h.value.len};
        }
        set_remote(request, req);

        if (auto immediate = https.on_headers(request)) {
            write(req, std::move(immediate->response), immediate->force_close);
            return;
        }

        auto state = std::make_shared<request_state>(*this, req);
        auto* hook = static_cast<request_hook*>(
                h2o_mem_alloc_shared(&req->pool, sizeof(request_hook), [](void* p) {
                    auto* hook = static_cast<request_hook*>(p);
                    hook->state->impl.on_request_gone(*hook->state);
                    hook->~request_hook();
                }));
        new (hook) request_hook{state};
        live.insert(state.get());

        auto call = std::make_shared<h2o_call>(https, state);
        call->request = std::move(request);
        state->call = call;
        begin_body(*state, *call);

        // Whatever of the body has arrived so far is in req->entity.
        if (!append(*state, *call, req->entity))
            return;
        if (!req->proceed_req) {
            // The body was complete before we were called.
            end_body(*state);
            https.dispatch(std::move(call));
            return;
        }
        state->reading = std::move(call);
        req->write_req.cb = [](void* ctx, int is_end_stream) {
            auto& state = *static_cast<request_state*>(ctx);
            state.impl.on_body(state, is_end_stream);
            return 0;
        };
        req->write_req.ctx = state.get();
        // Tells H2O we have taken what was in req->entity and want the rest.  This can call back
        // into on_body() before it returns, so nothing may follow it.
        req->proceed_req(req, nullptr);
    }

    void on_body(request_state& state, bool is_end_stream) {
        auto call = state.reading;
        if (!call || !state.req)
            return;
        auto* req = state.req;
        if (!append(state, *call, req->entity))
            return;
        if (is_end_stream) {
            end_body(state);
            state.reading.reset();
            https.dispatch(std::move(call));
            return;
        }
        // As in on_request(), this can re-enter on_body() before it returns.
        req->proceed_req(req, nullptr);
    }

    // Called (on the loop thread) when H2O frees a request we were tracking: either it has been
    // answered, or the client went away.
    void on_request_gone(request_state& state) {
        end_body(state);
        state.req = nullptr;
        live.erase(&state);
        if (!state.responded) {
            if (auto call = state.call.lock())
                call->aborted = true;
        }
        state.reading.reset();
    }

    static void on_accept(h2o_socket_t* listener, const char* err) {
        if (err)
            return;
        auto& impl = *static_cast<Impl*>(listener->data);
        while (auto* sock = h2o_evloop_socket_accept(listener))
            h2o_accept(&impl.accept_ctx, sock);
    }

    size_t open_connections() const {
        return ctx._conns.num_conns.idle + ctx._conns.num_conns.active +
               ctx._conns.num_conns.shutdown;
    }

    template <typename Pred>
    void run_until(Pred done, std::chrono::milliseconds timeout) {
        auto deadline = std::chrono::steady_clock::now() + timeout;
        while (!done() && std::chrono::steady_clock::now() < deadline)
            h2o_evloop_run(loop, 10);
    }

    void run(std::promise<void> ready) {
        // A write to a connection the client has closed raises SIGPIPE, which would kill the
        // process; blocked in this thread, it instead leaves the write failing with EPIPE, which
        // H2O handles.  Only this thread writes to H2O's sockets, so nothing else is affected.
        sigset_t pipe;
        sigemptyset(&pipe);
        sigaddset(&pipe, SIGPIPE);
        pthread_sigmask(SIG_BLOCK, &pipe, nullptr);

        loop = h2o_evloop_create();
        h2o_context_init(&ctx, loop, &globalconf);
        accept_ctx.ctx = &ctx;
        accept_ctx.hosts = globalconf.hosts;
        accept_ctx.ssl_ctx = ssl_ctx;
        h2o_multithread_register_receiver(ctx.queue, &replies.super, on_replies);
        {
            std::lock_guard lock{replies_mutex};
            receiving = true;
        }
        for (int fd : listen_fds) {
            auto* sock = h2o_evloop_socket_create(loop, fd, H2O_SOCKET_FLAG_DONT_READ);
            sock->data = this;
            h2o_socket_read_start(sock, on_accept);
            listeners.push_back(sock);
        }
        listen_fds.clear();
        ready.set_value();

        // H2O keeps freed buffers in per-thread caches for reuse, and expects to be given the
        // chance to trim them on every pass through the loop; the return value says how long the
        // loop may sleep before it needs that chance again.
        while (!stop_requested.load())
            h2o_evloop_run(loop, h2o_cleanup_thread(h2o_now(loop), &ctx));

        wind_down();
    }

    void wind_down() {
        log::trace(logcat, "closing {} listening sockets", listeners.size());
        for (auto* sock : listeners)
            h2o_socket_close(sock);
        listeners.clear();

        // Requests in flight get to finish, on connections that close once they have; HTTP/2
        // clients are told (GOAWAY) not to start anything new.
        https.set_closing();
        h2o_context_request_shutdown(&ctx);
        run_until([this] { return live.empty(); }, shutdown_grace);

        if (!live.empty())
            log::debug(
                    logcat, "failing {} HTTPS requests still in flight at shutdown", live.size());
        for (auto* state : std::vector<request_state*>(live.begin(), live.end())) {
            if (state->req && !state->responded) {
                state->responded = true;
                write(state->req,
                      error_response(http::SERVICE_UNAVAILABLE, "Server shutting down"sv),
                      true);
            }
        }
        h2o_context_close_idle_connections(&ctx, SIZE_MAX, 0);
        run_until([this] { return open_connections() == 0; }, shutdown_flush);

        {
            std::lock_guard lock{replies_mutex};
            receiving = false;
        }
        // Replies posted before that are still queued; the receiver must be empty before it can
        // be unregistered.  Their requests are gone, so delivering them just drops them.
        run_until(
                [this] { return h2o_linklist_is_empty(&replies.super._messages); }, shutdown_flush);
        h2o_multithread_unregister_receiver(ctx.queue, &replies.super);

        size_t still_open = open_connections();
        h2o_context_dispose(&ctx);
        // The loop can only be destroyed once nothing holds a timer on it, which a connection
        // that never closed (or a TLS handshake still pending) still does.  This only happens at
        // shutdown, so leaving the loop behind is the lesser evil.
        if (still_open == 0 && h2o_timerwheel_get_wake_at(loop->_timeouts) == UINT64_MAX)
            h2o_evloop_destroy(loop);
        else
            log::warning(
                    logcat,
                    "HTTPS server shut down with {} connection(s) still open; not freeing its "
                    "event loop",
                    still_open);
        loop = nullptr;
        // Empties the per-thread caches completely, since they die with this thread.  (This is
        // what h2o_cleanup_thread(0, ...) does, but only on a thread's first call; it does nothing
        // once the periodic trimming above has run.)
        h2o_buffer_clear_recycle(1);
        h2o_socket_clear_recycle(1);
        h2o_mem_clear_recycle(&h2o_mem_pool_allocator, 1);
    }

    void start() {
        if (started)
            throw std::logic_error{"Cannot call HTTPS::start() more than once"};
        started = true;

        // A "::" listener only gets to take IPv4 as well if nothing else is binding the IPv4 side.
        bool have_v4 = false;
        for (const auto& [addr, port, required] : bind)
            have_v4 |= addr.find(':') == std::string::npos;

        bool required_failed = false;
        for (const auto& [addr, port, required] : bind) {
            try {
                listen_fds.push_back(open_listener(addr, port, /*dual_stack=*/!have_v4));
                log::info(logcat, "HTTPS server listening at {}:{}", addr, port);
            } catch (const std::exception& e) {
                if (required) {
                    required_failed = true;
                    log::critical(
                            logcat,
                            "HTTPS server failed to bind to required address {}:{}: {}",
                            addr,
                            port,
                            e.what());
                } else {
                    log::warning(
                            logcat,
                            "HTTPS server failed to bind to (non-required) address {}:{}: {}",
                            addr,
                            port,
                            e.what());
                }
            }
        }

        if (listen_fds.empty() || required_failed) {
            std::string error = "RPC HTTP server failed to bind{}; tried to bind to: "_format(
                    listen_fds.empty() ? "; no valid bind address(es) given" : "");
            for (const auto& [addr, port, required] : bind)
                fmt::format_to(std::back_inserter(error), " {}:{}", addr, port);
            for (int fd : listen_fds)
                close(fd);
            listen_fds.clear();
            throw std::runtime_error{error};
        }

        for (int fd : listen_fds)
            ports.push_back(local_port(fd));

        std::promise<void> ready;
        auto ready_future = ready.get_future();
        thread = std::thread{[this, ready = std::move(ready)]() mutable { run(std::move(ready)); }};
        ready_future.get();
    }

    void shutdown(bool join) {
        if (!thread.joinable())
            return;
        if (!stopped) {
            log::trace(logcat, "initiating shutdown");
            stopped = true;
            stop_requested = true;
            // Wakes the loop so that it sees the flag.
            std::lock_guard lock{replies_mutex};
            if (receiving)
                h2o_multithread_send_message(&replies.super, nullptr);
        }
        if (join) {
            log::trace(logcat, "joining https server thread");
            thread.join();
            log::trace(logcat, "done shutdown");
        }
    }

    std::vector<uint16_t> ports;
};

namespace {

    h2o_call::~h2o_call() {
        if (replied || aborted)
            return;
        state->impl.post(state, HTTPS::busy_response(), false);
    }

    void h2o_call::send(rpc::Response response, bool force_close) {
        state->impl.post(state, std::move(response), force_close);
    }

}  // namespace

HTTPS_H2O::HTTPS_H2O(
        snode::ServiceNode& sn,
        rpc::RequestHandler& rh,
        rpc::RateLimiter& rl,
        std::vector<std::tuple<std::string, uint16_t, bool>> bind,
        const std::filesystem::path& ssl_cert,
        const std::filesystem::path& ssl_key,
        crypto::legacy_keypair legacy_keys) :
        HTTPS{sn, rh, rl, std::move(legacy_keys)},
        impl_{std::make_unique<Impl>(*this, std::move(bind), ssl_cert, ssl_key)} {}

HTTPS_H2O::~HTTPS_H2O() {
    shutdown(true);
}

void HTTPS_H2O::start() {
    impl_->start();
}

void HTTPS_H2O::shutdown(bool join) {
    impl_->shutdown(join);
}

std::vector<uint16_t> HTTPS_H2O::listening_ports() const {
    return impl_->ports;
}

}  // namespace oxenss::server
