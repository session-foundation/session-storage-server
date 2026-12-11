#include "omq.h"

#include <oxenss/crypto/channel_encryption.hpp>
#include <oxenmq/auth.h>
#include <oxenmq/connections.h>
#include <oxenss/crypto/keys.h>
#include <oxenss/logging/oxen_logger.h>
#include <oxenss/rpc/request_handler.h>
#include <oxenss/snode/contacts.h>
#include <oxenss/snode/service_node.h>
#include <oxenss/snode/sn_test.h>
#include <oxenss/utils/string_utils.hpp>
#include <oxenss/snode/service_node.h>

#include <oxenc/base64.h>
#include <oxenc/bt_serialize.h>
#include <oxenc/hex.h>
#include <oxenc/bt_producer.h>
#include <oxen/quic/format.hpp>
#include <sodium/crypto_sign.h>

#include <chrono>
#include <exception>
#include <optional>
#include <stdexcept>
#include <variant>

namespace oxenss::server {

static auto logcat = log::Cat("server");

std::string OMQ::peer_lookup(std::string_view pubkey_bin) const {
    log::trace(logcat, "[OMQ] Peer Lookup");

    if (pubkey_bin.size() != sizeof(crypto::x25519_pubkey))
        return "";
    crypto::x25519_pubkey pubkey;
    std::memcpy(pubkey.data(), pubkey_bin.data(), sizeof(crypto::x25519_pubkey));

    if (auto sn = service_node_->contacts().find(pubkey); sn && *sn)
        return fmt::format("tcp://{}:{}", sn->ip, sn->omq_quic_port);

    log::debug(logcat, "[OMQ] peer node not found via x25519 pubkey {}!", pubkey);
    return "";
}

void OMQ::handle_sn_data_ready(oxenmq::Message& message) {
    log::debug(
            logcat,
            "[OMQ] handle sn.data_ready from: {} (parts {})",
            message.conn.to_string(),
            message.data.size());

    auto& xpk_str = message.conn.pubkey();
    if (xpk_str.size() != sizeof(crypto::x25519_pubkey))
        return message.send_reply("Remote not recognized as SN");

    crypto::x25519_pubkey xpk;
    std::memcpy(xpk.data(), xpk_str.data(), sizeof(crypto::x25519_pubkey));
    auto pk = service_node_->contacts().lookup(xpk);
    if (!pk)
        return message.send_reply("Swarm mismatch");

    auto reply = service_node_->data_ready_handshake(
            *pk, message.data.empty() ? std::string_view{} : message.data[0]);
    message.send_reply(oxenmq::send_option::data_parts(reply));
}

void OMQ::handle_sn_data(oxenmq::Message& message) {
    log::debug(logcat, "[OMQ] handle_sn_data from: {}", message.conn.to_string());

    if (message.data.empty()) {
        log::warning(logcat, "Received empty data push from {}", message.remote);
        return;
    }

    // The body has to be copied because the message does not outlive this handler.
    omq_.inject_task(
            "bulkdata_omq",
            "sn.data",
            message.remote,
            [this,
             body = std::string{message.data[0]},
             from = message.conn.to_string(),
             send = message.send_later()] {
                if (!service_node_->process_push_batch(body, from))
                    return send.reply("Failed to store messages");
                send.reply("OK");
            });
}

void OMQ::handle_ping(oxenmq::Message& message) {
    log::debug(logcat, "Remote pinged me");
    service_node_->update_last_ping(snode::ReachType::OMQ);
    message.send_reply("pong");
}

void OMQ::handle_onion_request(
        std::string_view payload,
        rpc::OnionRequestMetadata&& data,
        oxenmq::Message::DeferredSend send) {
    data.cb = [send](rpc::Response res) {
#ifndef NDEBUG
        log::trace(logcat, "on response: {}...", debug_string(res).substr(0, 100));
#endif

        auto status = fmt::to_string(res.status.first);
        if (auto* js = std::get_if<nlohmann::json>(&res.body))
            send.reply(status, js->dump());
        else if (auto* binary = std::get_if<std::span<const std::byte>>(&res.body))
            send.reply(
                    status,
                    std::string_view{
                            reinterpret_cast<const char*>(binary->data()), binary->size()});
        else
            send.reply(status, view_body(res));
    };

    if (data.hop_no > rpc::MAX_ONION_HOPS)
        return data.cb({http::BAD_REQUEST, "onion request max path length exceeded"sv});

    request_handler_->process_onion_req(payload, std::move(data));
}

void OMQ::handle_onion_request(oxenmq::Message& message) {
    std::pair<std::string_view, rpc::OnionRequestMetadata> data;
    try {
        if (message.data.size() != 1)
            throw std::runtime_error{"expected 1 part, got {}"_format(message.data.size())};

        data = decode_onion_data(message.data[0]);
    } catch (const std::exception& e) {
        auto msg = "Invalid internal onion request: "s + e.what();
        log::error(logcat, "{}", msg);
        message.send_reply(fmt::to_string(http::BAD_REQUEST.first), msg);
        return;
    }

    handle_onion_request(data.first, std::move(data.second), message.send_later());
}

void OMQ::handle_get_stats(oxenmq::Message& message) {

    log::debug(logcat, "Received get_stats request via OMQ");

    auto payload = service_node_->get_stats();

    message.send_reply(payload);
}

void OMQ::handle_sn_storage_cc(oxenmq::Message& message) {
    if (message.data.size() != 2) {
        log::warning(
                logcat,
                "Invalid forwarded client request: incorrect number of message parts ({})",
                message.data.size());
        return message.send_reply(
                fmt::to_string(http::BAD_REQUEST.first),
                "Invalid request: expected 2 message parts, received {}"_format(
                        message.data.size()));
    }

    auto method = message.data[0];
    log::debug(logcat, "Handling forwarded OMQ RPC request for {}", method);

    bool found = handle_client_rpc(
            method,
            message.data[1],
            std::nullopt,
            [send = message.send_later()](http::response_code status, std::string_view body) {
                if (status == http::OK)
                    send.reply(body);
                else
                    send.reply(fmt::to_string(status.first), body);
            },
            /*forwarded=*/true);
    if (!found)
        message.send_reply(
                fmt::to_string(http::BAD_REQUEST.first),
                "Unknown forwarded command {}"_format(method));
}

OMQ::OMQ(const crypto::x25519_keypair& keys, std::filesystem::path admin_socket) :
        omq_{std::string{keys.pub.view()},
             std::string{keys.sec.view()},
             /*service_node=*/true,
             /*sn_lookup=*/[this](auto pk) { return peer_lookup(pk); }},
        admin_socket_{std::move(admin_socket)} {
    // clang-format off

    // Endpoints invoked by other SNs
    omq_.add_category("sn", oxenmq::Access{oxenmq::AuthLevel::none, true, false}, 2 /*reserved threads*/, 1000 /*max queue*/)
        .add_request_command("data_ready", [this](auto& m) { handle_sn_data_ready(m); })
        .add_request_command("data", [this](auto& m) { handle_sn_data(m); })
        .add_request_command("ping", [this](auto& m) { handle_ping(m); })
        .add_request_command("onion_request", [this](auto& m) { handle_onion_request(m); })
        .add_request_command("storage_cc", [this](auto& m) { handle_sn_storage_cc(m); })
        ;

    // Incoming message batches (swarm dumps and deliveries) arriving over QUIC: each is up to a
    // megabyte and ends in a bulk database write, so they get their own queue rather than holding
    // up the small, latency-sensitive node-to-node commands, and one thread, since the database
    // serialises writers and more would only contend.  A full queue drops the task, which the
    // sender sees as a timeout and answers by resending the window, so the queue is deep enough
    // for every peer to have a full window in flight at once.  Only injected tasks land here (see
    // QUIC::handle_request).
    omq_.add_category("bulkdata", oxenmq::AuthLevel::basic, 1 /*reserved threads*/, 200 /*max queue*/);

    // The same for batches arriving over oxenmq (see handle_sn_data), kept apart so that they
    // cannot crowd out the paced QUIC ones: a pre-2.12 peer sends its entire database in 9MB
    // batches all at once, never retries one that fails, and never gets asked again, so a dropped
    // batch is a permanent gap.  The depth matches what 2.11.x allowed the same blast in its "sn"
    // category.  This goes away with the oxenmq listener.
    omq_.add_category("bulkdata_omq", oxenmq::AuthLevel::basic, 1 /*reserved threads*/, 1000 /*max queue*/);

    // The commands in this category can be invoked by admin connections, which means anything that
    // connects to the admin socket.
    omq_.add_category("service", oxenmq::AuthLevel::admin)
        .add_request_command("get_stats", [this](auto& m) { handle_get_stats(m); })
        ;

    // We send a sub.block and sub.snode_addr to oxend to tell it to push new block notifications
    // and snode address updates to us via these endpoint:
    omq_.add_category("notify", oxenmq::AuthLevel::admin)
        .add_command("block", [this](auto&&) {
            log::debug(logcat, "Received new block notification from oxend, updating swarms");
            if (service_node_) service_node_->update_swarms();
        })
    .add_command("snode_addr", [this](oxenmq::Message&m ) {
        if (m.data.size() < 1)
            return;
        try {
            crypto::legacy_pubkey pk;
            snode::contact c;
            oxenc::bt_dict_consumer info{m.data[0]};
            pk = crypto::legacy_pubkey::from_bytes(info.require<std::string_view>("K"));
            if (auto edpk_bytes = info.maybe<std::string_view>("Ke"))
                c.pubkey_ed25519 = crypto::ed25519_pubkey::from_bytes(*edpk_bytes);
            else
                std::memcpy(c.pubkey_ed25519.data(), pk.data(), 32);
            c.pubkey_x25519 = crypto::x25519_pubkey::from_bytes(info.require<std::string_view>("Kx"));
            c.ip = snode::ipv4{info.require<std::string>("ip")};
            c.https_port = info.require<uint16_t>("sh");
            c.omq_quic_port = info.require<uint16_t>("sq");
            c.version = info.require<std::array<uint16_t, 3>>("vs");

            log::debug(logcat,"Received new snode address info from oxend for {}",
                    pk.hex());
            service_node_->contacts().update(pk, c);
        } catch (const std::exception& e) {
            log::error(logcat, "Received invalid snode address update from oxend: {}", e.what());
        }
    });

    // clang-format on
    omq_.set_general_threads(1);

    omq_.MAX_MSG_SIZE = MAX_REQUEST_BODY_SIZE;

    // Be explicit about wanting per-SN unique connection IDs:
    omq_.EPHEMERAL_ROUTING_ID = false;
}

void OMQ::connect_oxend(const oxenmq::address& oxend_rpc, const std::function<bool()>& keep_going) {
    // Establish our persistent connection to oxend.
    auto start = std::chrono::steady_clock::now();
    while (true) {
        auto prom = std::make_shared<std::promise<bool>>();
        auto fut = prom->get_future();
        log::info(logcat, "Establishing connection to oxend...");
        omq_.connect_remote(
                oxend_rpc,
                [this, prom](auto cid) {
                    oxend_conn_ = cid;
                    prom->set_value(true);
                },
                [prom, oxend_rpc](auto&&, std::string_view reason) {
                    log::warning(
                            logcat,
                            "failed to connect to local oxend @ {}: {}; retrying",
                            oxend_rpc.full_address(),
                            reason);
                    prom->set_value(false);
                },
                // Turn this off since we are using oxenmq's own key and don't want to replace some
                // existing connection to it that might also be using that pubkey:
                oxenmq::connect_option::ephemeral_routing_id{},
                oxenmq::AuthLevel::admin);

        if (snode::await_startup(fut, keep_going, "the connection to oxend")) {
            log::info(
                    logcat,
                    "Connected to oxend in {}",
                    util::short_duration(std::chrono::steady_clock::now() - start));
            break;
        }
        std::this_thread::sleep_for(500ms);
    }
}

constexpr auto OXEND_BUSY_POLL_INTERVAL = 2s;

std::optional<std::chrono::seconds> OMQ::oxend_top_block_age(
        const std::function<bool()>& keep_going, std::chrono::seconds busy_grace) {
    std::optional<std::chrono::steady_clock::time_point> busy_until;
    for (int errors = 0;;) {
        auto prom = std::make_shared<std::promise<std::optional<std::chrono::seconds>>>();
        auto fut = prom->get_future();
        oxend_request(
                "rpc.get_last_block_header", [prom](bool success, std::vector<std::string> data) {
                    try {
                        if (!success || data.size() < 2 || data[0] != "200")
                            throw std::runtime_error{"{}"_format(fmt::join(data, " "))};
                        auto reply = nlohmann::json::parse(data[1]);
                        // oxend answers BUSY, without a block header, from startup until it
                        // considers itself synchronized: an answer about its sync state, not a
                        // failure.
                        if (reply.value<std::string>("status", "") == "BUSY") {
                            prom->set_value(std::nullopt);
                            return;
                        }
                        auto& header = reply.at("block_header");
                        std::chrono::sys_seconds mined{
                                std::chrono::seconds{header.at("timestamp").get<int64_t>()}};
                        auto now = std::chrono::floor<std::chrono::seconds>(
                                std::chrono::system_clock::now());
                        auto age = std::max(0s, now - mined);
                        log::info(
                                logcat,
                                "oxend is at height {}; its top block is {} old",
                                header.at("height").get<uint64_t>(),
                                util::friendly_duration(age));
                        prom->set_value(age);
                    } catch (...) {
                        prom->set_exception(std::current_exception());
                    }
                });
        std::optional<std::chrono::seconds> age;
        try {
            age = snode::await_startup(fut, keep_going, "oxend's top block");
        } catch (const snode::startup_aborted&) {
            throw;
        } catch (const std::exception& e) {
            if (++errors >= 5)
                throw std::runtime_error{"Could not get the top block from oxend: "s + e.what()};
            log::warning(logcat, "Failed to get the top block from oxend: {}; retrying", e.what());
            snode::startup_sleep(1s, keep_going);
            continue;
        }
        if (age)
            return age;

        auto now = std::chrono::steady_clock::now();
        if (!busy_until) {
            busy_until = now + busy_grace;
            log::info(
                    logcat,
                    "oxend reports it is still syncing; waiting up to {} for it to catch up",
                    util::friendly_duration(busy_grace));
        }
        if (now >= *busy_until)
            return std::nullopt;
        snode::startup_sleep(OXEND_BUSY_POLL_INTERVAL, keep_going);
    }
}

void OMQ::init(
        snode::ServiceNode* sn,
        rpc::RequestHandler* rh,
        oxenmq::address oxend_rpc,
        const std::function<bool()>& keep_going) {
    // Initialization happens in 3 steps:
    // - connect to oxend
    // - get initial block update from oxend
    // - start OMQ/QUIC/HTTPS listeners
    assert(!service_node_);
    service_node_ = sn;
    request_handler_ = rh;
    omq_.start();
    // Block until we are connected to oxend:
    connect_oxend(oxend_rpc, keep_going);

    // Block until we get a block update from oxend:
    service_node_->on_oxend_connected(keep_going);

    // From SN_QUIC_ONLY_HARDFORK every node reaches every other over QUIC, so the public listener
    // is only needed by a node that starts before that hard fork.  oxenmq cannot close a listener
    // once it is open, so a node that is running when the hard fork arrives keeps its listener
    // until it is restarted.
    if (const auto hf = service_node_->hf(); hf >= snode::SN_QUIC_ONLY_HARDFORK)
        log::info(
                logcat,
                "Not listening for OxenMQ connections: node-to-node traffic is QUIC-only from HF "
                "{}.{}, and the network is at HF {}.{}",
                snode::SN_QUIC_ONLY_HARDFORK.first,
                snode::SN_QUIC_ONLY_HARDFORK.second,
                hf.first,
                hf.second);
    else {
        const auto port = service_node_->own_address().omq_quic_port;
        log::info(logcat, "Starting listening for OxenMQ connections on port {}", port);
        listen(fmt::format("tcp://0.0.0.0:{}", port),
               /*curve=*/true,
               // Nothing but other service nodes has any use for this listener (clients reach us
               // over HTTPS or QUIC, and local admin access is through the admin socket), so a
               // connection from any other key is refused outright.  oxenmq decides `sn` by
               // looking up the connecting key in the active SN list that Contacts keeps current,
               // which is already populated from oxend by the time we start listening.
               [](std::string_view /*addr*/, std::string_view /*pk*/, bool sn) {
                   return sn ? oxenmq::AuthLevel::none : oxenmq::AuthLevel::denied;
               });
    }

    if (!admin_socket_.empty()) {
        auto bind = "ipc://{}"_format(util::to_sv(admin_socket_.u8string()));
        log::info(logcat, "Starting listening for OxenMQ admin connections on {}", bind);
        // Every connection to the socket gets full admin access: who may connect is decided by
        // the socket file's permissions.
        listen(std::move(bind),
               /*curve=*/false,
               [](auto&&...) { return oxenmq::AuthLevel::admin; });
    }

    // The https server startup happens in main(), after we return
}

void OMQ::listen(std::string bind, bool curve, oxenmq::OxenMQ::AllowFunc allow) {
    auto prom = std::make_shared<std::promise<bool>>();
    auto fut = prom->get_future();
    auto on_bind = [prom](bool success) { prom->set_value(success); };
    if (curve)
        omq_.listen_curve(bind, std::move(allow), std::move(on_bind));
    else
        omq_.listen_plain(bind, std::move(allow), std::move(on_bind));
    if (!fut.get()) {
        auto msg = "OxenMQ server failed to bind to {}"_format(bind);
        log::critical(logcat, "{}", msg);
        throw std::runtime_error{msg};
    }
}

std::string OMQ::encode_onion_data(
        std::string_view payload, const rpc::OnionRequestMetadata& data) {
    return oxenc::bt_serialize<oxenc::bt_dict>({
            {"data", payload},
            {"enc_type", to_string(data.enc_type)},
            {"ephemeral_key", data.ephem_key.view()},
            {"hop_no", data.hop_no},
    });
}

std::pair<std::string_view, rpc::OnionRequestMetadata> OMQ::decode_onion_data(
        std::string_view data) {
    // NB: stream parsing here is alphabetical (that's also why these keys *aren't* constexprs:
    // that would potentially be error-prone if someone changed them without noticing the sort
    // order requirements).
    std::pair<std::string_view, rpc::OnionRequestMetadata> result;
    auto& [payload, meta] = result;
    oxenc::bt_dict_consumer d{data};
    if (!d.skip_until("data"))
        throw std::runtime_error{"required data payload not found"};
    payload = d.consume_string_view();

    if (d.skip_until("enc_type"))
        meta.enc_type = crypto::parse_enc_type(d.consume_string_view());
    else
        meta.enc_type = crypto::EncryptType::aes_gcm;

    if (!d.skip_until("ephemeral_key"))
        throw std::runtime_error{"ephemeral key not found"};
    meta.ephem_key = crypto::x25519_pubkey::from_bytes(d.consume_string_view());

    if (d.skip_until("hop_no"))
        meta.hop_no = d.consume_integer<int>();
    if (meta.hop_no < 1)
        meta.hop_no = 1;

    return result;
}

void OMQ::sn_request(
        const snode::contact& ct,
        std::string_view cmd,
        std::vector<std::string> parts,
        sn_reply_callback cb,
        std::chrono::milliseconds timeout,
        sn_fallback) {
    omq_.request(
            ct.pubkey_x25519.view(),
            "sn.{}"_format(cmd),
            std::move(cb),
            oxenmq::send_option::data_parts(parts),
            oxenmq::send_option::request_timeout{timeout});
}

void OMQ::reachability_test(std::shared_ptr<snode::sn_test> test) {
    auto ct = service_node_->contacts().find(test->pubkey);
    if (!ct || !*ct) {
        test->add_result(false);
        return;
    }
    omq_.request(
            ct->pubkey_x25519.view(),
            "sn.ping",
            [test = std::move(test)](bool success, const auto&) {
                log::debug(
                        logcat,
                        "{} response for OxenMQ ping test of {}",
                        success ? "Successful" : "FAILED",
                        test->pubkey);

                test->add_result(success);
            },
            // Only use an existing (or new) outgoing connection:
            oxenmq::send_option::outgoing{},
            oxenmq::send_option::request_timeout{snode::SN_PING_TIMEOUT});
}

}  // namespace oxenss::server
