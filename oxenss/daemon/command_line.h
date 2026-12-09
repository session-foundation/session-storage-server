#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include <oxen/quic/opt.hpp>

namespace oxenss::cli {

struct command_line_options {
    std::string ip_ignored = "0.0.0.0";
    uint16_t https_port = 22021;
    // Which HTTPS server implementation to use; see server::HttpsBackend.  (If this one is not
    // compiled in, the command line parser substitutes one that is.)
    std::string https_backend = "microhttpd";
    uint16_t omq_quic_port = 22020;
    bool quic_gro = true;
    bool quic_gso = true;
    // Unset uses server::QUIC::transport_options' defaults.
    std::optional<oxen::quic::opt::congestion_control> quic_congestion_control;
    std::optional<size_t> quic_recv_buffer;
    std::optional<size_t> quic_send_buffer;
    std::string oxend_omq_rpc;  // Defaults to ipc://$HOME/.oxen/[testnet/]oxend.sock
    bool skip_bootstrap = false;
    bool force_start = false;
    bool testnet = false;
    std::string log_level;  // Adjustments to logging::DEFAULT_LOG_LEVELS
    std::filesystem::path data_dir;
    int db_slow_query_ms = 0;       // 0 disables slow query logging
    std::string oxend_key;          // test only (but needed for backwards compatibility)
    std::string oxend_x25519_key;   // test only
    std::string oxend_ed25519_key;  // test only
    // x25519 key that will be given access to get_stats omq endpoint
    std::vector<std::string> stats_access_keys;
    // This is the path of the unix socket for local oxenmq admin connections, or empty for no
    // socket.
    std::filesystem::path admin_socket;
    // Ed25519 keys whose monitor sessions are privileged, in addition to the built-in ones.
    std::vector<std::string> monitor_session_privileged_keys;
};

using parse_result = std::variant<command_line_options, int>;

parse_result parse_cli_args(std::vector<const char*> args);
parse_result parse_cli_args(int argc, char* argv[]);

}  // namespace oxenss::cli
