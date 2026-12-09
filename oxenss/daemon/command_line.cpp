#include "command_line.h"
#include <oxenss/logging/oxen_logger.h>
#include <oxenss/server/https.h>
#include <oxenss/server/quic.h>
#include <oxenss/version.h>
#include <oxenss/common/format.h>
#include <oxenss/utils/string_utils.hpp>

#include <fmt/ranges.h>

#include <CLI/CLI.hpp>
#include <CLI/Error.hpp>
#include <algorithm>
#include <filesystem>
#include <limits>
#include <map>
#include <optional>

extern "C" {
#include <pwd.h>
#include <unistd.h>

#ifdef __linux__
#include <stdio.h>
#include <sys/ioctl.h>
#endif
}

namespace oxenss::cli {

using namespace std::literals;

static std::optional<std::filesystem::path> get_home_dir() {
    char* home = getenv("HOME");
    if (!home || !strlen(home))
        if (const auto* pwd = getpwuid(getuid()))
            home = pwd->pw_dir;

    if (home && strlen(home))
        return std::filesystem::path{(const char8_t*)home};

    return std::nullopt;
}

class WrapFormatter : public CLI::Formatter {
  private:
    size_t term_width_ = 0;

  public:
    WrapFormatter() {
#ifdef __linux__
        struct winsize w;
        if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &w) != -1)
            term_width_ = w.ws_col;
#endif
    }

    // Crude word-wrapping function for long option descriptions; this only applies if we could
    // detect the terminal width (which currently we only implement on linux)
    std::string make_option_desc(const CLI::Option* opt) const override {
        if (term_width_ <= column_width_ + 1)
            return CLI::Formatter::make_option_desc(opt);

        size_t desc_width = term_width_ - column_width_ - 1;

        constexpr auto npos = std::string_view::npos;

        std::string out;
        auto desc = opt->get_description();
        std::string_view d{desc};
        while (!d.empty()) {
            auto chop = npos;
            // If we have a newline in the next chunk of the description then wrap and indent
            // there
            if (auto pos = d.find_first_of('\n');
                pos != npos && pos <= desc_width && pos + 1 < d.size())
                chop = pos;
            // If no newlines and the text is short enough then just send it as-is:
            else if (d.size() <= desc_width)
                chop = npos;
            // Break on space:
            else if (pos = d.find_last_of(' ', desc_width); pos != npos && pos > 0)
                chop = pos;
            // We couldn't find a space anywhere before the end of the term so we'll let it
            // overflow and then break at the next viable place:
            else if (pos = d.find_first_of(" \n"sv); pos != npos)
                chop = pos;

            if (chop == npos) {
                out += d;
                break;
            }
            out += d.substr(0, chop);
            out += "\n";
            d.remove_prefix(chop >= d.size() ? chop : chop + 1);
        }
        return out;
    }
};

namespace fs = std::filesystem;

parse_result parse_cli_args(std::vector<const char*> args) {
    return parse_cli_args(args.size(), const_cast<char**>(args.data()));
}
parse_result parse_cli_args(int argc, char* argv[]) {
    command_line_options options{};

    // This is a bit crude: we have various defaults that change based on whether --testnet is
    // passed or not, so we first do a pass through args to see if it is to set those defaults.
    bool testnet = false;
    for (int i = 1; i < argc; i++) {
        if (argv[i] == "--testnet"sv) {
            testnet = true;
            break;
        }
    }

    CLI::App cli{"Oxen Storage Server"};
    cli.formatter(std::make_shared<WrapFormatter>());

    std::filesystem::path data_dir, testnet_dir;
    auto base_dir = get_home_dir().value_or(fs::current_path());
    if (!(base_dir == fs::path("/var/lib/oxen") || base_dir == fs::path("/var/lib/loki")))
        base_dir /= ".oxen";
    if (testnet) {
        base_dir /= "testnet";
        options.https_port = 38155;
        options.omq_quic_port = 38154;
    }

    options.data_dir = base_dir / "storage";
    options.oxend_omq_rpc = "ipc://{}"_format(util::to_sv((base_dir / "oxend.sock").u8string()));
    data_dir = base_dir / "storage";

    cli.add_option("--data-dir", options.data_dir, "Path in which to store persistent data")
            ->type_name("DIR")
            ->capture_default_str();
    cli.set_config(
               "--config-file",
               util::to_str((options.data_dir / "storage-server.conf").u8string()),
               "Path to config file specifying additional command-line options")
            ->capture_default_str();
    cli.add_option(
               "--log-level",
               options.log_level,
               "Log verbosity, applied in order on top of the default '{}': comma-separated "
               "CAT=LEVEL entries adjust individual categories (e.g. 'db=debug'), and a bare "
               "level (trace, debug, info, warning, error, critical, off) resets everything, "
               "defaults included (e.g. 'warning,snode=debug').  Storage server categories: "
               "daemon, server, ssquic, snode, swarm, db, rpc, http, crypto, logging; the quic "
               "and oxenmq libraries log under those names."_format(logging::DEFAULT_LOG_LEVELS))
            ->type_name("LEVELS")
            // A config file value is split on commas into several values; put them back together.
            ->join(',');
    cli.add_option(
               "--db-slow-query-ms",
               options.db_slow_query_ms,
               "Log every database statement that takes at least this many milliseconds, and "
               "every write that spends at least that long waiting for and then holding the "
               "database write lock; 0 disables.")
            ->type_name("MS")
            ->check(CLI::Range(0, std::numeric_limits<int>::max()))
            ->capture_default_str();
    cli.add_option(
               "--oxend-rpc",
               options.oxend_omq_rpc,
               "OMQ RPC address on which oxend is available; typically ipc:///path/to/oxend.sock")
            ->type_name("OMQ_URL")
            ->capture_default_str();
    cli.add_option(
               "--omq-port,--lmq-port",
               options.omq_quic_port,
               "Public port to listen on for OxenMQ (TCP) and QUIC (UDP) connections")
            ->capture_default_str()
            ->type_name("PORT");
    cli.add_flag(
               "--gro,!--no-gro",
               options.quic_gro,
               "Receive QUIC packets with UDP GRO, where the kernel merges consecutive packets "
               "from a sender so that fewer receive calls and less socket buffer are needed.  On "
               "by default; ignored where the OS doesn't support it.")
            ->capture_default_str();
    cli.add_flag(
               "--gso,!--no-gso",
               options.quic_gso,
               "Send QUIC packets with UDP GSO, handing the kernel a run of packets in one call.  "
               "On by default; ignored where the OS doesn't support it, and turned off "
               "automatically if the network device rejects it.")
            ->capture_default_str();
    const server::QUIC::transport_options quic_defaults{};
    using oxen::quic::opt::congestion_control;
    const std::map<std::string, congestion_control> algorithms{
            {"bbr", congestion_control::bbr},
            {"cubic", congestion_control::cubic},
            {"reno", congestion_control::reno}};
    std::string default_algorithm;
    for (const auto& [name, algo] : algorithms)
        if (algo == quic_defaults.congestion_control)
            default_algorithm = name;
    cli.add_option(
               "--congestion-control",
               options.quic_congestion_control,
               "Congestion control algorithm for what we send over QUIC: bbr, cubic, or reno.  "
               "Cubic and reno slow down on any loss, easing off peers that are dropping packets "
               "because they can't keep up; BBR keeps its sending rate until loss exceeds 2%.")
            ->transform(CLI::CheckedTransformer(algorithms, CLI::ignore_case).description(""))
            ->type_name("ALGORITHM")
            ->default_str(default_algorithm);
    auto size_str = [](size_t bytes) {
        if (bytes % (1024 * 1024) == 0)
            return "{}MiB"_format(bytes / (1024 * 1024));
        if (bytes % 1024 == 0)
            return "{}KiB"_format(bytes / 1024);
        return "{}"_format(bytes);
    };
    cli.add_option(
               "--udp-recv-buffer",
               options.quic_recv_buffer,
               "UDP receive buffer size to request for the QUIC sockets, such as 4MiB or 512KiB; "
               "0 leaves the OS default.  Linux only allows up to the net.core.rmem_max sysctl, "
               "which the libquic-common package raises; a warning is logged if the OS gives "
               "less than requested.")
            ->transform(CLI::AsSizeValue(false).description(""))
            ->type_name("SIZE")
            ->default_str(size_str(quic_defaults.socket_buffers.recv.value_or(0)));
    cli.add_option(
               "--udp-send-buffer",
               options.quic_send_buffer,
               "UDP send buffer size to request for the QUIC sockets, such as 1MiB or 512KiB; 0 "
               "leaves the OS default.  Linux only allows up to the net.core.wmem_max sysctl, "
               "which the libquic-common package raises; a warning is logged if the OS gives "
               "less than requested.")
            ->transform(CLI::AsSizeValue(false).description(""))
            ->type_name("SIZE")
            ->default_str(size_str(quic_defaults.socket_buffers.send.value_or(0)));
    cli.add_option(
               "--https-port",
               options.https_port,
               "Public port to listen on for HTTPS (TCP) connections")
            ->capture_default_str()
            ->type_name("PORT");
    std::vector<std::string> https_backends;
    for (auto b : server::available_https_backends())
        https_backends.emplace_back(server::to_string(b));
    // The compiled-in default is the preferred backend, but a build can leave it out; fall back to
    // whatever is available rather than shipping a binary that refuses to start without a flag.
    if (std::ranges::find(https_backends, options.https_backend) == https_backends.end())
        options.https_backend = https_backends.front();
    cli.add_option(
               "--https-backend",
               options.https_backend,
               "HTTPS server implementation to use.  Available in this build: " +
                       fmt::format("{}", fmt::join(https_backends, ", ")))
            ->capture_default_str()
            ->type_name("BACKEND")
            ->check(CLI::IsMember(https_backends));
    cli.add_option(
            "ignored",
            [](auto&&) { return true; },
            "Deprecated positional argument; ignored");  // Ignored positional arg, but recognized
                                                         // for backwards compat.
    cli.add_option(
               "--port,port",
               options.https_port,
               "Deprecated port argument; use --https-port option instead")
            ->capture_default_str()
            ->type_name("PORT");
    cli.add_option("--bind-ip,--ip", options.ip_ignored, "Deprecated and ignored.");
    cli.add_flag("--testnet", options.testnet, "Start storage server in testnet mode");
    cli.add_flag(
            "--force-start",
            options.force_start,
            "Ignore the initialisation ready check (primarily for debugging).");
    cli.add_flag(
            "--skip-bootstrap-nodes",
            options.skip_bootstrap,
            "Skip the contacting of bootstrap seed nodes on startup (primarily for private node "
            "networks)");
    cli.add_option(
               "--stats-access-key",
               options.stats_access_keys,
               "One or more public keys (x25519) that will be granted access to the "
               "`get_stats` omq endpoint")
            ->type_name("PUBKEY");
    cli.add_option(
               "--admin-socket",
               options.admin_socket,
               "Path of a unix socket on which to accept local OxenMQ connections with full admin "
               "access (for example, for the `service.get_stats` endpoint).  Anything that can "
               "connect to the socket gets that access, so who can is decided by the socket "
               "file's permissions.  A relative path is relative to the data directory.  No "
               "socket is opened if this is not given")
            ->type_name("PATH");
    // Hidden (in the "" group): the production push server's key is built in on mainnet, so this
    // is only for test networks and push server development, not for node operators.
    cli.add_option(
               "--monitor-session-privileged-keys",
               options.monitor_session_privileged_keys,
               "One or more public keys (Ed25519, hex) of push servers: a monitor session created "
               "over a QUIC connection authenticated with one of these is exempt from the limits "
               "on ordinary sessions.  These add to the production push server's key, which is "
               "built in on mainnet")
            ->type_name("PUBKEY")
            ->group("");
    cli.set_version_flag("--version,-v", std::string{oxenss::STORAGE_SERVER_VERSION_INFO});

    // Deprecated options, put in the "" group to hide them:
    // Old versions had a janky interface where some options were as above, but for some reason
    // IP and port were positional.  But then IP started getting ignored because we always want
    // to use 0.0.0.0 but then the port was stranded as a second positional argument.  The
    // lovely mess of not using forward-looking design.

    try {
        cli.parse(argc, argv);
    } catch (const CLI::ParseError& e) {
        return cli.exit(e);
    }

    // A relative admin socket path is taken relative to the data directory.  Left alone, it would
    // be relative to the working directory, which under systemd is whatever the unit sets and when
    // run by hand is wherever the daemon happened to be started.
    if (!options.admin_socket.empty() && options.admin_socket.is_relative())
        options.admin_socket = options.data_dir / options.admin_socket;

    return options;
}

}  // namespace oxenss::cli
