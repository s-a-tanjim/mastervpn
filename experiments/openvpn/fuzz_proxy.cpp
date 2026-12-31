// The replies of an HTTP proxy, which anyone on the path to it can write, as
// Core's transport reads them (httpcli.hpp, httpdigest.hpp) over a loopback
// socket. Input: the way of signing in, a digit, then the reply to each
// connection in turn, separated by the byte 0x1e.
#include "adapter.cpp"
#include "proxy_client_fixture.hpp"
#include <cstdint>
#include <cstdlib>

namespace {
using tcp = openvpn_io::ip::tcp;

// Holds the byte that separates the replies, so no reply can hold it: in a
// request it is always a disclosure, never an echo of a challenge.
constexpr char password[] = "proxy\x1e" "secret";

// Keep invariants active in optimized fuzz builds too.
void require(bool condition) { if (!condition) std::abort(); }

// Closing resets the connection, so that many runs do not use up the ports.
void reset_on_close(int socket) {
    const linger now{1, 0};
    require(!::setsockopt(socket, SOL_SOCKET, SO_LINGER, &now, sizeof(now)));
}

struct ResetOnClose : openvpn::SocketProtect {
    bool socket_protect(openvpn_io::detail::socket_type socket, openvpn::IP::Addr) override {
        reset_on_close(socket);
        return true;
    }
};

// Answers on the client's own thread and ends each reply, so none is waited for.
class Proxy {
    tcp::acceptor acceptor;
    std::vector<std::string> replies;
    struct Connection {
        tcp::socket socket;
        std::string request;
        std::array<char, 4096> data{};
        explicit Connection(tcp::socket socket) : socket(std::move(socket)) {}
    };
    void read(std::shared_ptr<Connection> connection, size_t index) {
        auto &data = connection->data;
        connection->socket.async_read_some(openvpn_io::buffer(data), [this, connection, index](const openvpn_io::error_code &error, size_t size) {
            if (error) return;
            connection->request.append(connection->data.data(), size);
            if (connection->request.find("\r\n\r\n") == std::string::npos) return read(connection, index);
            requests.push_back(connection->request);
            const auto &reply = replies[std::min(index, replies.size() - 1)];
            openvpn_io::async_write(connection->socket, openvpn_io::buffer(reply), [connection](const openvpn_io::error_code &, size_t) {
                openvpn_io::error_code ignored;
                connection->socket.shutdown(tcp::socket::shutdown_send, ignored);
            });
        });
    }
    void accept(size_t index) {
        acceptor.async_accept([this, index](const openvpn_io::error_code &error, tcp::socket socket) {
            if (error) return;
            read(std::make_shared<Connection>(std::move(socket)), index);
            accept(index + 1);
        });
    }
public:
    std::vector<std::string> requests;
    Proxy(openvpn_io::io_context &context, std::vector<std::string> answers)
        : acceptor(context, tcp::endpoint(openvpn_io::ip::address_v4::loopback(), 0)), replies(std::move(answers)) { accept(0); }
    std::string port() { return std::to_string(acceptor.local_endpoint().port()); }
};

void check_request(const std::string &request, uint32_t sign_in, bool first) {
    // One header, whatever a challenge held: a line for the server's name and
    // at most one for the sign-in.
    require(request.find("\r\n\r\n") == request.size() - 4);
    size_t lines = 0;
    for (size_t at = 0; (at = request.find_first_of("\r\n", at)) != std::string::npos; at += 2) {
        require(request.compare(at, 2, "\r\n") == 0);
        ++lines;
    }
    const bool signs_in = request.find("\r\nProxy-Authorization: ") != std::string::npos;
    require(lines == (signs_in ? 4 : 3));
    require(!signs_in || (sign_in != PYXIS_PROXY_NONE && !first));
    require(request.find(password) == std::string::npos);
    // Basic only with consent.
    require(sign_in == PYXIS_PROXY_BASIC || request.find("\r\nProxy-Authorization: Basic ") == std::string::npos);
}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    initialize();
    if (!size) return 0;
    const uint32_t sign_in = data[0] % 3;
    static_assert(PYXIS_PROXY_NONE == 0 && PYXIS_PROXY_DIGEST == 1 && PYXIS_PROXY_BASIC == 2);
    std::vector<std::string> replies(1);
    for (size_t i = 1; i < size; ++i) {
        if (data[i] == 0x1e) replies.emplace_back();
        else replies.back().push_back(static_cast<char>(data[i]));
    }
    openvpn_io::io_context context(1);
    Parent parent(context);
    Proxy proxy(context, std::move(replies));
    ResetOnClose reset;
    auto client = proxy_client(context, parent, proxy.port(), sign_in, &reset, password);
    client->transport_start();
    context.run_for(std::chrono::seconds(5));
    client->stop();
    require(parent.connected || !parent.failure.empty());
    // One answer to a challenge, then no more.
    require(!proxy.requests.empty() && proxy.requests.size() <= 2);
    for (size_t i = 0; i < proxy.requests.size(); ++i) check_request(proxy.requests[i], sign_in, i == 0);
    if (!parent.connected) {
        const auto cause = pyxis::failure_event(openvpn::Error::name(parent.code), parent.failure, {}, false);
        require(cause == PYXIS_FAILURE_PROXY_AUTHENTICATION || cause == PYXIS_FAILURE_PROXY_REFUSED
            || cause == PYXIS_FAILURE_PROXY_UNREACHABLE || cause == PYXIS_FAILURE_PEER_UNREACHABLE);
    }
    return 0;
}
