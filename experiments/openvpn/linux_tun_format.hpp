#pragma once
#if defined(__linux__)
#include <array>
#include <optional>
#include <string_view>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <poll.h>

namespace linux_tun {
// TUNGETIFF conflates IFF_NO_PI and IFF_NOFILTER. Require the explicit rtnetlink
// attributes, in the descriptor's network namespace, before adopting raw-IP I/O.
inline std::optional<std::string_view> attribute(std::string_view bytes, unsigned type) {
    std::optional<std::string_view> found;
    unsigned count = 0;
    while (!bytes.empty()) {
        if (bytes.size() < sizeof(rtattr) || ++count > 128) return {};
        rtattr header;
        std::memcpy(&header, bytes.data(), sizeof(header));
        if (header.rta_len < sizeof(header) || RTA_ALIGN(header.rta_len) > bytes.size()) return {};
        if ((header.rta_type & NLA_TYPE_MASK) == type) {
            if (found) return {};
            found = bytes.substr(sizeof(header), header.rta_len - sizeof(header));
        }
        bytes.remove_prefix(RTA_ALIGN(header.rta_len));
    }
    return found;
}
inline bool byte_is(std::string_view attributes, unsigned type, unsigned value) {
    const auto field = attribute(attributes, type);
    return field && field->size() == 1 && static_cast<unsigned char>((*field)[0]) == value;
}
inline bool raw_tun_reply(std::string_view bytes, std::string_view name) {
    if (bytes.size() < NLMSG_LENGTH(sizeof(ifinfomsg))) return false;
    nlmsghdr header;
    ifinfomsg link;
    std::memcpy(&header, bytes.data(), sizeof(header));
    std::memcpy(&link, bytes.data() + NLMSG_HDRLEN, sizeof(link));
    if (header.nlmsg_len != bytes.size() || header.nlmsg_type != RTM_NEWLINK || header.nlmsg_seq != 1
        || (header.nlmsg_flags & (NLM_F_MULTI | NLM_F_DUMP_INTR)) || link.ifi_index <= 0) return false;
    const auto attributes = bytes.substr(NLMSG_LENGTH(sizeof(link)));
    const auto actual_name = attribute(attributes, IFLA_IFNAME);
    if (!actual_name || actual_name->size() != name.size() + 1 || actual_name->back() != '\0'
        || actual_name->substr(0, name.size()) != name) return false;
    const auto info = attribute(attributes, IFLA_LINKINFO);
    if (!info) return false;
    const auto kind = attribute(*info, IFLA_INFO_KIND);
    const auto data = attribute(*info, IFLA_INFO_DATA);
    return kind && *kind == std::string_view("tun\0", 4) && data
        && byte_is(*data, IFLA_TUN_TYPE, IFF_TUN)
        && byte_is(*data, IFLA_TUN_PI, 0)
        && byte_is(*data, IFLA_TUN_VNET_HDR, 0)
        && byte_is(*data, IFLA_TUN_PERSIST, 0)
        && byte_is(*data, IFLA_TUN_MULTI_QUEUE, 0);
}
inline bool current_namespace(int fd) {
    openvpn::ScopedFD device_ns(::ioctl(fd, TUNGETDEVNETNS));
    openvpn::ScopedFD current_ns(::open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC));
    struct stat device{}, current{};
    return device_ns.defined() && current_ns.defined()
        && ::fstat(device_ns(), &device) == 0 && ::fstat(current_ns(), &current) == 0
        && device.st_dev == current.st_dev && device.st_ino == current.st_ino;
}
inline bool raw_ip_device(int fd, const ifreq &device) {
    const size_t length = ::strnlen(device.ifr_name, IFNAMSIZ);
    if (!length || length == IFNAMSIZ || !current_namespace(fd)) return false;
    openvpn::ScopedFD socket(::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE));
    if (!socket.defined()) return false;
    struct Request { nlmsghdr header; ifinfomsg link; rtattr attribute; char name[IFNAMSIZ]; } request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(ifinfomsg)) + RTA_SPACE(length + 1);
    request.header.nlmsg_type = RTM_GETLINK;
    request.header.nlmsg_flags = NLM_F_REQUEST;
    request.header.nlmsg_seq = 1;
    request.link.ifi_family = AF_UNSPEC;
    request.attribute.rta_type = IFLA_IFNAME;
    request.attribute.rta_len = RTA_LENGTH(length + 1);
    std::memcpy(request.name, device.ifr_name, length);
    sockaddr_nl kernel{}; kernel.nl_family = AF_NETLINK;
    if (::sendto(socket(), &request, request.header.nlmsg_len, 0,
        reinterpret_cast<sockaddr *>(&kernel), sizeof(kernel)) != request.header.nlmsg_len) return false;
    pollfd ready{socket(), POLLIN, 0};
    if (::poll(&ready, 1, 1000) != 1 || ready.revents != POLLIN) return false;
    std::array<char, 16384> response{};
    sockaddr_nl sender{};
    iovec buffer{response.data(), response.size()};
    msghdr message{};
    message.msg_name = &sender; message.msg_namelen = sizeof(sender);
    message.msg_iov = &buffer; message.msg_iovlen = 1;
    const auto size = ::recvmsg(socket(), &message, MSG_DONTWAIT);
    return size > 0 && !(message.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
        && message.msg_namelen == sizeof(sender) && sender.nl_family == AF_NETLINK
        && sender.nl_pid == 0 && sender.nl_groups == 0
        && raw_tun_reply(std::string_view(response.data(), static_cast<size_t>(size)),
            std::string_view(device.ifr_name, length));
}
} // namespace linux_tun
#endif
