#pragma once

inline void add_attribute(std::string &bytes, unsigned type, const std::string &value) {
    const rtattr header{static_cast<unsigned short>(RTA_LENGTH(value.size())), static_cast<unsigned short>(type)};
    bytes.append(reinterpret_cast<const char *>(&header), sizeof(header));
    bytes += value;
    bytes.resize(RTA_ALIGN(bytes.size()), '\0');
}
inline std::string link_reply(unsigned pi = 0, unsigned type = IFF_TUN, unsigned persistent = 0,
    unsigned vnet = 0, unsigned multi = 0, bool duplicate = false) {
    std::string data, info, attributes;
    for (const auto &[key, value] : {std::pair<unsigned, unsigned>{IFLA_TUN_TYPE, type},
        {IFLA_TUN_PI, pi}, {IFLA_TUN_VNET_HDR, vnet}, {IFLA_TUN_PERSIST, persistent}, {IFLA_TUN_MULTI_QUEUE, multi}})
        add_attribute(data, key, std::string(1, static_cast<char>(value)));
    if (duplicate) add_attribute(data, IFLA_TUN_PI, std::string(1, 0));
    add_attribute(info, IFLA_INFO_KIND, std::string("tun\0", 4));
    add_attribute(info, IFLA_INFO_DATA, data);
    add_attribute(attributes, IFLA_IFNAME, std::string("mvtun0\0", 7));
    add_attribute(attributes, IFLA_LINKINFO, info);
    nlmsghdr header{};
    header.nlmsg_len = NLMSG_LENGTH(sizeof(ifinfomsg)) + attributes.size();
    header.nlmsg_type = RTM_NEWLINK;
    header.nlmsg_seq = 1;
    ifinfomsg link{}; link.ifi_index = 10;
    std::string result(reinterpret_cast<const char *>(&header), sizeof(header));
    result.append(reinterpret_cast<const char *>(&link), sizeof(link));
    return result + attributes;
}
inline void check_linux_tun_format() {
    static_assert(IFF_NOFILTER == IFF_NO_PI, "The ioctl flag alias motivates explicit TUN attributes");
    const auto good = link_reply();
    CHECK(linux_tun::raw_tun_reply(good, "mvtun0"));
    CHECK(!linux_tun::raw_tun_reply(good, "another0"));
    auto wrong_kind = good;
    const auto kind = wrong_kind.find(std::string("tun\0", 4));
    CHECK(kind != std::string::npos);
    wrong_kind[kind] = 'x';
    CHECK(!linux_tun::raw_tun_reply(wrong_kind, "mvtun0"));
    // Both devices can report IFF_TUN|IFF_NO_PI via TUNGETIFF; PI must be checked separately.
    CHECK(!linux_tun::raw_tun_reply(link_reply(1), "mvtun0"));
    for (const auto &bad : {link_reply(2), link_reply(0, IFF_TAP), link_reply(0, IFF_TUN, 1),
        link_reply(0, IFF_TUN, 0, 1), link_reply(0, IFF_TUN, 0, 0, 1), link_reply(0, IFF_TUN, 0, 0, 0, true)})
        CHECK(!linux_tun::raw_tun_reply(bad, "mvtun0"));
    for (size_t length = 0; length < good.size(); ++length)
        CHECK(!linux_tun::raw_tun_reply(std::string_view(good).substr(0, length), "mvtun0"));
    for (const auto offset : {size_t(0), size_t(4), size_t(8), size_t(NLMSG_LENGTH(sizeof(ifinfomsg)))}) {
        auto bad = good; bad[offset] = static_cast<char>(0xff);
        CHECK(!linux_tun::raw_tun_reply(bad, "mvtun0"));
    }
    CHECK(!linux_tun::raw_tun_reply(good + good, "mvtun0"));
    std::puts("Linux TUN format: explicit PI/type attributes, bounds, identity, duplicates, and malformed replies passed.");
}
