use std::env;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::mem;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::os::fd::AsRawFd;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::ptr;

#[cfg(target_os = "linux")]
use nix::errno::Errno;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use nix::sys::socket::{self, AddressFamily, SockFlag, SockType};

#[cfg(target_os = "linux")]
pub fn setup_network(iface: &str) {
    let Ok(sock) = socket::socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::empty(),
        None,
    ) else {
        return;
    };
    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    let lo = c"lo";
    unsafe {
        ptr::copy_nonoverlapping(
            lo.as_ptr(),
            ifr.ifr_name.as_mut_ptr(),
            lo.to_bytes_with_nul().len(),
        );
        ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &ifr);
    }

    setup_dhcp(iface, sock.as_raw_fd());
}

#[cfg(target_os = "freebsd")]
pub fn setup_network() {
    // Bring up the loopback interface on FreeBSD.
    //
    // libc does not export SIOCSIFFLAGS for FreeBSD targets; the ioctl number
    // is _IOW('i', 16, struct ifreq) = 0x80206910 on both aarch64 and x86_64
    // (sizeof(struct ifreq) == 32 on both).
    const SIOCSIFFLAGS: libc::c_ulong = 0x80206910;

    let Ok(sock) = socket::socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::empty(),
        None,
    ) else {
        return;
    };
    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    let lo = c"lo";
    unsafe {
        ptr::copy_nonoverlapping(
            lo.as_ptr(),
            ifr.ifr_name.as_mut_ptr(),
            lo.to_bytes_with_nul().len(),
        );
        // On FreeBSD, ifru_flags is [c_short; 2]; index 0 holds the flags value.
        ifr.ifr_ifru.ifru_flags[0] |= libc::IFF_UP as libc::c_short;
        libc::ioctl(sock.as_raw_fd(), SIOCSIFFLAGS as _, &ifr);
    }
}

// On macOS host builds and other non-Linux, non-FreeBSD platforms the
// loopback interface is already configured by the OS.
#[cfg(all(not(target_os = "linux"), not(target_os = "freebsd")))]
pub fn setup_network() {}

#[cfg(target_os = "linux")]
fn setup_dhcp(iface: &str, sock: i32) {
    if std::env::var("KRUN_DHCP").as_deref() != Ok("1") {
        return;
    }

    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    let name_bytes = iface.as_bytes();
    unsafe {
        ptr::copy_nonoverlapping(
            name_bytes.as_ptr() as *const libc::c_char,
            ifr.ifr_name.as_mut_ptr(),
            name_bytes.len().min(libc::IFNAMSIZ - 1),
        );
    }
    let exists = unsafe { libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) } == 0;
    if exists {
        unsafe {
            ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr);
        }
        if let Err(e) = crate::dhcp::do_dhcp(iface) {
            eprintln!("Warning: DHCP configuration for {iface} failed: {e}");
        }
    }
}

/// Returns true if `tsi_hijack` appears in the kernel command line before any
/// `--` delimiter. Mirrors `tsi_enabled()` in init.c.
#[cfg(target_os = "linux")]
pub fn tsi_enabled() -> bool {
    let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline") else {
        return false;
    };
    cmdline
        .split_whitespace()
        .take_while(|tok| *tok != "--")
        .any(|tok| tok == "tsi_hijack")
}

/// Gives a TSI guest a configured IPv4 and IPv6 address, so that
/// applications probing for network availability see one. glibc's
/// `getaddrinfo` with `AI_ADDRCONFIG` returns a family only when the guest
/// has an address of it other than loopback or link-local, so without them
/// it returns nothing at all, even for IPv4. Nothing routes through them:
/// TSI takes every IPv4 and IPv6 socket to the VMM.
///
/// IPv4: 203.0.113.1/24 (IANA TEST-NET-3) on `dummy0`, or 203.0.113.1/32
/// on `lo` when the kernel has no dummy driver. IPv6: 2001:db8::1/128 (the
/// documentation prefix) on `lo`.
#[cfg(target_os = "linux")]
pub fn enable_tsi_addresses() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    if !enable_dummy_interface()
        && let Err(e) = add_lo_address(
            libc::AF_INET as u8,
            &Ipv4Addr::new(203, 0, 113, 1).octets(),
            32,
        )
    {
        eprintln!("Warning: TSI IPv4 address on lo failed: {e}");
    }
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    if let Err(e) = add_lo_address(libc::AF_INET6 as u8, &v6.octets(), 128) {
        eprintln!("Warning: TSI IPv6 address on lo failed: {e}");
    }
}

/// Adds `addr`/`prefix` to `lo` with host scope and no duplicate address
/// detection, through rtnetlink (RTM_NEWADDR); replaces it if present.
#[cfg(target_os = "linux")]
fn add_lo_address(family: u8, addr: &[u8], prefix: u8) -> std::io::Result<()> {
    use std::io::Error;

    const NLMSG_HDRLEN: usize = 16;
    const IFADDRMSG_LEN: usize = 8;
    const RTA_HDRLEN: usize = 4;
    const IFA_ADDRESS: u16 = 1;
    const IFA_LOCAL: u16 = 2;
    const IFA_F_NODAD: u8 = 0x02;
    const RT_SCOPE_HOST: u8 = 254;
    const NLMSG_ERROR: u16 = 2;

    let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    if index == 0 {
        return Err(Error::last_os_error());
    }
    let rta_len = RTA_HDRLEN + addr.len(); // 8 or 20: 4-aligned already
    let len = NLMSG_HDRLEN + IFADDRMSG_LEN + 2 * rta_len;
    let mut msg = Vec::with_capacity(len);
    // nlmsghdr
    msg.extend_from_slice(&(len as u32).to_ne_bytes());
    msg.extend_from_slice(&libc::RTM_NEWADDR.to_ne_bytes());
    let flags =
        (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16;
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&1u32.to_ne_bytes()); // seq
    msg.extend_from_slice(&0u32.to_ne_bytes()); // pid: the kernel
    // ifaddrmsg
    msg.extend_from_slice(&[family, prefix, IFA_F_NODAD, RT_SCOPE_HOST]);
    msg.extend_from_slice(&index.to_ne_bytes());
    // IFA_LOCAL and IFA_ADDRESS: the same address (no peer)
    for ty in [IFA_LOCAL, IFA_ADDRESS] {
        msg.extend_from_slice(&(rta_len as u16).to_ne_bytes());
        msg.extend_from_slice(&ty.to_ne_bytes());
        msg.extend_from_slice(addr);
    }

    let sock = socket::socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        socket::SockProtocol::NetlinkRoute,
    )
    .map_err(Error::from)?;
    let kernel = socket::NetlinkAddr::new(0, 0);
    socket::sendto(sock.as_raw_fd(), &msg, &kernel, socket::MsgFlags::empty())
        .map_err(Error::from)?;

    // The ack: an NLMSG_ERROR whose error is 0 on success, -errno otherwise.
    let mut buf = [0u8; 512];
    let n =
        socket::recv(sock.as_raw_fd(), &mut buf, socket::MsgFlags::empty()).map_err(Error::from)?;
    if n < NLMSG_HDRLEN + 4 || u16::from_ne_bytes([buf[4], buf[5]]) != NLMSG_ERROR {
        return Err(Error::other("unexpected netlink reply"));
    }
    let errno = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
    if errno != 0 {
        return Err(Error::from_raw_os_error(-errno));
    }
    Ok(())
}

/// Brings up `dummy0` and assigns it 203.0.113.1/24 (IANA TEST-NET-3).
/// Returns false, silently, when the dummy driver is absent, and false
/// after a warning on any other failure.
/// Mirrors `enable_dummy_interface()` in init.c.
#[cfg(target_os = "linux")]
fn enable_dummy_interface() -> bool {
    use std::net::Ipv4Addr;

    let Ok(sock) = socket::socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::empty(),
        None,
    ) else {
        eprintln!("Warning: dummy interface socket failed");
        return false;
    };

    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    let name = c"dummy0";
    unsafe {
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            ifr.ifr_name.as_mut_ptr(),
            name.to_bytes_with_nul().len(),
        );
        ifr.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;
    }

    let ret = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &ifr) };
    if ret < 0 {
        if Errno::last() != Errno::ENODEV {
            eprintln!("Warning: dummy interface up failed");
        }
        return false;
    }

    // Set IP address to 203.0.113.1 (IANA TEST-NET-3).
    let mut sin: libc::sockaddr_in = unsafe { mem::zeroed() };
    sin.sin_family = libc::AF_INET as libc::sa_family_t;
    sin.sin_addr.s_addr = u32::from_ne_bytes(Ipv4Addr::new(203, 0, 113, 1).octets());
    unsafe {
        ifr.ifr_ifru.ifru_addr = *(&sin as *const libc::sockaddr_in as *const libc::sockaddr);
        if libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFADDR as _, &ifr) < 0 {
            eprintln!("Warning: dummy interface address failed");
            return false;
        }
    }

    // Set netmask to 255.255.255.0.
    let mut sin: libc::sockaddr_in = unsafe { mem::zeroed() };
    sin.sin_family = libc::AF_INET as libc::sa_family_t;
    sin.sin_addr.s_addr = u32::from_ne_bytes(Ipv4Addr::new(255, 255, 255, 0).octets());
    unsafe {
        ifr.ifr_ifru.ifru_netmask = *(&sin as *const libc::sockaddr_in as *const libc::sockaddr);
        if libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFNETMASK as _, &ifr) < 0 {
            eprintln!("Warning: dummy interface mask failed");
        }
    }
    true
}

pub fn apply_hostname() {
    let hostname = env::var("HOSTNAME").unwrap_or_else(|_| "localhost".into());
    let _ = nix::unistd::sethostname(&hostname);
}

pub fn apply_env() {
    if let Ok(home) = env::var("KRUN_HOME") {
        unsafe { env::set_var("HOME", home) };
    }
    if let Ok(term) = env::var("KRUN_TERM") {
        unsafe { env::set_var("TERM", term) };
    }
}

pub fn apply_rlimits() {
    let Ok(rlimits) = env::var("KRUN_RLIMITS") else {
        return;
    };
    // krun_set_rlimits() wraps the value in outer double-quotes; strip them.
    let s = rlimits.trim_matches('"');
    for item in s.split(',') {
        if let Some((id, cur, max)) = parse_rlimit_entry(item) {
            let rlim = libc::rlimit {
                rlim_cur: cur,
                rlim_max: max,
            };
            unsafe { libc::setrlimit(id as _, &rlim) };
        }
    }
}

// Accept both "ID=CUR:MAX" (Rust format) and "ID:CUR:MAX" (C format) by
// splitting on the first two occurrences of either '=' or ':'.
fn parse_rlimit_entry(item: &str) -> Option<(u32, libc::rlim_t, libc::rlim_t)> {
    let item = item.trim_matches('"');
    let parts: Vec<&str> = item.splitn(3, ['=', ':']).collect();
    let [id, cur, max] = parts.as_slice() else {
        return None;
    };
    let id = id.parse::<u32>().ok()?;
    let cur = cur.parse::<libc::rlim_t>().ok()?;
    let max = max.parse::<libc::rlim_t>().ok()?;
    Some((id, cur, max))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlimit_equals_format() {
        assert_eq!(parse_rlimit_entry("7=1024:4096"), Some((7, 1024, 4096)));
    }

    #[test]
    fn rlimit_colon_format() {
        assert_eq!(parse_rlimit_entry("7:1024:4096"), Some((7, 1024, 4096)));
    }

    #[test]
    fn rlimit_outer_quotes_stripped() {
        assert_eq!(parse_rlimit_entry("\"7=1024:4096\""), Some((7, 1024, 4096)));
    }

    #[test]
    fn rlimit_trailing_quote_stripped() {
        // Last item in a quoted list has a trailing '"'.
        assert_eq!(parse_rlimit_entry("11=512:1024\""), Some((11, 512, 1024)));
    }

    #[test]
    fn rlimit_too_few_parts_is_none() {
        assert_eq!(parse_rlimit_entry("7:1024"), None);
    }

    #[test]
    fn rlimit_non_numeric_is_none() {
        assert_eq!(parse_rlimit_entry("invalid"), None);
    }
}
