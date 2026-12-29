/*
 * mm-radio HAL (https://github.com/GloDroid/mm-radio)
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */

//! Sets up the network interface of a data call over rtnetlink. A vendor service may not run
//! /system/bin/ip once SELinux is enforcing.

use std::ffi::CString;
use std::io::{Error, ErrorKind, Result};
use std::net::IpAddr;

const AF_NETLINK: i32 = 16;
const SOCK_RAW: i32 = 3;
const SOCK_CLOEXEC: i32 = 0o2000000;
const NETLINK_ROUTE: i32 = 0;
const SOL_SOCKET: i32 = 1;
const SO_RCVTIMEO: i32 = 20;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;

const IFF_UP: u32 = 1;
const IFLA_MTU: u16 = 4;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RT_SCOPE_UNIVERSE: u8 = 0;
const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

const NLMSG_HDRLEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;

extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, value: *const u8, len: u32) -> i32;
    fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
    fn close(fd: i32) -> i32;
    fn if_nametoindex(name: *const std::ffi::c_char) -> u32;
}

struct Route {
    fd: i32,
    seq: u32,
}

impl Drop for Route {
    fn drop(&mut self) {
        // SAFETY: the descriptor belongs to this object and is closed once.
        unsafe { close(self.fd) };
    }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn put_attr(buf: &mut Vec<u8>, kind: u16, value: &[u8]) {
    buf.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(value);
    buf.resize(align4(buf.len()), 0);
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_ne_bytes([b[i], b[i + 1]])
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn index(ifname: &str) -> Result<u32> {
    let name = CString::new(ifname).map_err(|_| Error::from(ErrorKind::InvalidInput))?;
    // SAFETY: the name is a valid C string during the call.
    match unsafe { if_nametoindex(name.as_ptr()) } {
        0 => Err(Error::last_os_error()),
        i => Ok(i),
    }
}

impl Route {
    fn open() -> Result<Self> {
        // SAFETY: plain system calls, the timeout outlives its call.
        unsafe {
            let fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
            if fd < 0 {
                return Err(Error::last_os_error());
            }
            let timeout: [i64; 2] = [2, 0]; // struct timeval
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, timeout.as_ptr().cast(), 16);
            Ok(Route { fd, seq: 0 })
        }
    }

    /// Sends one request. Returns the messages of a dump, or nothing when the kernel says yes.
    fn request(&mut self, kind: u16, flags: u16, body: &[u8]) -> Result<Vec<(u16, Vec<u8>)>> {
        self.seq += 1;
        let mut msg = Vec::with_capacity(NLMSG_HDRLEN + body.len());
        msg.extend_from_slice(&((NLMSG_HDRLEN + body.len()) as u32).to_ne_bytes());
        msg.extend_from_slice(&kind.to_ne_bytes());
        msg.extend_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        msg.extend_from_slice(&self.seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(body);
        // SAFETY: the buffer is valid for its length.
        if unsafe { send(self.fd, msg.as_ptr(), msg.len(), 0) } != msg.len() as isize {
            return Err(Error::last_os_error());
        }

        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            // SAFETY: the buffer is valid for its length.
            let n = unsafe { recv(self.fd, buf.as_mut_ptr(), buf.len(), 0) };
            if n < 0 {
                let e = Error::last_os_error();
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            let mut data = &buf[..n as usize];
            while data.len() >= NLMSG_HDRLEN {
                let len = u32_at(data, 0) as usize;
                if len < NLMSG_HDRLEN || len > data.len() {
                    return Err(ErrorKind::InvalidData.into());
                }
                if u32_at(data, 8) == self.seq {
                    let payload = &data[NLMSG_HDRLEN..len];
                    match u16_at(data, 4) {
                        NLMSG_DONE => return Ok(out),
                        NLMSG_ERROR if payload.len() >= 4 => {
                            return match u32_at(payload, 0) as i32 {
                                0 => Ok(out),
                                e => Err(Error::from_raw_os_error(-e)),
                            }
                        }
                        kind => out.push((kind, payload.to_vec())),
                    }
                }
                data = &data[align4(len).min(data.len())..];
            }
        }
    }

    fn set_link(&mut self, index: u32, up: bool, mtu: Option<u32>) -> Result<()> {
        // struct ifinfomsg
        let mut body = vec![AF_UNSPEC, 0, 0, 0];
        body.extend_from_slice(&index.to_ne_bytes());
        body.extend_from_slice(&(if up { IFF_UP } else { 0 }).to_ne_bytes());
        body.extend_from_slice(&IFF_UP.to_ne_bytes());
        if let Some(mtu) = mtu {
            put_attr(&mut body, IFLA_MTU, &mtu.to_ne_bytes());
        }
        self.request(RTM_NEWLINK, NLM_F_ACK, &body).map(|_| ())
    }

    /// Removes all addresses with global scope, as "ip addr flush scope global" does.
    fn flush(&mut self, index: u32) -> Result<()> {
        let list = self.request(RTM_GETADDR, NLM_F_DUMP, &[0u8; IFADDRMSG_LEN])?;
        for (kind, msg) in list {
            // struct ifaddrmsg: family, prefix length, flags, scope, index
            if kind != RTM_NEWADDR
                || msg.len() < IFADDRMSG_LEN
                || msg[3] != RT_SCOPE_UNIVERSE
                || u32_at(&msg, 4) != index
            {
                continue;
            }
            let mut body = msg[..IFADDRMSG_LEN].to_vec();
            let mut attrs = &msg[IFADDRMSG_LEN..];
            while attrs.len() >= 4 {
                let len = u16_at(attrs, 0) as usize;
                if len < 4 || len > attrs.len() {
                    break;
                }
                let kind = u16_at(attrs, 2);
                if kind == IFA_ADDRESS || kind == IFA_LOCAL {
                    put_attr(&mut body, kind, &attrs[4..len]);
                }
                attrs = &attrs[align4(len).min(attrs.len())..];
            }
            self.request(RTM_DELADDR, NLM_F_ACK, &body)?;
        }
        Ok(())
    }

    fn set_address(&mut self, index: u32, cidr: &str) -> Result<()> {
        let bad = || Error::from(ErrorKind::InvalidInput);
        let (ip, prefix) = cidr.split_once('/').ok_or_else(bad)?;
        let ip: IpAddr = ip.parse().map_err(|_| bad())?;
        let prefix: u8 = prefix.parse().map_err(|_| bad())?;
        let (family, bytes, max) = match ip {
            IpAddr::V4(a) => (AF_INET, a.octets().to_vec(), 32),
            IpAddr::V6(a) => (AF_INET6, a.octets().to_vec(), 128),
        };
        if prefix > max {
            return Err(bad());
        }
        let mut body = vec![family, prefix, 0, RT_SCOPE_UNIVERSE];
        body.extend_from_slice(&index.to_ne_bytes());
        put_attr(&mut body, IFA_LOCAL, &bytes);
        put_attr(&mut body, IFA_ADDRESS, &bytes);
        self.request(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, &body).map(|_| ())
    }
}

/// Switches the interface on with exactly these addresses ("address/prefix").
pub(crate) fn configure<'a>(
    ifname: &str,
    mtu: u32,
    addresses: impl Iterator<Item = &'a str>,
) -> Result<()> {
    let index = index(ifname)?;
    let mut route = Route::open()?;
    route.set_link(index, true, Some(mtu))?;
    route.flush(index)?;
    for cidr in addresses {
        route.set_address(index, cidr)?;
    }
    Ok(())
}

/// Removes the addresses and switches the interface off.
pub(crate) fn teardown(ifname: &str) -> Result<()> {
    let index = index(ifname)?;
    let mut route = Route::open()?;
    let flushed = route.flush(index);
    route.set_link(index, false, None)?;
    flushed
}
