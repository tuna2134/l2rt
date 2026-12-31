#![cfg_attr(not(test), no_std)]

pub mod types;
pub mod checksum;
pub mod etherip;
pub mod vxlan;
pub mod tunnel;
pub mod bridge;
pub mod fragment;
pub mod mss;
pub mod pipeline;
pub mod routing;
pub mod netstack;
pub mod ssh;
pub mod shell;
pub mod junos;
pub mod persist;
pub mod ipsec;

pub use types::{Ipv6Addr, MacAddr, PacketBuf, PortId, RouterError, MAX_PACKET_SIZE};
