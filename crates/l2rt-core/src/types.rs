/// Maximum packet buffer size (supports jumbo/encapsulated frames and reassembly up to 2048B).
pub const MAX_PACKET_SIZE: usize = 2048;

/// Ethernet header length (Dst MAC 6 + Src MAC 6 + EtherType 2).
pub const ETH_HEADER_LEN: usize = 14;

/// IPv6 fixed header length.
pub const IPV6_HEADER_LEN: usize = 40;

/// EtherType for IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;

/// EtherType for IPv6.
pub const ETHERTYPE_IPV6: u16 = 0x86DD;

/// EtherType for IEEE 802.1Q VLAN tag.
pub const ETHERTYPE_VLAN: u16 = 0x8100;

/// IPv6 Next Header value for TCP.
pub const IPPROTO_TCP: u8 = 6;

/// IPv6 Next Header value for IPv6 Fragment Header (RFC 8200).
pub const IPPROTO_IPV6_FRAG: u8 = 44;

/// IPv6 Next Header value for EtherIP (RFC 3378).
pub const IPPROTO_ETHERIP: u8 = 97;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const BROADCAST: Self = Self([0xFF; 6]);
    pub const ZERO: Self = Self([0x00; 6]);

    #[inline]
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub const fn is_broadcast(&self) -> bool {
        self.0[0] == 0xFF
            && self.0[1] == 0xFF
            && self.0[2] == 0xFF
            && self.0[3] == 0xFF
            && self.0[4] == 0xFF
            && self.0[5] == 0xFF
    }

    /// Returns true if the multicast bit (LSB of first octet) is set.
    #[inline]
    pub const fn is_multicast(&self) -> bool {
        (self.0[0] & 0x01) != 0
    }

    #[inline]
    pub const fn is_zero(&self) -> bool {
        self.0[0] == 0
            && self.0[1] == 0
            && self.0[2] == 0
            && self.0[3] == 0
            && self.0[4] == 0
            && self.0[5] == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Ipv6Addr(pub [u8; 16]);

impl Ipv6Addr {
    pub const UNSPECIFIED: Self = Self([0; 16]);

    #[inline]
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub const fn from_segments(s: [u16; 8]) -> Self {
        Self([
            (s[0] >> 8) as u8,
            s[0] as u8,
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
            (s[3] >> 8) as u8,
            s[3] as u8,
            (s[4] >> 8) as u8,
            s[4] as u8,
            (s[5] >> 8) as u8,
            s[5] as u8,
            (s[6] >> 8) as u8,
            s[6] as u8,
            (s[7] >> 8) as u8,
            s[7] as u8,
        ])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PortId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterError {
    PacketTooShort,
    PacketTooLarge,
    InvalidEtherType,
    InvalidIpVersion,
    InvalidProtocol,
    InvalidEtherIpVersion,
    InvalidHeaderLength,
    AddressMismatch,
    MtuTooSmall,
    FragmentTableFull,
    FragmentOverlap,
    ReassemblyIncomplete,
    BufferFull,
}

/// Fixed-capacity packet buffer usable in `#![no_std]` without heap allocation.
#[derive(Clone, Copy)]
pub struct PacketBuf {
    pub data: [u8; MAX_PACKET_SIZE],
    pub len: usize,
}

impl PacketBuf {
    #[inline]
    pub const fn new() -> Self {
        Self {
            data: [0u8; MAX_PACKET_SIZE],
            len: 0,
        }
    }

    #[inline]
    pub fn from_slice(src: &[u8]) -> Result<Self, RouterError> {
        if src.len() > MAX_PACKET_SIZE {
            return Err(RouterError::PacketTooLarge);
        }
        let mut buf = Self::new();
        buf.data[..src.len()].copy_from_slice(src);
        buf.len = src.len();
        Ok(buf)
    }

    /// Overwrite this buffer with `src`, copying only `src.len()` bytes without zeroing the tail.
    #[inline]
    pub fn set_from_slice(&mut self, src: &[u8]) -> Result<(), RouterError> {
        if src.len() > MAX_PACKET_SIZE {
            return Err(RouterError::PacketTooLarge);
        }
        self.data[..src.len()].copy_from_slice(src);
        self.len = src.len();
        Ok(())
    }

    /// Copy only the active bytes (`src.len`) from `src` into `self`.
    #[inline]
    pub fn copy_from_packet(&mut self, src: &PacketBuf) {
        let len = src.len.min(MAX_PACKET_SIZE);
        self.data[..len].copy_from_slice(&src.data[..len]);
        self.len = len;
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data[..self.len]
    }

    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    #[inline]
    pub fn push_slice(&mut self, bytes: &[u8]) -> Result<(), RouterError> {
        if self.len + bytes.len() > MAX_PACKET_SIZE {
            return Err(RouterError::PacketTooLarge);
        }
        self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

impl Default for PacketBuf {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for PacketBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PacketBuf")
            .field("len", &self.len)
            .finish()
    }
}
