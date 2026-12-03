// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

use crate::ip::UnicastIpAddr;
use std::fmt::Display;
use std::net::IpAddr;
use std::str::FromStr;
use thiserror::Error;

/// The type of error returned when building an [`InterfaceAddress`]
/// if the ip address or mask are not legal.
#[derive(Clone, Debug, Error, PartialEq)]
pub enum InterfaceAddressError {
    #[error("Invalid interface mask length '{0}'")]
    InvalidMask(u8),

    #[error("Malformed interface address '{0}'")]
    MalformedAddress(String),

    #[error("Malformed interface address mask length '{0}'")]
    MalformedMask(String),

    #[error("Illegal interface address '{0}'")]
    IllegalAddress(IpAddr),

    #[error("Invalid interface address format: {0}")]
    InvalidFormat(String),
}

/// An Ipv4 or Ipv6 address and mask configured on an interface
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct InterfaceAddress {
    address: UnicastIpAddr,
    mask_len: u8,
}
impl InterfaceAddress {
    /// Create an Ipv4 or Ipv6 address and mask length to be configured on an interface.
    ///
    /// # Errors
    ///
    /// This function returns [`InterfaceAddressError`] if the provided address is not suitable
    /// for a network interface or the mask is not legal.
    pub fn new(address: IpAddr, mask_len: u8) -> Result<Self, InterfaceAddressError> {
        let address =
            UnicastIpAddr::try_from(address).map_err(InterfaceAddressError::IllegalAddress)?;
        if address.is_ipv4() && mask_len > 32
            || address.is_ipv6() && mask_len > 128
            || mask_len == 0
        {
            Err(InterfaceAddressError::InvalidMask(mask_len))
        } else {
            Ok(Self { address, mask_len })
        }
    }

    /// Create a host address: the address with a /32 mask for IPv4 or /128 for IPv6.
    #[must_use]
    pub fn host(address: UnicastIpAddr) -> Self {
        let mask_len = if address.is_ipv4() { 32 } else { 128 };
        Self { address, mask_len }
    }

    #[must_use]
    pub fn address(&self) -> UnicastIpAddr {
        self.address
    }

    #[must_use]
    pub fn ip(&self) -> IpAddr {
        self.address.inner()
    }

    #[must_use]
    pub fn mask_len(&self) -> u8 {
        self.mask_len
    }
}

impl Display for InterfaceAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.address(), self.mask_len())
    }
}

impl FromStr for InterfaceAddress {
    type Err = InterfaceAddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split('/');
        let address_str = parts
            .next()
            .ok_or(InterfaceAddressError::InvalidFormat(s.to_string()))?;
        let mask_len_str = parts
            .next()
            .ok_or(InterfaceAddressError::InvalidFormat(s.to_string()))?;
        if parts.next().is_some() {
            return Err(InterfaceAddressError::InvalidFormat(s.to_string()));
        }
        let address = address_str
            .parse::<IpAddr>()
            .map_err(|e| InterfaceAddressError::MalformedAddress(e.to_string()))?;
        let mask_len = mask_len_str
            .parse::<u8>()
            .map_err(|e| InterfaceAddressError::MalformedMask(e.to_string()))?;

        Self::new(address, mask_len)
    }
}

#[cfg(test)]
mod test {
    use crate::interface::address::{InterfaceAddress, InterfaceAddressError};
    use crate::ip::UnicastIpAddr;
    use std::{net::IpAddr, str::FromStr};

    #[test]
    fn test_interface_address() {
        // multicast is not allowed
        let a = IpAddr::from_str("224.0.0.0").unwrap();
        let ifaddr = InterfaceAddress::new(a, 8);
        assert!(ifaddr.is_err_and(|e| e == InterfaceAddressError::IllegalAddress(a)));

        // multicast is not allowed
        let a = IpAddr::from_str("FF00::").unwrap();
        let ifaddr = InterfaceAddress::new(a, 8);
        assert!(ifaddr.is_err_and(|e| e == InterfaceAddressError::IllegalAddress(a)));

        // zero mask is not allowed
        let a = IpAddr::from_str("10.0.0.1").unwrap();
        let ifaddr = InterfaceAddress::new(a, 0);
        assert!(ifaddr.is_err_and(|e| e == InterfaceAddressError::InvalidMask(0)));

        // if ipv4, mask must be <=32
        let a = IpAddr::from_str("10.0.0.1").unwrap();
        let ifaddr = InterfaceAddress::new(a, 33);
        assert!(ifaddr.is_err_and(|e| e == InterfaceAddressError::InvalidMask(33)));

        // if ipv6, mask must be <=128
        let a = IpAddr::from_str("fe80::8e3b:4aff:fe12:2a5").unwrap();
        let ifaddr = InterfaceAddress::new(a, 129);
        assert!(ifaddr.is_err_and(|e| e == InterfaceAddressError::InvalidMask(129)));

        // ipv4 ok
        let a = IpAddr::from_str("10.0.0.1").unwrap();
        let ifaddr = InterfaceAddress::new(a, 24);
        assert!(ifaddr.is_ok());

        // ipv6 ok
        let a = IpAddr::from_str("fe80::8e3b:4aff:fe12:2a5").unwrap();
        let ifaddr = InterfaceAddress::new(a, 64);
        assert!(ifaddr.is_ok());
    }

    #[test]
    fn test_host_interface_address() {
        let a = UnicastIpAddr::from_str("10.0.0.1").unwrap();
        assert_eq!(InterfaceAddress::host(a).to_string(), "10.0.0.1/32");

        let a = UnicastIpAddr::from_str("2001:db8::1").unwrap();
        assert_eq!(InterfaceAddress::host(a).to_string(), "2001:db8::1/128");
    }
}
