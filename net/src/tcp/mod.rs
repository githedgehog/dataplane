// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! TCP header type and logic.

mod checksum;
mod flags;
mod option;
mod options;
pub mod port;
mod truncated;

pub use checksum::*;
pub use flags::*;
pub use option::*;
pub use options::*;
pub use port::*;
pub use truncated::*;

use crate::parse::{DeParse, DeParseError, IntoNonZeroUSize, LengthError, Parse, ParseError};
use arrayvec::ArrayVec;
use etherparse::TcpHeader;
use etherparse::err::tcp::{HeaderError, HeaderSliceError};
use std::num::NonZero;

use crate::checksum::incremental_update;
use crate::ipv4::Ipv4;
use crate::ipv6::Ipv6;
#[allow(unused_imports)] // re-export
#[cfg(any(test, feature = "bolero"))]
pub use contract::*;

/// A TCP header.
///
/// The second field holds the three reserved bits between the data offset and the flags, which
/// etherparse does not keep. A header must leave as it arrived, or its checksum stops matching it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tcp(TcpHeader, ReservedBits);

/// The reserved bits of a TCP header (RFC 9293 section 3.1), shifted down to the low three bits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ReservedBits(u8);

impl ReservedBits {
    /// The reserved bits in the 13th octet of a TCP header.
    const MASK: u8 = 0b0000_1110;

    fn from_header_octet(octet: u8) -> ReservedBits {
        ReservedBits((octet & Self::MASK) >> 1)
    }

    fn header_octet(self) -> u8 {
        self.0 << 1
    }

    /// What the bits add to the header's 16-bit word at octets 12-13, as the checksum sees it.
    fn checksum_word(self) -> u16 {
        u16::from(self.header_octet()) << 8
    }
}

impl Tcp {
    /// The minimum length of a [`Tcp`]
    #[allow(clippy::unwrap_used)] // trivially sound const eval
    pub const MIN_LENGTH: NonZero<u16> = NonZero::new(20).unwrap();
    /// The maximum length of a [`Tcp`]
    pub const MAX_LENGTH: usize = 60;

    #[must_use]
    /// Build a new `Tcp` object with the given source and destination ports.
    pub fn new(source: TcpPort, destination: TcpPort) -> Self {
        Self(
            TcpHeader {
                source_port: source.into(),
                destination_port: destination.into(),
                ..TcpHeader::default()
            },
            ReservedBits::default(),
        )
    }

    fn compute_checksum_ipv4(&self, net: &Ipv4, payload: impl AsRef<[u8]>) -> TcpChecksum {
        #[allow(clippy::expect_used)] // DPDK should exclude payload greater than 2^16 bytes
        let checksum = self
            .0
            .calc_checksum_ipv4_raw(
                net.source_octets(),
                net.destination().octets(),
                payload.as_ref(),
            )
            .expect("unreasonable payload");
        self.with_reserved_bits(checksum)
    }

    /// Fold the reserved bits, which etherparse's checksum leaves out, into `checksum`.
    fn with_reserved_bits(&self, checksum: u16) -> TcpChecksum {
        match self.1.checksum_word() {
            0 => TcpChecksum::new(checksum),
            word => TcpChecksum::new(incremental_update(checksum, 0, word)),
        }
    }

    fn compute_checksum_ipv6(&self, net: &Ipv6, payload: impl AsRef<[u8]>) -> TcpChecksum {
        #[allow(clippy::expect_used)] // DPDK should exclude payload greater than 2^16 bytes
        let checksum = self
            .0
            .calc_checksum_ipv6(&net.0, payload.as_ref())
            .expect("unreasonable payload");
        self.with_reserved_bits(checksum)
    }

    /// Get the source port
    #[must_use]
    pub const fn source(&self) -> TcpPort {
        debug_assert!(self.0.source_port != 0);
        #[allow(unsafe_code)]
        // non-zero enforced by [`Parse`] and [`Tcp::new`] (both require non-zero ports)
        unsafe {
            TcpPort::new_unchecked(self.0.source_port)
        }
    }

    /// Set the source port
    pub fn set_source(&mut self, port: TcpPort) -> &mut Self {
        self.0.source_port = port.into();
        self
    }

    /// Get the destination port
    #[must_use]
    pub const fn destination(&self) -> TcpPort {
        debug_assert!(self.0.destination_port != 0);
        #[allow(unsafe_code)]
        // non-zero enforced by [`Parse`] and [`Tcp::new`] (both require non-zero ports)
        unsafe {
            TcpPort::new_unchecked(self.0.destination_port)
        }
    }

    /// Set the destination port
    pub fn set_destination(&mut self, port: TcpPort) -> &mut Self {
        self.0.destination_port = port.into();
        self
    }

    /// The number of 32-bit words in the TCP Header & TCP header options
    #[must_use]
    pub fn data_offset(&self) -> u8 {
        self.0.data_offset()
    }

    // TODO: safety proof, this should never panic (use no_panic crate)
    /// Get the header length
    #[must_use]
    pub fn header_len(&self) -> NonZero<usize> {
        #[allow(clippy::unwrap_used)] // trivially sound as `header_len` is const and non-zero
        NonZero::new(self.0.header_len()).unwrap_or_else(|| unreachable!())
    }

    /// Get the sequence number of the header.
    #[must_use]
    pub const fn sequence_number(&self) -> u32 {
        self.0.sequence_number
    }

    /// Returns true if the syn flag is set in this header
    #[must_use]
    pub const fn syn(&self) -> bool {
        self.0.syn
    }

    /// Returns true if the ack flag is set in this header
    #[must_use]
    pub const fn ack(&self) -> bool {
        self.0.ack
    }

    /// Returns the acknowledgment number of the header.
    #[must_use]
    pub const fn ack_number(&self) -> u32 {
        self.0.acknowledgment_number
    }

    /// Returns true if the fin flag is set in this header
    #[must_use]
    pub const fn fin(&self) -> bool {
        self.0.fin
    }

    /// Returns true if the rst flag is set in this header
    #[must_use]
    pub const fn rst(&self) -> bool {
        self.0.rst
    }

    /// Returns true if the psh flag is set in this header
    #[must_use]
    pub const fn psh(&self) -> bool {
        self.0.psh
    }

    /// Returns true if the urg flag is set in this header
    #[must_use]
    pub const fn urg(&self) -> bool {
        self.0.urg
    }

    /// Returns true if the ece flag is set in this header
    #[must_use]
    pub const fn ece(&self) -> bool {
        self.0.ece
    }

    /// Returns true if the cwr flag is set in this header
    #[must_use]
    pub const fn cwr(&self) -> bool {
        self.0.cwr
    }

    /// Returns the control bits set in this header.
    #[must_use]
    pub fn flags(&self) -> TcpFlags {
        let mut flags = TcpFlags::empty();
        flags.set(TcpFlags::FIN, self.0.fin);
        flags.set(TcpFlags::SYN, self.0.syn);
        flags.set(TcpFlags::RST, self.0.rst);
        flags.set(TcpFlags::PSH, self.0.psh);
        flags.set(TcpFlags::ACK, self.0.ack);
        flags.set(TcpFlags::URG, self.0.urg);
        flags.set(TcpFlags::ECE, self.0.ece);
        flags.set(TcpFlags::CWR, self.0.cwr);
        flags
    }

    /// Returns true if the (experimental) nonce-sum is set in this header
    ///
    /// See [rfc3540](https://datatracker.ietf.org/doc/html/rfc3540) for details.
    #[must_use]
    pub const fn ns(&self) -> bool {
        self.0.ns
    }

    /// Returns the window size of the tcp header.
    #[must_use]
    pub const fn window_size(&self) -> u16 {
        self.0.window_size
    }

    /// Returns the urgent pointer of the tcp header.
    ///
    /// This value is only relevant if the urg flag is set (see [`Tcp::urg`]).
    #[must_use]
    pub const fn urgent_pointer(&self) -> u16 {
        self.0.urgent_pointer
    }

    /// Returns any tcp options present in this header as a slice.
    ///
    /// Returns `None` if no such options exist.
    #[must_use]
    pub fn options(&self) -> Option<&[u8]> {
        if self.0.options.is_empty() {
            return None;
        }
        Some(&self.0.options.as_slice()[..self.0.options.len()])
    }

    /// Get an iterator over the options of the header. This method does not check the options:
    /// each one is read as the iterator reaches it. An option that cannot be read, for example
    /// because of a wrong length, gives an error and ends the iteration. An option that is read
    /// but holds an invalid value, such as a zero MSS, gives an error and the iteration goes on.
    #[must_use]
    pub fn options_iter(&self) -> TcpOptionIter<'_> {
        TcpOptionIter {
            inner: self.0.options_iterator(),
        }
    }

    /// Provide a helper to work with the TCP options of this header
    ///
    /// # Errors
    ///
    /// Returns [`TcpOptionParseError`] if an option is malformed.
    pub fn options_helper(&self) -> Result<TcpOptionsHelper, TcpOptionParseError> {
        self.options_iter()
            .collect::<Result<_, _>>()
            .map(TcpOptionsHelper)
    }

    /// Replace the options of TCP header `self` with those of the given helper `opt_helper`.
    /// The [`TcpOptionsHelper`] is consumed. The TCP header length may change. Callers must
    /// update the IP length and checksums.
    ///
    /// # Errors
    ///
    /// Returns [`TcpOptionsLenError`] if the options do not fit in a TCP header
    #[allow(clippy::needless_pass_by_value)] // consumed on purpose
    pub fn options_replace(
        &mut self,
        opt_helper: TcpOptionsHelper,
    ) -> Result<(), TcpOptionsLenError> {
        self.set_options(&opt_helper.0)?;
        Ok(())
    }

    /// The first valid Maximum Segment Size option of the header, if any. MSS options with an
    /// invalid value, such as zero, are skipped. An MSS after an option that cannot be read is not
    /// found (see [`Tcp::options_iter`]).
    #[must_use]
    pub fn mss(&self) -> Option<TcpMss> {
        self.options_iter().find_map(|option| match option {
            Ok(TcpOption::Mss(mss)) => Some(mss),
            _ => None,
        })
    }

    /// Replace the options of the header. The header length changes with them, but not the length
    /// in the IP header, which is up to the caller.
    ///
    /// # Errors
    ///
    /// Returns [`TcpOptionsLenError`] if the options do not fit in a TCP header.
    pub fn set_options(&mut self, options: &[TcpOption]) -> Result<&mut Self, TcpOptionsLenError> {
        let len = options.iter().map(TcpOption::wire_size).sum();
        if len > TcpOptions::MAX_LEN {
            return Err(TcpOptionsLenError { len });
        }
        let mut bytes = ArrayVec::<u8, { TcpOptions::MAX_LEN }>::new();
        for option in options {
            // The total size was checked above
            option.write(&mut bytes).unwrap_or_else(|_| unreachable!());
        }
        // Pads with end-of-options to a multiple of 4 bytes
        self.0
            .set_options_raw(&bytes)
            .unwrap_or_else(|_| unreachable!());
        Ok(self)
    }

    /// Set the syn flag
    pub fn set_syn(&mut self, syn: bool) -> &mut Self {
        self.0.syn = syn;
        self
    }

    /// Set the ack flag
    pub fn set_ack(&mut self, ack: bool) -> &mut Self {
        self.0.ack = ack;
        self
    }

    /// Set the fin flag
    pub fn set_fin(&mut self, fin: bool) -> &mut Self {
        self.0.fin = fin;
        self
    }

    /// Set the rst flag
    pub fn set_rst(&mut self, rst: bool) -> &mut Self {
        self.0.rst = rst;
        self
    }

    /// Set the psh flag
    pub fn set_psh(&mut self, psh: bool) -> &mut Self {
        self.0.psh = psh;
        self
    }

    /// Set the urg flag
    pub fn set_urg(&mut self, urg: bool) -> &mut Self {
        self.0.urg = urg;
        self
    }

    /// Set the ece flag
    pub fn set_ece(&mut self, ece: bool) -> &mut Self {
        self.0.ece = ece;
        self
    }

    /// Set the cwr flag
    pub fn set_cwr(&mut self, cwr: bool) -> &mut Self {
        self.0.cwr = cwr;
        self
    }

    /// Set all control bits at once.
    pub fn set_flags(&mut self, flags: TcpFlags) -> &mut Self {
        self.set_fin(flags.contains(TcpFlags::FIN))
            .set_syn(flags.contains(TcpFlags::SYN))
            .set_rst(flags.contains(TcpFlags::RST))
            .set_psh(flags.contains(TcpFlags::PSH))
            .set_ack(flags.contains(TcpFlags::ACK))
            .set_urg(flags.contains(TcpFlags::URG))
            .set_ece(flags.contains(TcpFlags::ECE))
            .set_cwr(flags.contains(TcpFlags::CWR))
    }

    /// Set the window size
    ///
    /// # Note
    ///
    /// It is easy to use this method in a way that is unreasonable (if sound).
    ///
    /// Generally, only a tcp implementation should edit the window size.
    /// This method is supplied mostly for packet generation.
    pub fn set_window_size(&mut self, window_size: u16) -> &mut Self {
        self.0.window_size = window_size;
        self
    }

    /// Set the urgent pointer.
    ///
    /// # Note
    ///
    /// It is easy to use this method in a way that is unreasonable (if sound).
    ///
    /// Generally, only a tcp implementation should edit the urgent pointer.
    /// This method is supplied mostly for packet generation.
    pub fn set_urgent_pointer(&mut self, urgent_pointer: u16) -> &mut Self {
        self.0.urgent_pointer = urgent_pointer;
        self
    }

    /// Set the sequence number
    ///
    /// # Note
    ///
    /// It is easy to use this method in a way that is unreasonable (if sound).
    ///
    /// Generally, only a tcp implementation should edit the sequence number.
    /// This method is supplied mostly for packet generation.
    pub fn set_sequence_number(&mut self, sequence_number: u32) -> &mut Self {
        self.0.sequence_number = sequence_number;
        self
    }

    /// Set the ack number
    ///
    /// # Note
    ///
    /// It is easy to use this method in a way that is unreasonable (if sound).
    ///
    /// Generally, only a tcp implementation should edit the ack number.
    /// This method is supplied mostly for packet generation.
    pub fn set_ack_number(&mut self, ack_number: u32) -> &mut Self {
        self.0.acknowledgment_number = ack_number;
        self
    }

    /// Tell if this `Tcp` header corresponds to the first segment in a connection.
    /// ECE or CWR are valid with ECN-setup SYN packets (see RFC 3168)
    #[must_use]
    pub fn is_first_segment(&self) -> bool {
        self.syn() && !self.ack() && !self.rst() && !self.fin() && !self.psh() && !self.urg()
    }

    /// Lower the MSS option of a TCP segment to `max` if it is larger.
    /// Only SYN segments may be clamped. Non-SYN are left unchanged.
    /// The search for the MSS option stops at the first option that gives an error, even one
    /// that is only an invalid value such as a zero MSS. So, unlike [`Tcp::mss`], it does not find
    /// an MSS that follows a zero one.
    /// The checksum is updated incrementally. This method clamps the MSS if
    /// the option is present. It does not add an MSS option if the given `Tcp`
    /// header does not have one. This is intended.
    pub fn clamp_mss(&mut self, max: TcpMss) {
        if !self.syn() {
            return;
        }

        // search for an MSS option (and its offset) in the current options
        let mut found = None;
        let mut offset = 0;
        for option in self.options_iter() {
            let Ok(option) = option else { break };
            if let TcpOption::Mss(mss) = option {
                found = Some((offset, mss));
                break;
            }
            offset += option.wire_size();
        }

        // if found, replace it with max if it exceeds it
        if let Some((offset, mss)) = found
            && mss > max
        {
            // MSS option layout: kind (1 byte), length (1 byte), value (2 bytes)
            self.0.options.as_mut_slice()[offset + 2..offset + 4]
                .copy_from_slice(&max.get().to_be_bytes());

            // do incremental checksum update. The checksum adds 16-bit words from the start of
            // the header, where options start at an even offset. At an odd offset, the value
            // straddles two words and its bytes count swapped (RFC 1071, section 2).
            let (old, new) = if offset % 2 == 0 {
                (mss.get(), max.get())
            } else {
                (mss.get().swap_bytes(), max.get().swap_bytes())
            };
            self.increment_checksum_for_u16(old, new);
        }
    }

    /// Fold the change of a 16-bit word that the checksum covers into the checksum (RFC 1624).
    pub(crate) fn increment_checksum_for_u16(&mut self, old_value: u16, new_value: u16) {
        self.0.checksum = incremental_update(self.0.checksum, old_value, new_value);
    }
}

/// The options given to [`Tcp::set_options`] do not fit in a TCP header.
#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
#[error("invalid TCP options length {len}: must be at most 40 bytes")]
pub struct TcpOptionsLenError {
    // The length of the options, in bytes, or a lower bound if they are more than 40
    len: usize,
}

/// Errors which can occur when attempting to parse arbitrary bytes into a [`Tcp`] header.
#[derive(Debug, thiserror::Error)]
pub enum TcpParseError {
    /// Zero is not legal as a source port.
    #[error("zero source port")]
    ZeroSourcePort,
    /// Zero is not legal as a destination port.
    #[error("zero dest port")]
    ZeroDestinationPort,
    /// Valid tcp headers have data offsets which are at least large enough to include the header
    /// itself.
    #[error("data offset too small: {0}")]
    DataOffsetTooSmall(u8),
}

impl Parse for Tcp {
    type Error = TcpParseError;

    fn parse(buf: &[u8]) -> Result<(Self, NonZero<u16>), ParseError<Self::Error>> {
        if buf.len() > u16::MAX as usize {
            return Err(ParseError::BufferTooLong(buf.len()));
        }
        let (inner, rest) = TcpHeader::from_slice(buf).map_err(|e| match e {
            HeaderSliceError::Len(len) => ParseError::Length(LengthError {
                expected: NonZero::new(len.required_len).unwrap_or_else(|| unreachable!()),
                actual: buf.len(),
            }),
            HeaderSliceError::Content(content) => match content {
                HeaderError::DataOffsetTooSmall { data_offset } => {
                    ParseError::Invalid(TcpParseError::DataOffsetTooSmall(data_offset))
                }
            },
        })?;
        assert!(
            rest.len() < buf.len(),
            "rest.len() >= buf.len() ({rest} >= {buf})",
            rest = rest.len(),
            buf = buf.len()
        );
        #[allow(clippy::cast_possible_truncation)] // buffer length bounded above
        let consumed =
            NonZero::new((buf.len() - rest.len()) as u16).ok_or_else(|| unreachable!())?;
        if inner.source_port == 0 {
            return Err(ParseError::Invalid(TcpParseError::ZeroSourcePort));
        }
        if inner.destination_port == 0 {
            return Err(ParseError::Invalid(TcpParseError::ZeroDestinationPort));
        }
        let parsed = Self(inner, ReservedBits::from_header_octet(buf[12]));
        Ok((parsed, consumed))
    }
}

impl DeParse for Tcp {
    type Error = ();

    fn size(&self) -> NonZero<u16> {
        #[allow(clippy::cast_possible_truncation)] // bounded header length
        NonZero::new(self.0.header_len() as u16).unwrap_or_else(|| unreachable!())
    }

    fn deparse(&self, buf: &mut [u8]) -> Result<NonZero<u16>, DeParseError<Self::Error>> {
        let len = buf.len();
        if len < self.size().into_non_zero_usize().get() {
            return Err(DeParseError::Length(LengthError {
                expected: self.size().into_non_zero_usize(),
                actual: len,
            }));
        }
        buf[..self.size().into_non_zero_usize().get()].copy_from_slice(&self.0.to_bytes());
        buf[12] |= self.1.header_octet();
        Ok(self.size())
    }
}

#[cfg(any(test, feature = "bolero"))]
mod contract {
    use crate::checksum::Checksum;
    use crate::tcp::{ReservedBits, Tcp, TcpOptions};
    use bolero::{Driver, TypeGenerator};
    use etherparse::TcpHeader;

    impl TypeGenerator for Tcp {
        fn generate<D: Driver>(u: &mut D) -> Option<Self> {
            // Any reserved bits: they must survive a round trip, and count in the checksum.
            let reserved = ReservedBits::from_header_octet(u.produce()?);
            let mut header = Tcp(TcpHeader::default(), reserved);
            header
                .set_source(u.produce()?)
                .set_destination(u.produce()?)
                .set_checksum(u.produce()?)
                .unwrap_or_else(|()| unreachable!())
                .set_sequence_number(u.produce()?)
                .set_ack(u.produce()?)
                .set_ack_number(u.produce()?)
                .set_cwr(u.produce()?)
                .set_ece(u.produce()?)
                .set_fin(u.produce()?)
                .set_psh(u.produce()?)
                .set_rst(u.produce()?)
                .set_syn(u.produce()?)
                .set_urg(u.produce()?)
                .set_window_size(u.produce()?)
                .set_urgent_pointer(u.produce()?);

            let options: TcpOptions = u.produce()?;
            header.0.options = options.0;

            Some(header)
        }
    }
}

#[cfg(test)]
mod test {
    use crate::checksum::{Checksum, ones_complement_sum};
    use crate::parse::{DeParse, IntoNonZeroUSize, Parse, ParseError};
    use crate::tcp::{Tcp, TcpFlags, TcpMss, TcpOption, TcpOptionsLenError, TcpPort};

    const MIN_LEN: usize = Tcp::MIN_LENGTH.get() as usize;

    fn header_bytes(tcp: &Tcp) -> Vec<u8> {
        let mut buffer = [0u8; Tcp::MAX_LENGTH];
        let len = tcp.deparse(&mut buffer).unwrap();
        buffer[..len.into_non_zero_usize().get()].to_vec()
    }

    #[test]
    fn parse_back() {
        bolero::check!().with_type().for_each(|tcp: &Tcp| {
            let mut buffer = [0u8; 64];
            let consumed = match tcp.deparse(&mut buffer) {
                Ok(consumed) => consumed,
                Err(err) => {
                    unreachable!("failed to write tcp: {err:?}");
                }
            };
            assert!(consumed.into_non_zero_usize().get() <= buffer.len());
            let (parsed, consumed2) =
                Tcp::parse(&buffer[..consumed.into_non_zero_usize().get()]).unwrap();
            assert_eq!(tcp.source(), parsed.source());
            assert_eq!(tcp.destination(), parsed.destination());
            assert_eq!(tcp.checksum(), parsed.checksum());
            assert_eq!(tcp.sequence_number(), parsed.sequence_number());
            assert_eq!(tcp.ack_number(), parsed.ack_number());
            assert_eq!(tcp.ack(), parsed.ack());
            assert_eq!(tcp.ack(), parsed.ack());
            assert_eq!(tcp.cwr(), parsed.cwr());
            assert_eq!(tcp.ece(), parsed.ece());
            assert_eq!(tcp.fin(), parsed.fin());
            assert_eq!(tcp.psh(), parsed.psh());
            assert_eq!(tcp.rst(), parsed.rst());
            assert_eq!(tcp.syn(), parsed.syn());
            assert_eq!(tcp.urg(), parsed.urg());
            // The control bits sit in byte 13 of the header (RFC 9293, section 3.1)
            assert_eq!(tcp.flags().bits(), buffer[13]);
            assert_eq!(tcp.flags(), parsed.flags());
            let mut copy = parsed.clone();
            copy.set_flags(TcpFlags::empty()).set_flags(tcp.flags());
            assert_eq!(copy, parsed);
            assert_eq!(tcp.window_size(), parsed.window_size());
            assert_eq!(tcp.urgent_pointer(), parsed.urgent_pointer());
            assert_eq!(tcp.options(), parsed.options());
            assert_eq!(tcp, &parsed);
            assert_eq!(consumed, consumed2);
        });
    }

    // Options set on a header read back after a round trip, and the MSS is the one we set.
    #[test]
    fn set_options_round_trip() {
        bolero::check!()
            .with_type()
            .for_each(|(tcp, mss): &(Tcp, TcpMss)| {
                let mut tcp = tcp.clone();
                let options = [
                    TcpOption::Mss(*mss),
                    TcpOption::SackPermitted,
                    TcpOption::Noop,
                    TcpOption::WindowScale(7),
                ];
                tcp.set_options(&options).unwrap();
                assert_eq!(tcp.mss(), Some(*mss));
                assert_eq!(tcp.header_len().get(), MIN_LEN + 12);

                let mut buffer = [0u8; Tcp::MAX_LENGTH];
                let consumed = tcp.deparse(&mut buffer).unwrap();
                let (parsed, _) =
                    Tcp::parse(&buffer[..consumed.into_non_zero_usize().get()]).unwrap();
                assert_eq!(parsed, tcp);

                tcp.set_options(&[]).unwrap();
                assert_eq!(tcp.mss(), None);
                assert_eq!(tcp.options(), None);
                assert_eq!(tcp.header_len().get(), MIN_LEN);
            });
    }

    // Clamping lowers a larger MSS to the limit, keeps a smaller one, and leaves the other
    // options and the header length as they were.
    #[test]
    fn clamp_mss() {
        bolero::check!().with_type().for_each(
            |(tcp, mss, max, noops): &(Tcp, TcpMss, TcpMss, u8)| {
                let mut tcp = tcp.clone();
                // 0 to 3 Noops before the MSS, so that it starts at both even and odd offsets
                let noops = usize::from(noops % 4);
                let mut options = vec![TcpOption::Noop; noops];
                options.extend([
                    TcpOption::Mss(*mss),
                    TcpOption::SackPermitted,
                    TcpOption::Noop,
                    TcpOption::WindowScale(7),
                ]);
                tcp.set_syn(true).set_options(&options).unwrap();
                let original = tcp.clone();

                tcp.clamp_mss(*max);
                assert_eq!(tcp.mss(), Some(*mss.min(max)));
                assert_eq!(tcp.header_len(), original.header_len());
                // The checksum follows the change: the sum over the header does not move
                assert_eq!(
                    ones_complement_sum(&header_bytes(&tcp)),
                    ones_complement_sum(&header_bytes(&original))
                );
                let mut expected_options = options;
                expected_options[noops] = TcpOption::Mss(*mss.min(max));
                let mut expected = original.clone();
                expected.set_options(&expected_options).unwrap();
                expected.set_checksum(tcp.checksum().unwrap()).unwrap();
                assert_eq!(tcp, expected);
            },
        );
    }

    #[test]
    fn clamp_mss_without_mss() {
        bolero::check!()
            .with_type()
            .for_each(|(tcp, max): &(Tcp, TcpMss)| {
                let mut tcp = tcp.clone();
                tcp.set_syn(true)
                    .set_options(&[TcpOption::SackPermitted, TcpOption::WindowScale(7)])
                    .unwrap();
                let original = tcp.clone();
                tcp.clamp_mss(*max);
                assert_eq!(tcp, original);
            });
    }

    // Options of kinds we do not model survive clamping, and an MSS after one of them is found.
    #[test]
    fn clamp_mss_with_unknown_option() {
        bolero::check!()
            .with_type()
            .for_each(|(tcp, mss, max): &(Tcp, TcpMss, TcpMss)| {
                let unknown = [30, 4, 0xab, 0xcd]; // kind 30 (MPTCP), length 4
                let [hi, lo] = mss.get().to_be_bytes();
                let [clamped_hi, clamped_lo] = mss.min(max).get().to_be_bytes();
                let mut tcp = tcp.clone();
                tcp.set_syn(true);
                // The checksum follows the change: the sum over the header does not move
                let sum = |tcp: &Tcp| ones_complement_sum(&header_bytes(tcp));

                // MSS before the unknown option
                tcp.0
                    .set_options_raw(&[2, 4, hi, lo, 30, 4, 0xab, 0xcd])
                    .unwrap();
                let before = sum(&tcp);
                tcp.clamp_mss(*max);
                assert_eq!(
                    tcp.0.options.as_slice(),
                    &[2, 4, clamped_hi, clamped_lo, 30, 4, 0xab, 0xcd]
                );
                assert_eq!(sum(&tcp), before);

                // MSS after the unknown option
                let mut options = unknown.to_vec();
                options.extend_from_slice(&[2, 4, hi, lo]);
                tcp.0.set_options_raw(&options).unwrap();
                assert_eq!(tcp.mss(), Some(*mss));
                let before = sum(&tcp);
                tcp.clamp_mss(*max);
                assert_eq!(
                    tcp.0.options.as_slice(),
                    &[30, 4, 0xab, 0xcd, 2, 4, clamped_hi, clamped_lo]
                );
                assert_eq!(sum(&tcp), before);

                // MSS after an unknown option of odd length, so at an odd offset
                tcp.0.set_options_raw(&[30, 3, 0xab, 2, 4, hi, lo]).unwrap();
                assert_eq!(tcp.mss(), Some(*mss));
                let before = sum(&tcp);
                tcp.clamp_mss(*max);
                assert_eq!(
                    tcp.0.options.as_slice(),
                    &[30, 3, 0xab, 2, 4, clamped_hi, clamped_lo, 0]
                );
                assert_eq!(sum(&tcp), before);
            });
    }

    #[test]
    fn clamp_mss_not_syn() {
        bolero::check!()
            .with_type()
            .for_each(|(tcp, mss, max): &(Tcp, TcpMss, TcpMss)| {
                let mut tcp = tcp.clone();
                tcp.set_syn(false)
                    .set_options(&[TcpOption::Mss(*mss)])
                    .unwrap();
                let original = tcp.clone();
                tcp.clamp_mss(*max);
                assert_eq!(tcp, original);
            });
    }

    #[test]
    fn set_options_too_long() {
        let mut tcp = Tcp::new(
            TcpPort::new_checked(1).unwrap(),
            TcpPort::new_checked(2).unwrap(),
        );
        let options = vec![TcpOption::Timestamp(1, 2); 5];
        assert_eq!(
            tcp.set_options(&options).unwrap_err(),
            TcpOptionsLenError { len: 50 }
        );
    }

    #[test]
    fn parse_noise() {
        bolero::check!()
            .with_type()
            .for_each(|slice: &[u8; MIN_LEN]| {
                let (parsed, consumed1) = match Tcp::parse(slice) {
                    Ok((parsed, consumed)) => (parsed, consumed),
                    Err(err) => match err {
                        ParseError::Length(l) => {
                            assert_eq!(l.actual, slice.len());
                            assert!(l.expected.get() > slice.len());
                            return;
                        }
                        ParseError::Invalid(_invalid) => {
                            /* I'm not sure that I can assert much in this case */
                            return;
                        }
                        ParseError::BufferTooLong(_) => unreachable!(),
                    },
                };
                let mut slice2 = [0u8; Tcp::MAX_LENGTH];
                let consumed2 = match parsed.deparse(&mut slice2) {
                    Ok(consumed) => consumed,
                    Err(err) => {
                        unreachable!("failed to write tcp: {err:?}");
                    }
                };
                assert_eq!(consumed2, consumed1);
                let (parsed_back, consumed3) =
                    Tcp::parse(&slice2[..consumed2.into_non_zero_usize().get()]).unwrap();
                assert_eq!(consumed2, consumed3);
                assert_eq!(parsed, parsed_back);
                // The header leaves as it arrived, reserved bits included.
                assert_eq!(
                    &slice[..consumed1.into_non_zero_usize().get()],
                    &slice2[..consumed1.into_non_zero_usize().get()]
                );
            });
    }
}
