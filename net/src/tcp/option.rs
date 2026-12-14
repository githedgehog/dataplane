// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Individual TCP option types.

use arrayvec::{ArrayVec, CapacityError};
use std::num::NonZero;

/// A single TCP header option.
///
/// See [RFC 9293 section 3.1](https://datatracker.ietf.org/doc/html/rfc9293#section-3.1).
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Hash,
    strum_macros::EnumCount,
    strum_macros::Display,
    strum_macros::IntoStaticStr,
    strum_macros::AsRefStr,
    strum_macros::EnumMessage,
)]
#[repr(u8)]
pub enum TcpOption {
    /// No-Operation padding (kind 1, RFC 9293).
    Noop = 1,

    /// Maximum Segment Size (kind 2, RFC 9293).
    Mss(TcpMss) = 2,

    /// Window Scale factor (kind 3, RFC 7323).
    ///
    /// Valid scale factors are 0..=14 per RFC 7323, but this is not currently
    /// enforced at parse time.
    WindowScale(u8) = 3,

    /// SACK Permitted (kind 4, RFC 2018).
    ///
    /// Indicates the sender supports selective acknowledgement.
    /// Only valid in SYN segments.
    SackPermitted = 4,

    /// Selective Acknowledgement blocks (kind 5, RFC 2018).
    Sack(TcpSack) = 5,

    /// Timestamps (kind 8, RFC 7323).
    ///
    /// First value is the sender timestamp (`TSval`), second is the echo reply
    /// timestamp (`TSecr`).
    Timestamp(u32, u32) = 8,

    /// Any other option, kept as raw bytes so that it can be written back as it was.
    Other(TcpOtherOption),
}

/// The kind of a TCP option. We use a wrapper to u8 instead of an enum
/// so that the value matches the kind as written on the wire
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpOptionKind(pub u8);

impl TcpOptionKind {
    /// No-Operation
    pub const NOOP: Self = Self(1);
    /// Maximum Segment Size
    pub const MSS: Self = Self(2);
    /// Window Scale
    pub const WINDOW_SCALE: Self = Self(3);
    /// SACK Permitted
    pub const SACK_PERMITTED: Self = Self(4);
    /// Selective Acknowledgement
    pub const SACK: Self = Self(5);
    /// Timestamps
    pub const TIMESTAMP: Self = Self(8);
}

impl TcpOption {
    /// Return the `TcpOptionKind` of a `TcpOption`
    #[must_use]
    pub fn kind(&self) -> TcpOptionKind {
        match self {
            Self::Noop => TcpOptionKind::NOOP,
            Self::Mss(_) => TcpOptionKind::MSS,
            Self::WindowScale(_) => TcpOptionKind::WINDOW_SCALE,
            Self::SackPermitted => TcpOptionKind::SACK_PERMITTED,
            Self::Sack(_) => TcpOptionKind::SACK,
            Self::Timestamp(_, _) => TcpOptionKind::TIMESTAMP,
            Self::Other(other) => TcpOptionKind(other.kind()),
        }
    }

    /// Convert from an etherparse option element.
    pub(in crate::tcp) fn from_etherparse(
        element: &etherparse::TcpOptionElement,
    ) -> Result<Self, TcpOptionParseError> {
        use etherparse::TcpOptionElement;
        match *element {
            TcpOptionElement::Noop => Ok(TcpOption::Noop),
            TcpOptionElement::MaximumSegmentSize(v) => {
                let mss = TcpMss::new(v).map_err(|_| TcpOptionParseError::ZeroMss)?;
                Ok(TcpOption::Mss(mss))
            }
            TcpOptionElement::WindowScale(scale) => Ok(TcpOption::WindowScale(scale)),
            TcpOptionElement::SelectiveAcknowledgementPermitted => Ok(TcpOption::SackPermitted),
            TcpOptionElement::SelectiveAcknowledgement(first, ref rest) => {
                let mut buf = [TcpSackBlock::default(); 4];
                buf[0] = TcpSackBlock::new(first.0, first.1);
                let mut count = 1;
                for (left, right) in rest.iter().flatten() {
                    buf[count] = TcpSackBlock::new(*left, *right);
                    count += 1;
                }
                // count is 1..=4 (1 mandatory + up to 3 optional), so this cannot fail.
                let sack = TcpSack::new(&buf[..count]).unwrap_or_else(|_| unreachable!());
                Ok(TcpOption::Sack(sack))
            }
            TcpOptionElement::Timestamp(val, echo) => Ok(TcpOption::Timestamp(val, echo)),
        }
    }

    /// Wire size of this option in bytes.
    #[must_use]
    pub fn wire_size(&self) -> usize {
        match self {
            TcpOption::Noop => 1,
            TcpOption::Mss(_) => 4,
            TcpOption::WindowScale(_) => 3,
            TcpOption::SackPermitted => 2,
            TcpOption::Sack(sack) => 2 + sack.blocks().len() * 8,
            TcpOption::Timestamp(_, _) => 10,
            TcpOption::Other(other) => 2 + other.data().len(),
        }
    }

    /// Append the wire representation of this option to `out`.
    #[allow(clippy::cast_possible_truncation)] // option sizes are at most 40
    pub(in crate::tcp) fn write<const N: usize>(
        &self,
        out: &mut ArrayVec<u8, N>,
    ) -> Result<(), CapacityError> {
        let len = self.wire_size() as u8;
        match self {
            TcpOption::Noop => out.try_push(1).map_err(CapacityError::simplify)?,
            TcpOption::Mss(mss) => {
                out.try_extend_from_slice(&[2, len])?;
                out.try_extend_from_slice(&mss.get().to_be_bytes())?;
            }
            TcpOption::WindowScale(scale) => out.try_extend_from_slice(&[3, len, *scale])?,
            TcpOption::SackPermitted => out.try_extend_from_slice(&[4, len])?,
            TcpOption::Sack(sack) => {
                out.try_extend_from_slice(&[5, len])?;
                for block in sack.blocks() {
                    out.try_extend_from_slice(&block.left_edge().to_be_bytes())?;
                    out.try_extend_from_slice(&block.right_edge().to_be_bytes())?;
                }
            }
            TcpOption::Timestamp(val, echo) => {
                out.try_extend_from_slice(&[8, len])?;
                out.try_extend_from_slice(&val.to_be_bytes())?;
                out.try_extend_from_slice(&echo.to_be_bytes())?;
            }
            TcpOption::Other(other) => {
                out.try_extend_from_slice(&[other.kind(), len])?;
                out.try_extend_from_slice(other.data())?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// TcpOtherOption
// ---------------------------------------------------------------------------

/// A TCP option of a kind that [`TcpOption`] does not model, such as MPTCP (kind 30) or TCP Fast
/// Open (kind 34).
#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub struct TcpOtherOption {
    kind: u8,
    data: ArrayVec<u8, { TcpOtherOption::MAX_DATA_LEN }>,
}

/// Errors from creating a [`TcpOtherOption`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TcpOtherOptionError {
    /// The kind is one that [`TcpOption`] models, or end of option list (0).
    #[error("TCP option kind {0} has a dedicated variant")]
    KnownKind(u8),
    /// The data does not fit in a TCP header.
    #[error("TCP option data too long: {0} bytes (at most 38)")]
    TooLong(usize),
}

impl TcpOtherOption {
    /// Maximum data length: 40 bytes of options minus the kind and length bytes.
    pub const MAX_DATA_LEN: usize = 38;

    /// Create an option of the given kind carrying `data` (without the kind and length bytes).
    ///
    /// # Errors
    ///
    /// Returns [`TcpOtherOptionError::KnownKind`] if `kind` has a dedicated [`TcpOption`]
    /// variant, and [`TcpOtherOptionError::TooLong`] if `data` exceeds [`Self::MAX_DATA_LEN`].
    pub fn new(kind: u8, data: &[u8]) -> Result<Self, TcpOtherOptionError> {
        if matches!(kind, 0..=5 | 8) {
            return Err(TcpOtherOptionError::KnownKind(kind));
        }
        let data =
            ArrayVec::try_from(data).map_err(|_| TcpOtherOptionError::TooLong(data.len()))?;
        Ok(Self { kind, data })
    }

    /// Parse an option from the start of `bytes`, returning it and the number of bytes it takes.
    pub(in crate::tcp) fn parse(bytes: &[u8]) -> Result<(Self, usize), TcpOptionParseError> {
        let kind = bytes[0];
        let Some(&len) = bytes.get(1) else {
            return Err(TcpOptionParseError::UnexpectedEnd {
                option_id: kind,
                expected_len: 2,
                actual_len: bytes.len(),
            });
        };
        if len < 2 {
            return Err(TcpOptionParseError::UnexpectedSize {
                option_id: kind,
                size: len,
            });
        }
        let Some(data) = bytes.get(2..usize::from(len)) else {
            return Err(TcpOptionParseError::UnexpectedEnd {
                option_id: kind,
                expected_len: len,
                actual_len: bytes.len(),
            });
        };
        let option = Self::new(kind, data).map_err(|_| TcpOptionParseError::UnknownKind(kind))?;
        Ok((option, usize::from(len)))
    }

    /// The option kind.
    #[must_use]
    pub const fn kind(&self) -> u8 {
        self.kind
    }

    /// The option data, without the kind and length bytes.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

// ---------------------------------------------------------------------------
// TcpMss
// ---------------------------------------------------------------------------

/// Maximum Segment Size value (RFC 9293 section 3.7.1).
///
/// An MSS of zero is semantically nonsensical and rejected at parse time.
#[repr(transparent)]
#[cfg_attr(any(test, feature = "bolero"), derive(bolero::TypeGenerator))]
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
pub struct TcpMss(NonZero<u16>);

/// Errors from creating a [`TcpMss`].
#[derive(Debug, thiserror::Error)]
pub enum TcpMssError {
    /// MSS must be non-zero.
    #[error("MSS must be non-zero")]
    Zero,
}

impl TcpMss {
    /// Create a new [`TcpMss`] from a raw u16.
    ///
    /// # Errors
    ///
    /// Returns [`TcpMssError::Zero`] if the value is zero.
    pub const fn new(value: u16) -> Result<Self, TcpMssError> {
        match NonZero::new(value) {
            Some(v) => Ok(TcpMss(v)),
            None => Err(TcpMssError::Zero),
        }
    }

    /// Get the MSS value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

impl From<TcpMss> for u16 {
    fn from(mss: TcpMss) -> Self {
        mss.get()
    }
}

impl TryFrom<u16> for TcpMss {
    type Error = TcpMssError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

// ---------------------------------------------------------------------------
// TcpSackBlock / TcpSack
// ---------------------------------------------------------------------------

/// A SACK block representing a contiguous range of received sequence numbers.
///
/// See [RFC 2018](https://datatracker.ietf.org/doc/html/rfc2018).
///
/// Note: TCP sequence numbers use modular arithmetic (mod 2^32), so
/// `left_edge > right_edge` is technically legal when the range spans the
/// wrap-around point. We do not reject such blocks, but log them as
/// suspicious since they are extremely rare in practice.
#[cfg_attr(any(test, feature = "bolero"), derive(bolero::TypeGenerator))]
#[derive(Default, Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct TcpSackBlock {
    left_edge: u32,
    right_edge: u32,
}

impl TcpSackBlock {
    /// Create a new SACK block.
    #[must_use]
    pub fn new(left_edge: u32, right_edge: u32) -> Self {
        if left_edge > right_edge {
            tracing::debug!(
                left_edge,
                right_edge,
                "SACK block wraps sequence number space (left > right); \
                 legal per modular arithmetic but suspicious"
            );
        }
        Self {
            left_edge,
            right_edge,
        }
    }

    /// The first sequence number of the block.
    #[must_use]
    pub const fn left_edge(self) -> u32 {
        self.left_edge
    }

    /// The sequence number immediately following the last in the block.
    #[must_use]
    pub const fn right_edge(self) -> u32 {
        self.right_edge
    }
}

/// Selective Acknowledgement data containing 1 to 4 SACK blocks (RFC 2018).
#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub struct TcpSack {
    blocks: ArrayVec<TcpSackBlock, 4>,
}

/// Errors from creating a [`TcpSack`].
#[derive(Debug, thiserror::Error)]
pub enum TcpSackError {
    /// SACK must contain 1 to 4 blocks.
    #[error("invalid SACK block count: {0} (expected 1..=4)")]
    InvalidBlockCount(usize),
}

impl TcpSack {
    /// Maximum number of SACK blocks.
    pub const MAX_BLOCKS: usize = 4;

    /// Create a new [`TcpSack`] from a slice of blocks.
    ///
    /// # Errors
    ///
    /// Returns [`TcpSackError::InvalidBlockCount`] if `blocks` is empty or
    /// contains more than 4 blocks.
    pub fn new(blocks: &[TcpSackBlock]) -> Result<Self, TcpSackError> {
        if blocks.is_empty() || blocks.len() > Self::MAX_BLOCKS {
            return Err(TcpSackError::InvalidBlockCount(blocks.len()));
        }
        let mut av = ArrayVec::new();
        av.try_extend_from_slice(blocks)
            .unwrap_or_else(|_| unreachable!());
        Ok(TcpSack { blocks: av })
    }

    /// The number of SACK blocks (always 1..=4).
    #[must_use]
    pub fn len(&self) -> NonZero<u8> {
        #[allow(clippy::cast_possible_truncation)] // bounded to 4
        NonZero::new(self.blocks.len() as u8).unwrap_or_else(|| unreachable!())
    }

    /// The SACK blocks.
    #[must_use]
    pub fn blocks(&self) -> &[TcpSackBlock] {
        &self.blocks
    }
}

// ---------------------------------------------------------------------------
// TcpOptionParseError
// ---------------------------------------------------------------------------

/// Errors from parsing a TCP option.
#[derive(Debug, thiserror::Error)]
pub enum TcpOptionParseError {
    /// MSS value was zero.
    #[error("zero MSS value")]
    ZeroMss,
    /// Unknown TCP option kind byte.
    #[error("unknown TCP option kind: {0}")]
    UnknownKind(u8),
    /// Option data was truncated.
    #[error(
        "unexpected end of TCP option (kind {option_id}): \
         need {expected_len} bytes, have {actual_len}"
    )]
    UnexpectedEnd {
        /// The option kind byte.
        option_id: u8,
        /// Minimum bytes required.
        expected_len: u8,
        /// Bytes actually available.
        actual_len: usize,
    },
    /// Option length field had an unexpected value.
    #[error("unexpected size {size} for TCP option kind {option_id}")]
    UnexpectedSize {
        /// The option kind byte.
        option_id: u8,
        /// The unexpected length value.
        size: u8,
    },
}

impl TcpOptionParseError {
    pub(in crate::tcp) fn from_etherparse_read(e: &etherparse::TcpOptionReadError) -> Self {
        use etherparse::TcpOptionReadError;
        match *e {
            TcpOptionReadError::UnknownId(id) => TcpOptionParseError::UnknownKind(id),
            TcpOptionReadError::UnexpectedEndOfSlice {
                option_id,
                expected_len,
                actual_len,
            } => TcpOptionParseError::UnexpectedEnd {
                option_id,
                expected_len,
                actual_len,
            },
            TcpOptionReadError::UnexpectedSize { option_id, size } => {
                TcpOptionParseError::UnexpectedSize { option_id, size }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TypeGenerator impls
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "bolero"))]
mod contract {
    use super::{TcpOption, TcpOtherOption, TcpSack};
    use bolero::{Driver, TypeGenerator};
    use strum::EnumCount;

    impl TypeGenerator for TcpSack {
        fn generate<D: Driver>(u: &mut D) -> Option<Self> {
            let count = (u.produce::<u8>()? % 4 + 1) as usize; // 1..=4
            let mut blocks = arrayvec::ArrayVec::new();
            for _ in 0..count {
                blocks.push(u.produce()?);
            }
            Some(TcpSack { blocks })
        }
    }

    impl TypeGenerator for TcpOption {
        fn generate<D: Driver>(u: &mut D) -> Option<Self> {
            static_assertions::const_assert!(TcpOption::COUNT <= u8::MAX as usize);
            #[allow(clippy::cast_possible_truncation)] // const asserted to be safe (also repr(u8))
            let variant_index = u.produce::<u8>()? % TcpOption::COUNT as u8;
            match variant_index {
                0 => Some(TcpOption::Noop),
                1 => Some(TcpOption::Mss(u.produce()?)),
                2 => Some(TcpOption::WindowScale(u.produce()?)),
                3 => Some(TcpOption::SackPermitted),
                4 => Some(TcpOption::Sack(u.produce()?)),
                5 => Some(TcpOption::Timestamp(u.produce()?, u.produce()?)),
                6 => Some(TcpOption::Other(u.produce()?)),
                _ => unreachable!(),
            }
        }
    }

    impl TypeGenerator for TcpOtherOption {
        fn generate<D: Driver>(u: &mut D) -> Option<Self> {
            let mut kind = u.produce::<u8>()?;
            if matches!(kind, 0..=5 | 8) {
                kind |= 0x80; // 128..=133 and 136 are not modeled
            }
            let len = usize::from(u.produce::<u8>()?) % (TcpOtherOption::MAX_DATA_LEN + 1);
            let data: [u8; TcpOtherOption::MAX_DATA_LEN] = u.produce()?;
            Some(TcpOtherOption::new(kind, &data[..len]).unwrap_or_else(|e| unreachable!("{e}")))
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    // -- TcpMss ---------------------------------------------------------------

    #[test]
    fn mss_rejects_zero() {
        assert!(TcpMss::new(0).is_err());
        assert!(TcpMss::try_from(0u16).is_err());
    }

    #[test]
    fn mss_round_trip() {
        bolero::check!().with_type().for_each(|mss: &TcpMss| {
            let raw = mss.get();
            assert_ne!(raw, 0);
            let from_new = TcpMss::new(raw).unwrap_or_else(|_| unreachable!());
            let from_try: TcpMss = raw.try_into().unwrap_or_else(|_| unreachable!());
            assert_eq!(*mss, from_new);
            assert_eq!(*mss, from_try);
            assert_eq!(u16::from(*mss), raw);
        });
    }

    // -- TcpSackBlock ---------------------------------------------------------

    #[test]
    fn sack_block_round_trip() {
        bolero::check!()
            .with_type()
            .for_each(|block: &TcpSackBlock| {
                let reconstructed = TcpSackBlock::new(block.left_edge(), block.right_edge());
                assert_eq!(*block, reconstructed);
            });
    }

    // -- TcpSack --------------------------------------------------------------

    #[test]
    fn sack_rejects_empty() {
        assert!(TcpSack::new(&[]).is_err());
    }

    #[test]
    fn sack_rejects_five_blocks() {
        let blocks = [TcpSackBlock::default(); 5];
        assert!(TcpSack::new(&blocks).is_err());
    }

    #[test]
    fn sack_accepts_one_to_four() {
        for count in 1..=4u8 {
            let blocks =
                vec![TcpSackBlock::new(u32::from(count), u32::from(count) + 1); count as usize];
            let sack = TcpSack::new(&blocks).unwrap_or_else(|_| unreachable!());
            assert_eq!(sack.len().get(), count);
        }
    }

    #[test]
    fn sack_round_trip() {
        bolero::check!().with_type().for_each(|sack: &TcpSack| {
            let blocks = sack.blocks();
            assert!(!blocks.is_empty(), "{sack:?}");
            assert!(blocks.len() <= TcpSack::MAX_BLOCKS);
            let reconstructed = TcpSack::new(blocks).unwrap_or_else(|_| unreachable!());
            assert_eq!(*sack, reconstructed);
        });
    }

    // -- TcpOption ------------------------------------------------------------

    // An option written to the wire reads back as the same option, and takes wire_size() bytes.
    #[test]
    fn option_wire_round_trip() {
        bolero::check!().with_type().for_each(|option: &TcpOption| {
            let mut bytes = ArrayVec::<u8, 40>::new();
            option.write(&mut bytes).unwrap();
            assert_eq!(bytes.len(), option.wire_size());
            let options =
                crate::tcp::TcpOptions(etherparse::TcpOptions::try_from_slice(&bytes).unwrap());
            let mut iter = options.iter();
            assert_eq!(iter.next().unwrap().unwrap(), *option);
        });
    }

    #[test]
    fn option_kind_is_wire_kind() {
        bolero::check!().with_type().for_each(|option: &TcpOption| {
            let mut bytes = ArrayVec::<u8, 40>::new();
            option.write(&mut bytes).unwrap();
            assert_eq!(option.kind(), TcpOptionKind(bytes[0]));
        });
    }

    #[test]
    fn other_option_rejects_known_kinds() {
        for kind in [0, 1, 2, 3, 4, 5, 8] {
            assert_eq!(
                TcpOtherOption::new(kind, &[]),
                Err(TcpOtherOptionError::KnownKind(kind))
            );
        }
        assert_eq!(
            TcpOtherOption::new(30, &[0; 39]),
            Err(TcpOtherOptionError::TooLong(39))
        );
    }

    #[test]
    fn option_wire_size_bounded() {
        bolero::check!().with_type().for_each(|option: &TcpOption| {
            let size = option.wire_size();
            assert!(size >= 1);
            assert!(size <= 40);
        });
    }
}
