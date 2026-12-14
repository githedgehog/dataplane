// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! TCP options collection type.

use crate::tcp::TcpOptionsLenError;
use crate::tcp::option::{TcpOption, TcpOptionKind, TcpOptionParseError, TcpOtherOption};
use arrayvec::ArrayVec;

/// TCP header options.
///
/// Wraps [`etherparse::TcpOptions`] and provides an iterator over typed
/// [`TcpOption`] elements.
///
/// The [`TcpOptions`] type keeps the TCP options raw, in wire format.
/// The TCP options are not parsed automatically because these are not
/// needed for most packets containing TCP options.
///
/// Use [`TcpOptionsHelper`] if you need advanced mangling of options or
/// [`TcpOptionIter`] if only iterating over the options is needed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TcpOptions(pub(in crate::tcp) etherparse::TcpOptions);

/// Auxiliary helper to ease mangling TCP options.
///
/// Given a `Tcp` header, a helper `TcpOptionsHelper` can be obtained with
/// [`Tcp::options_helper`](crate::tcp::Tcp::options_helper). Then options can be added, replaced,
/// removed or read. The resulting options can then be enforced on a `Tcp` header using
/// [`Tcp::options_replace`](crate::tcp::Tcp::options_replace).
///
/// The methods that add or replace options check that they fit, so a helper never holds more than
/// [`TcpOptions::MAX_LEN`] bytes of options.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TcpOptionsHelper(pub(in crate::tcp) ArrayVec<TcpOption, { TcpOptions::MAX_LEN }>);

impl TcpOptionsHelper {
    /// Build an empty helper
    #[must_use]
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Number of bytes that the options would take on the wire (without padding)
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.0.iter().map(TcpOption::wire_size).sum()
    }

    /// Returns true if there are no options.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Tell if the given `len` would exceed the maximum length for options
    fn check_len(len: usize) -> Result<(), TcpOptionsLenError> {
        if len > TcpOptions::MAX_LEN {
            return Err(TcpOptionsLenError { len });
        }
        Ok(())
    }

    /// Add an option after the others.
    ///
    /// # Errors
    ///
    /// [`TcpOptionsLenError`] if the options would not fit in a TCP header.
    pub fn append(&mut self, option: TcpOption) -> Result<(), TcpOptionsLenError> {
        Self::check_len(self.wire_len() + option.wire_size())?;
        self.0.push(option);
        Ok(())
    }

    /// Add an option before the others.
    ///
    /// # Errors
    ///
    /// [`TcpOptionsLenError`] if the options would not fit in a TCP header.
    pub fn prepend(&mut self, option: TcpOption) -> Result<(), TcpOptionsLenError> {
        Self::check_len(self.wire_len() + option.wire_size())?;
        self.0.insert(0, option);
        Ok(())
    }

    /// Remove all options of the given kind
    pub fn remove(&mut self, kind: TcpOptionKind) {
        self.0.retain(|option| option.kind() != kind);
    }

    /// Replace the first option of the same kind as `new` if present.
    /// Otherwise, add the `new` option at the end of the list.
    ///
    /// # Errors
    ///
    /// [`TcpOptionsLenError`] if the options would not fit in a TCP header
    pub fn replace_append(&mut self, new: TcpOption) -> Result<(), TcpOptionsLenError> {
        let kind = new.kind();
        let Some(index) = self.0.iter().position(|option| option.kind() == kind) else {
            // push to end
            return self.append(new);
        };
        // replace. N.B the replacing option might differ in length from the existing one.
        Self::check_len(self.wire_len() - self.0[index].wire_size() + new.wire_size())?;
        self.0[index] = new;
        Ok(())
    }

    /// Provide the options as a slice
    #[must_use]
    pub fn as_slice(&self) -> &[TcpOption] {
        &self.0
    }

    /// Remove all options
    pub fn clear(&mut self) {
        self.0.clear();
    }
}

impl TcpOptions {
    /// Maximum number of bytes that can be stored in TCP options.
    pub const MAX_LEN: usize = 40;

    /// Returns the options as a byte slice, or `None` if empty.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        if self.0.is_empty() {
            return None;
        }
        Some(self.0.as_slice())
    }

    /// Returns true if there are no options.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of bytes in the options.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Iterate over the individual [`TcpOption`] elements.
    #[must_use]
    pub fn iter(&self) -> TcpOptionIter<'_> {
        TcpOptionIter {
            inner: self.0.elements_iter(),
        }
    }
}

/// Iterator over the [`TcpOption`] elements in a [`TcpOptions`].
pub struct TcpOptionIter<'a> {
    pub(in crate::tcp) inner: etherparse::TcpOptionsIterator<'a>,
}

impl Iterator for TcpOptionIter<'_> {
    type Item = Result<TcpOption, TcpOptionParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.inner.rest();
        Some(match self.inner.next()? {
            Ok(ref element) => TcpOption::from_etherparse(element),
            // etherparse stops at an option it does not know about.
            // So, handle the option ourselves as a `TcpOtherOption` and resume after it.
            Err(etherparse::TcpOptionReadError::UnknownId(_)) => {
                TcpOtherOption::parse(rest).map(|(option, len)| {
                    self.inner = etherparse::TcpOptionsIterator::from_slice(&rest[len..]);
                    TcpOption::Other(option)
                })
            }
            Err(ref e) => Err(TcpOptionParseError::from_etherparse_read(e)),
        })
    }
}

impl<'a> IntoIterator for &'a TcpOptions {
    type Item = Result<TcpOption, TcpOptionParseError>;
    type IntoIter = TcpOptionIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(any(test, feature = "bolero"))]
mod contract {
    use super::TcpOptions;
    use crate::tcp::option::TcpOption;
    use bolero::{Driver, TypeGenerator};

    impl TypeGenerator for TcpOptions {
        fn generate<D: Driver>(u: &mut D) -> Option<Self> {
            let num_options = u.produce::<u8>()? % 11;
            let mut bytes = arrayvec::ArrayVec::<u8, { TcpOptions::MAX_LEN }>::new();

            for _ in 0..num_options {
                let option: TcpOption = u.produce()?;
                if bytes.remaining_capacity() >= option.wire_size() {
                    option.write(&mut bytes).unwrap_or_else(|_| unreachable!());
                }
            }

            // At most MAX_LEN bytes, so this cannot fail.
            let inner =
                etherparse::TcpOptions::try_from_slice(&bytes).unwrap_or_else(|_| unreachable!());
            Some(TcpOptions(inner))
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::tcp::Tcp;

    #[test]
    fn empty_options() {
        let opts = TcpOptions(etherparse::TcpOptions::new());
        assert!(opts.is_empty());
        assert_eq!(opts.len(), 0);
        assert_eq!(opts.as_bytes(), None);
        assert_eq!(opts.iter().count(), 0);
    }

    #[test]
    fn options_len_consistency() {
        bolero::check!().with_type().for_each(|opts: &TcpOptions| {
            if opts.is_empty() {
                assert_eq!(opts.len(), 0);
                assert_eq!(opts.as_bytes(), None);
            } else {
                assert!(!opts.is_empty());
                assert!(opts.len() <= TcpOptions::MAX_LEN);
                // TCP options are 32-bit aligned
                assert_eq!(opts.len() % 4, 0);
                let bytes = opts.as_bytes().unwrap_or_else(|| unreachable!());
                assert_eq!(bytes.len(), opts.len());
            }
        });
    }

    // Writing back the options we read gives the same bytes, including options of unknown kind
    #[test]
    fn options_iter_round_trip() {
        bolero::check!().with_type().for_each(|opts: &TcpOptions| {
            let mut bytes = arrayvec::ArrayVec::<u8, { TcpOptions::MAX_LEN }>::new();
            for result in opts {
                let option = result.unwrap_or_else(|e| unreachable!("{e}"));
                option.write(&mut bytes).unwrap_or_else(|_| unreachable!());
            }
            let back = etherparse::TcpOptions::try_from_slice(&bytes).unwrap();
            assert_eq!(back.as_slice(), opts.0.as_slice());
        });
    }

    // Options after an unknown kind are read and parsed successfully if recognizable
    #[test]
    fn options_iter_past_unknown_kind() {
        // option 30 is not known to etherparse. 2 is MSS and 0x05 0xb4 is 1460
        let bytes = [30, 4, 0xab, 0xcd, 2, 4, 0x05, 0xb4];
        let opts = TcpOptions(etherparse::TcpOptions::try_from_slice(&bytes).unwrap());
        let options: Vec<_> = opts.iter().map(Result::unwrap).collect();
        assert_eq!(
            options,
            [
                TcpOption::Other(TcpOtherOption::new(30, &[0xab, 0xcd]).unwrap()),
                TcpOption::Mss(crate::tcp::TcpMss::new(1460).unwrap()),
            ]
        );
    }

    #[test]
    fn options_into_iter() {
        bolero::check!().with_type().for_each(|opts: &TcpOptions| {
            let count_iter = opts.iter().count();
            let count_into = opts.into_iter().count();
            assert_eq!(count_iter, count_into);
        });
    }

    // -- TcpOptionsHelper ------------------------------------------------------

    fn mss(value: u16) -> TcpOption {
        TcpOption::Mss(crate::tcp::TcpMss::new(value).unwrap())
    }

    fn other(kind: u8, data: &[u8]) -> TcpOption {
        TcpOption::Other(TcpOtherOption::new(kind, data).unwrap())
    }

    fn sack(blocks: u32) -> TcpOption {
        let blocks: Vec<_> = (0..blocks)
            .map(|i| crate::tcp::TcpSackBlock::new(i * 1000, i * 1000 + 500))
            .collect();
        TcpOption::Sack(crate::tcp::TcpSack::new(&blocks).unwrap())
    }

    // The options of an established connection with timestamps, acknowledging 3 SACK blocks:
    // 12 + 28 = 40 bytes, so a header is full
    fn full_sack_options() -> TcpOptionsHelper {
        let options = parsed(&[
            TcpOption::Noop,
            TcpOption::Noop,
            TcpOption::Timestamp(1, 2),
            TcpOption::Noop,
            TcpOption::Noop,
            sack(3),
        ]);
        assert_eq!(options.wire_len(), TcpOptions::MAX_LEN);
        options
    }

    fn parsed(options: &[TcpOption]) -> TcpOptionsHelper {
        let mut parsed = TcpOptionsHelper::new();
        for option in options {
            parsed.append(option.clone()).unwrap();
        }
        parsed
    }

    // Updating a header with its own parsed options leaves it as it was
    #[test]
    fn parsed_options_replace_round_trip() {
        bolero::check!().with_type().for_each(|tcp: &Tcp| {
            let parsed = tcp.options_helper().unwrap();
            let mut committed = tcp.clone();
            committed.options_replace(parsed).unwrap();
            assert_eq!(&committed, tcp);
        });
    }

    #[test]
    fn parsed_edit_and_options_replace() {
        bolero::check!().with_type().for_each(|tcp: &Tcp| {
            let mut tcp = tcp.clone();
            let mut parsed = tcp.options_helper().unwrap();
            parsed.remove(TcpOptionKind::MSS);
            parsed.remove(TcpOptionKind::NOOP);
            if parsed.replace_append(mss(1200)).is_err() {
                return;
            }
            tcp.options_replace(parsed).unwrap();
            assert_eq!(tcp.mss(), crate::tcp::TcpMss::new(1200).ok());
            let options = tcp.options_helper().unwrap();
            assert_eq!(
                options
                    .as_slice()
                    .iter()
                    .filter(|o| o.kind() == TcpOptionKind::MSS)
                    .count(),
                1
            );
            assert!(
                options
                    .as_slice()
                    .iter()
                    .all(|o| o.kind() != TcpOptionKind::NOOP)
            );
        });
    }

    #[test]
    fn parsed_from_malformed() {
        bolero::check!().with_type().for_each(|tcp: &Tcp| {
            let mut tcp = tcp.clone();
            // truncated MSS
            tcp.0.set_options_raw(&[1, 2, 4, 5]).unwrap();
            assert!(tcp.options_helper().is_err());
        });
    }

    #[test]
    fn parsed_append_prepend_too_long() {
        let mut options = full_sack_options();
        let before = options.clone();
        assert!(options.append(TcpOption::Noop).is_err());
        assert!(options.prepend(TcpOption::Noop).is_err());
        assert_eq!(options, before);
    }

    #[test]
    fn parsed_remove() {
        let mut options = parsed(&[
            TcpOption::Noop,
            mss(1460),
            TcpOption::Noop,
            other(30, &[1, 2]),
            other(31, &[]),
        ]);
        options.remove(TcpOptionKind::NOOP);
        options.remove(TcpOptionKind(30));
        options.remove(TcpOptionKind::SACK);
        assert_eq!(options, parsed(&[mss(1460), other(31, &[])]));
    }

    #[test]
    fn parsed_prepend_append() {
        let mut options = parsed(&[TcpOption::SackPermitted]);
        options.prepend(mss(1460)).unwrap();
        options.append(TcpOption::WindowScale(7)).unwrap();
        assert_eq!(
            options.as_slice(),
            [
                mss(1460),
                TcpOption::SackPermitted,
                TcpOption::WindowScale(7)
            ]
        );
    }

    #[test]
    fn parsed_replace_append() {
        let mut options = parsed(&[TcpOption::Noop, mss(1460), TcpOption::SackPermitted]);
        // replaced in place
        options.replace_append(mss(1200)).unwrap();
        // not present, so added
        options.replace_append(TcpOption::WindowScale(7)).unwrap();
        assert_eq!(
            options,
            parsed(&[
                TcpOption::Noop,
                mss(1200),
                TcpOption::SackPermitted,
                TcpOption::WindowScale(7),
            ])
        );

        // a longer replacement must fit too: 4 SACK blocks take 34 bytes instead of 26
        let mut options = full_sack_options();
        let before = options.clone();
        assert!(options.replace_append(sack(4)).is_err());
        assert_eq!(options, before);
    }
}
